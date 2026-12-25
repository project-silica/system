//! Capability-scoped Silica OS desktop compositor service (`compositor`).
//!
//! Serves `silica.ui.Compositor` (with `dispatch_scoped` enforcing `surface`,
//! `shell`, and `a11y` scopes), per-surface `silica.ui.Surface` endpoints, and
//! the aggregated root `silica.ui.A11y` endpoint — all multiplexed over a single
//! endpoint via kernel-verified capability badges (Move #2: 1 event loop, O(1)
//! routing, zero extra threads).
//!
//! Grants: 0 its `silica.ui.Compositor` endpoint, 1 `silica.device.Manager:display+input+list`.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use ::compositor::buffers::SurfaceBuffers;
use ::compositor::{
    AppIdentities, CompositorCore, EVENT_RING_CAPACITY, GrantError, MAX_CLIENT_REGIONS, MAX_CLIPBOARD_OFFER_BYTES,
    MAX_CLIPBOARD_TOTAL_BYTES, MAX_OUTPUTS, MAX_SURFACES, MaterialRegionSpec, OutputGeometry, render_hw_cursor_shape_rgba_scaled,
    theme_to_wire, wire_to_material_kind, wire_to_theme,
};
use silica_idl_rt::{Array, CallError, Caller, CapList, Header, ReplyBuf, Status, encode_error_reply, refusal, status_reply};
use silica_input::{Event as InputEvent, RING_RECORDS as INPUT_RING_RECORDS};
use silica_protocols::device::manager;
use silica_protocols::display::device::{self as display_dev, Format, Rect as DisplayRect};
use silica_protocols::gpu::context as gpu_ctx;
use silica_protocols::gpu::device as gpu_dev;
use silica_protocols::input::device as input_dev;
use silica_protocols::paging::PART_BYTES;
use silica_protocols::scope;
use silica_protocols::ui::MAX_SURFACE_DIM;
use silica_protocols::ui::a11y::{
    self, Action as A11yAction, Error as A11yError, PerformReply, PerformValueReply, SnapshotFrameReply, SnapshotReply, SnapshotRequest,
};
use silica_protocols::ui::compositor::{
    self as comp_proto, Anchor, AppGrantReply, CaptureFrameReply, ControlWindowReply, CreatePanelReply, CreatePopupReply,
    CreatePopupV2Reply, CreateWindowReply, DisplayInfo, DisplayInfoV2, DisplaysReply, DisplaysV2Reply, Error as CompError, InjectImeReply,
    InjectInputReply, OpenA11yReply, OpenScreencastReply, PollHotkeyReply, SetAccentReply, SetKeyboardLayoutReply, SetLockedReply,
    SetPrivacyIndicatorsReply, SetReduceTransparencyReply, SetThemeReply, SettledReply, Stats as WireStats, StatsReply, SurfaceRole,
    Theme as WireTheme, WatchSettledReply, WatchWindowsReply, WindowAction, WindowInfo, WindowsReply, WindowsRequest,
};
use silica_protocols::ui::events::{EVENT_RING_VERSION, RECORD_SIZE as UI_EVENT_RECORD_SIZE, STATE_SLOT_OFFSET, STATE_SLOT_WORDS, UiEvent};
use silica_protocols::ui::screencast::{
    self, AttachBufferReply, Error as ScreencastError, FrameInfo as ScreencastFrameInfo, InfoReply as ScreencastInfoReply, NextFrameReply,
    StopReply,
};
use silica_protocols::ui::surface::{
    self, AckConfigureReply, AttachBackReply, AttachGpuBufferReply, AttachReply, ClipboardFulfillReply, ClipboardGetReply,
    ClipboardOfferLazyReply, ClipboardOfferMimeReply, ClipboardOfferReply, ClipboardPasteLazyReply, ClipboardPasteStatusReply,
    ClipboardReadReply, ClipboardSetReply, ClipboardTypesReply, ClipboardTypesRequest, Cursor, DragAcceptReply, DragReadReply,
    DragTypesReply, DragTypesRequest, Error as SurfError, ImeReadReply, LockPointerReply, MaterialRegion as SurfMaterialRegion,
    PatchA11yTreeReply, PresentGpuReply, PresentReply, Rect as SurfRect, RequestActionReply, SetA11yTreeReply, SetCursorReply,
    SetCustomCursorReply, SetRegionsReply, SetTextInputReply, SetWindowTitleReply, StartDragReply, Tile,
};
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, DRIVER_CALL_LIMIT, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{self, SharedMemory};
use silica_rt::mmio::Mmio;
use silica_rt::ring::{Consumer, Producer};
use silica_rt::seqlock::SeqSlotWriter;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use silica_ui::a11y::{A11yNode, decode_a11y_frame, encode_a11y_frame};
use silica_ui::gamma::Rect;

silica_rt::main!(main);

/// Grants: 0 its service endpoint, 1 `silica.device.Manager:display+input+list`.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 1);

/// Notification bitmasks on `slots::EVENTS` (below `UP = 1 << 30`, `END = 1 << 31`).
const SIG_DEVMGR_RESTART: u64 = 1 << 0;
const SIG_MODES: u64 = 1 << 22;
const SIG_DISPLAY_CHANGED: u64 = 1 << 16;
const SIG_DISPLAY_GONE: u64 = 1 << 17;
const SIG_INPUT_CHANGED: u64 = 1 << 18;
const SIG_INPUT_GONE: u64 = 1 << 19;
const SIG_INPUT_DATA: u64 = 1 << 20;
/// A client's event ring or wakeup went (`cap_notice`): the client ended, or let
/// go of its window. Its window goes at once, not at the next frame drawn.
const SIG_SURFACE_GONE: u64 = 1 << 21;
/// Display driver completed the in-flight `present_output` batch (real VSync pacing).
const SIG_VSYNC_DONE: u64 = 1 << 23;
/// `Class::Gpu` device arrived or restarted on `devmgr`.
const SIG_GPU_CHANGED: u64 = 1 << 24;
/// Active `Class::Gpu` driver exited; drop GPU context and fall back to CPU compositing.
const SIG_GPU_GONE: u64 = 1 << 25;
/// An asynchronous client `acquire_fence` passed to `Surface::present_gpu` completed on GPU hardware.
const SIG_GPU_FENCE: u64 = 1 << 26;

/// Single-endpoint badge routing bits (bit 63 is always 0 for service-manager grants).
const BADGE_CHILD_BIT: u64 = 1 << 63;
const BADGE_A11Y_BIT: u64 = 1 << 62;
/// A `Compositor` capability minted by `app_grant`: the low 32 bits index
/// `CompositorService::apps`, the application its windows belong to.
const BADGE_APP_BIT: u64 = 1 << 61;
/// A `silica.ui.Screencast` stream capability minted by `open_screencast` (`shell`-only).
const BADGE_SCREENCAST_BIT: u64 = 1 << 60;
const BADGE_SURFACE_ID_MASK: u64 = 0xFFFF_FFFF;

/// Maximum simultaneous `Class::Input` devices connected at once.
const MAX_INPUT_DEVICES: usize = 8;
/// Maximum serialized byte length accepted in `Surface::set_a11y_tree` (4 MiB holder-paid Frame).
const MAX_PUSHED_A11Y_BYTES: usize = 4 * 1024 * 1024;
/// Maximum concurrent user-consented screencast streams.
const MAX_SCREENCASTS: usize = 16;

const _: () = {
    assert!(comp_proto::scope::SURFACE == scope::COMPOSITOR_SURFACE);
    assert!(comp_proto::scope::SHELL == scope::COMPOSITOR_SHELL);
    assert!(comp_proto::scope::A11Y == scope::COMPOSITOR_A11Y);
};

/// Derive a capability from `cap` with `rights` and `badge` in a free CapSpace slot.
fn lend(cap: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

/// Be told on `SIG_SURFACE_GONE` when the client capability in `watched` goes
/// (`cap_notice`): the notice, whose drop ends the watch. Without a slot or
/// the watch, the window still goes, when the compositor next looks.
fn watch_gone(watched: Cap) -> Option<Handle> {
    let slot = free_slot()?;
    let notice = Handle::new(Cap(slot));
    sys::cap_notice(watched, slots::EVENTS, notice.cap(), SIG_SURFACE_GONE).ok()?;
    Some(notice)
}

/// Active display output scanout buffer and compositing framebuffer.
struct OutputBuffer {
    id: u32,
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    refresh_mhz: u32,
    // Only the compositor can write the scanout. BGRX is our native
    // drawing format, so only RGBX hardware needs a conversion buffer.
    scanout: mem::ReadLentMemory,
    bgra: Option<Vec<u32>>,
    hw_cursor: bool,
    hw_cursor_visible: bool,
}

/// Active connection to the primary `silica.display.Device` driver.
struct DisplayConn {
    device_id: u32,
    driver_name: String,
    client: display_dev::Client<Channel, Handle>,
    v3: bool,
    variable: bool,
    outputs: Vec<OutputBuffer>,
    cursor_shm: Option<SharedMemory>,
    cursor_shape: Cursor,
    cursor_scale_pct: u32,
    cursor_custom_gen: u64,
    cursor_hot: (u32, u32),
}

/// Active connection to one `silica.input.Device` driver.
struct InputConn {
    device_id: u32,
    consumer: Consumer<8>,
    _ring: SharedMemory,
    _driver: Handle,
}

/// Active hardware 3D/Venus GPU connection (`silica.gpu.Device` + `Context`).
/// Absent on 2D-only hardware, in which case compositor runs cleanly on its CPU SIMD renderer.
struct GpuConn {
    _device_id: u32,
    _dev_client: gpu_dev::Client<Channel, Handle>,
    ctx: gpu_ctx::Client<Channel, Handle>,
    _supports_venus: bool,
}

/// Client-lent read-only BGRA8888 pixel frame (or exported `silica.gpu.Buffer`) for one surface.
struct SurfacePixels {
    /// Kernel `cap_notice` watch on `frame` (`SIG_SURFACE_GONE`) so revoked pixel buffers
    /// are detected via kernel facts rather than per-frame polling (Move #2).
    _notice: Option<Handle>,
    frame: Handle,
    mapped: mem::Lent,
    /// Optional zero-copy exported `silica.gpu.Buffer` capability + compositor-attached `res_id`.
    gpu_buf: Option<(Handle, u32)>,
    width: u32,
    height: u32,
    stride: u32,
}

impl SurfacePixels {
    fn gpu_res_id(&self) -> Option<u32> {
        self.gpu_buf.as_ref().map(|&(_, id)| id)
    }
}

/// Size bits of a client-lent pixel frame, checked to be a readable `Frame`
/// holding at least `stride * height` BGRA8888 pixels.
fn lent_frame_bits(pixels: &Handle, stride: u32, height: u32) -> Result<u8, SurfError> {
    let need_bytes = u64::from(stride).checked_mul(u64::from(height)).and_then(|n| n.checked_mul(4)).ok_or(SurfError::InvalidSize)?;
    match sys::inspect_slot(slots::SPACE, pixels.cap().0) {
        Ok(Some(s))
            if s.ty == ObjectType::Frame
                && s.rights.has(Rights::READ)
                && 1u64.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= need_bytes) =>
        {
            Ok(s.bits)
        }
        _ => Err(SurfError::BadMemory),
    }
}

impl SurfacePixels {
    fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.frame.cap().0), Ok(Some(s)) if s.ty == ObjectType::Frame)
    }

    fn read_row(&self, row_y: u32, x_start: u32, dst: &mut [u32]) -> bool {
        if row_y >= self.height || x_start >= self.width {
            return false;
        }
        let max_px = (self.width - x_start) as usize;
        let count = dst.len().min(max_px);
        let region = self.mapped.region();
        let row_base = (u64::from(row_y) * u64::from(self.stride) + u64::from(x_start)) * 4;
        if row_base + (count as u64) * 4 > region.len() as u64 {
            return false;
        }
        const CHUNK_PX: usize = 512;
        let mut raw = [0u8; CHUNK_PX * 4];
        let mut done = 0usize;
        while done < count {
            let n = (count - done).min(CHUNK_PX);
            let off = (row_base as usize) + done * 4;
            region.read_bytes(off, &mut raw[..n * 4]);
            for i in 0..n {
                let b = i * 4;
                dst[done + i] = u32::from_le_bytes([raw[b], raw[b + 1], raw[b + 2], raw[b + 3]]);
            }
            done += n;
        }
        true
    }
}

/// Client-lent 4 KiB `UiEvent` ring + level-triggered seqlock `SurfaceState` slot + wakeup notification.
struct SurfaceEvents {
    /// The kernel's watches on `ring_cap` and `wake` (`SIG_SURFACE_GONE`),
    /// declared first so they end before what they watch is let go.
    _notices: [Option<Handle>; 2],
    ring_cap: Handle,
    _mapped: mem::Lent,
    producer: Producer<UI_EVENT_RECORD_SIZE>,
    state_slot: SeqSlotWriter<STATE_SLOT_WORDS>,
    last_state_serial: u64,
    wake: Handle,
}

impl SurfaceEvents {
    /// Map the client-lent event `ring` (a writable frame of at least 4 KiB)
    /// and keep its wakeup `wake`, each watched by the kernel so the window
    /// goes when the client lets go of either. `None` when either is not
    /// what it must be.
    fn lend(ring: Handle, wake: Handle) -> Option<Self> {
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, ring.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.bits >= 12 && s.rights.has(rw) => s.bits,
            _ => return None,
        };
        match sys::inspect_slot(slots::SPACE, wake.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {}
            _ => return None,
        }
        let mapped = mem::Lent::map(ring.cap(), bits, rw).ok()?;
        let region = mapped.region();
        let producer = Producer::<UI_EVENT_RECORD_SIZE>::new(region, EVENT_RING_CAPACITY)?;
        let state_slot = SeqSlotWriter::<STATE_SLOT_WORDS>::new(region, STATE_SLOT_OFFSET)?;
        let _notices = [watch_gone(ring.cap()), watch_gone(wake.cap())];
        Some(Self { _notices, ring_cap: ring, _mapped: mapped, producer, state_slot, last_state_serial: 0, wake })
    }

    /// Publish latest level-triggered `SurfaceState` under the seqlock; signals `wake` if serial changed.
    fn publish_state(&mut self, state: silica_protocols::ui::events::SurfaceState) {
        if state.serial != self.last_state_serial {
            self.state_slot.write(&state.encode_words());
            self.last_state_serial = state.serial;
            let _ = sys::signal(self.wake.cap());
        }
    }

    fn is_alive(&self) -> bool {
        let ring_ok = matches!(sys::inspect_slot(slots::SPACE, self.ring_cap.cap().0), Ok(Some(s)) if s.ty == ObjectType::Frame);
        let wake_ok = matches!(sys::inspect_slot(slots::SPACE, self.wake.cap().0), Ok(Some(s)) if s.ty == ObjectType::Notification);
        ring_ok && wake_ok
    }
}

/// Deferred GPU present awaiting hardware completion of its verified `acquire_fence`.
struct PendingGpuPresent {
    damage: Vec<Rect>,
    frame_done: Option<Handle>,
    buffer: u32,
    drawn_for: u64,
    release_note: Option<Handle>,
}

/// Per-surface kernel capability/memory bindings paired with `CompositorCore` state.
struct SurfaceRuntime {
    id: u32,
    pixels: SurfaceBuffers<SurfacePixels>,
    events: SurfaceEvents,
    pending_events: Vec<UiEvent>,
    pending_frame_done: Option<Handle>,
    active_release_note: Option<Handle>,
    pending_gpu_present: Option<PendingGpuPresent>,
}

impl SurfaceRuntime {
    /// Whether the client ended: it let go of its event ring or wakeup.
    fn has_ended(&self) -> bool {
        !self.events.is_alive()
    }
}

/// Active user-consented `silica.ui.Screencast` session (`open_screencast @31`).
struct ScreencastStream {
    id: u32,
    /// `0` = desktop output, `1` = window surface.
    target_kind: u32,
    target_id: u32,
    /// Kernel `cap_notice` watch on `watch` (`SIG_SURFACE_GONE`) so revoking the consent grant
    /// in `sessiond` immediately terminates pixel delivery in O(1) (Move #2).
    _watch_notice: Option<Handle>,
    watch: Handle,
    /// Consumer-lent writable BGRA8888 pixel Frame (`attach_buffer`).
    buffer: Option<(Handle, mem::Lent, usize)>,
    /// Consumer wakeup `Notification` signalled when a new frame is composited.
    ready: Option<Handle>,
    seq: u64,
    dirty: bool,
    /// Reusable title buffer borrowed by `Screencast::info`.
    cached_title: String,
}

impl ScreencastStream {
    fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.watch.cap().0), Ok(Some(s)) if s.ty == ObjectType::Notification)
    }
}

const MAX_PENDING_PASTES: usize = 8;

/// Holder-paid lazy clipboard offer owned by the focused source surface.
struct LazyClipboardSource {
    source_sid: u32,
    request_note: Handle,
    _ring_handle: Handle,
    ring: mem::Lent,
}

enum PasteState {
    Pending { dst: Handle, dst_bits: u8, done: Handle },
    Done(u32),
    Closed,
}

struct PendingClipboardPaste {
    request_id: u64,
    paster_sid: u32,
    state: PasteState,
}

/// Runtime state of the `compositor` service.
struct CompositorService {
    devices: manager::Client<Channel, Handle>,
    core: CompositorCore,
    display: Option<DisplayConn>,
    gpu: Option<GpuConn>,
    inputs: Vec<InputConn>,
    surfaces: Vec<SurfaceRuntime>,
    /// Active surface ID during a `silica.ui.Surface` dispatch.
    active_surface_id: u32,
    /// Active screencast stream ID during a `silica.ui.Screencast` dispatch.
    active_screencast_id: u32,
    screencasts: Vec<ScreencastStream>,
    next_screencast_id: u32,
    /// Whether an async v3 `present_output` batch is in flight awaiting `SIG_VSYNC_DONE`.
    vsync_waiting: bool,
    /// Client `frame_done` notifications queued for delivery when the current VSync finishes.
    inflight_frame_done: Vec<Handle>,
    /// Notification armed by `poll_hotkey @24` to wake the desktop shell on global hotkeys.
    hotkey_wake: Option<Handle>,
    /// Watchers registered via `watch_windows @21` (signaled on window/focus/title/tile/theme/lock changes).
    window_watchers: Vec<(u64, Handle)>,
    /// Reusable reply buffers borrowed by `Compositor::Server` methods.
    idl_displays: Vec<DisplayInfo>,
    idl_displays_v2: Vec<DisplayInfoV2>,
    /// Whether display recovery is in progress after a driver death notice.
    scale_pct: u32,
    pending_display_recovery: bool,
    /// Badge of the `silica.ui.Compositor` call being dispatched.
    active_badge: u64,
    /// The application the capability being dispatched was granted for
    /// (`app_grant`), as an index into `apps`.
    active_app: Option<usize>,
    /// Application identities named by `app_grant`, kept in `keep` so that
    /// capabilities minted before a restart name the same applications after.
    apps: AppIdentities,
    keep: Option<Mmio>,
    /// `watch_settled` waiters: one per caller badge (a new watch replaces
    /// the caller's previous one), so callers bound their number.
    settled_waiters: Vec<(u64, Handle)>,
    /// Active lazy multi-MIME clipboard source, if any.
    lazy_clipboard: Option<LazyClipboardSource>,
    /// Bounded pending lazy clipboard pastes (`<= MAX_PENDING_PASTES`).
    pending_pastes: Vec<PendingClipboardPaste>,
    next_paste_id: u64,
}

impl CompositorService {
    fn new(devices: manager::Client<Channel, Handle>) -> Self {
        let keep = mem::peer(slots::KEEP, slots::KEEP_BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
        let apps = keep.as_ref().map_or_else(|| AppIdentities::empty(0), kept_apps);
        // On recovery the session already has application identities.
        let core = CompositorCore::for_session(apps.name(0).is_none());
        Self {
            devices,
            core,
            display: None,
            gpu: None,
            inputs: Vec::new(),
            surfaces: Vec::new(),
            active_surface_id: 0,
            active_screencast_id: 0,
            screencasts: Vec::new(),
            next_screencast_id: 1,
            vsync_waiting: false,
            inflight_frame_done: Vec::new(),
            hotkey_wake: None,
            window_watchers: Vec::new(),
            idl_displays: Vec::new(),
            idl_displays_v2: Vec::new(),
            scale_pct: 0,
            pending_display_recovery: false,
            active_badge: 0,
            active_app: None,
            apps,
            keep,
            settled_waiters: Vec::new(),
            lazy_clipboard: None,
            pending_pastes: Vec::new(),
            next_paste_id: 1,
        }
    }

    /// Clear any active lazy clipboard source and mark all pending pastes closed,
    /// waking their `done` notifications immediately.
    fn clear_lazy_clipboard(&mut self) {
        self.lazy_clipboard = None;
        for p in &mut self.pending_pastes {
            if let PasteState::Pending { done, .. } = core::mem::replace(&mut p.state, PasteState::Closed) {
                let _ = sys::signal(done.cap());
            }
        }
    }

    /// Register `devmgr` watches for `Class::Display`, `Class::Gpu`, and `Class::Input` hotplug/restart.
    fn register_watches(&mut self) {
        if let Some(changed) = lend(slots::EVENTS, Rights::WRITE, SIG_DISPLAY_CHANGED) {
            let _ = self.devices.watch(manager::Class::Display, changed);
        }
        if let Some(changed) = lend(slots::EVENTS, Rights::WRITE, SIG_GPU_CHANGED) {
            let _ = self.devices.watch(manager::Class::Gpu, changed);
        }
        if let Some(changed) = lend(slots::EVENTS, Rights::WRITE, SIG_INPUT_CHANGED) {
            let _ = self.devices.watch(manager::Class::Input, changed);
        }
    }

    /// Opportunistically attach to a `Class::Gpu` driver (`virtio-gpu` Venus/3D) for zero-copy
    /// `attach_gpu_buffer` compositing; falls back silently to CPU SIMD compositing when absent.
    fn attach_gpu(&mut self) {
        if self.gpu.is_some() {
            return;
        }
        let gpu_id = self.devices.list(manager::Class::Gpu, 0).ok().and_then(|l| l.devices.iter().next().map(|d| d.id));
        let Some(dev_id) = gpu_id else {
            return;
        };
        let gone = lend(slots::EVENTS, Rights::WRITE, SIG_GPU_GONE);
        let Ok(opened) = self.devices.open(dev_id, gone) else {
            return;
        };
        let mut dev_client = gpu_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, DRIVER_CALL_LIMIT));
        let Ok(info_rep) = dev_client.info() else {
            return;
        };
        let supports_venus = info_rep.info.supports_venus;
        let capset = if supports_venus { 4 } else { 0 };
        let Ok(ctx_rep) = dev_client.create_context(capset, 0, "compositor") else {
            return;
        };
        let ctx = gpu_ctx::Client::<Channel, Handle>::from(Channel::owned_within(ctx_rep.context, DRIVER_CALL_LIMIT));
        println!("compositor: attached GPU {dev_id:#x} (venus={supports_venus})");
        self.gpu = Some(GpuConn { _device_id: dev_id, _dev_client: dev_client, ctx, _supports_venus: supports_venus });
    }

    /// Reap any surface whose client ended (its event ring was revoked), and
    /// let go of the pixel buffers a client let go of. A revoked buffer is a
    /// buffer gone, not a client gone: a client lets go of the one it draws
    /// into to lend a larger size (maximize, resize), and its window stays,
    /// drawn from whatever buffer is still shown, until it attaches again.
    fn reap_revoked_surfaces(&mut self) {
        let before = self.surfaces.len();
        let mut i = 0;
        while i < self.surfaces.len() {
            if self.surfaces[i].has_ended() {
                let removed = self.surfaces.remove(i);
                if self.lazy_clipboard.as_ref().is_some_and(|l| l.source_sid == removed.id) {
                    self.clear_lazy_clipboard();
                }
                self.pending_pastes.retain(|p| p.paster_sid != removed.id);
                self.core.remove_surface(removed.id);
                continue;
            }
            let sr = &mut self.surfaces[i];
            if sr.pixels.drop_dead(SurfacePixels::is_alive) {
                let id = sr.id;
                if sr.pixels.front().is_none() {
                    self.core.detach_surface(id);
                } else {
                    // What is shown changed: draw the window again.
                    self.core.show_surface(id, &[]);
                }
            }
            i += 1;
        }
        if self.surfaces.len() != before {
            // The keyboard went to another window, which draws that.
            self.flush_surface_events();
        }
        // Reap any user-consented screencast whose grant watch was revoked in `sessiond` (O(1) teardown).
        self.screencasts.retain(ScreencastStream::is_alive);
    }

    /// Open and attach to the primary `Class::Display` driver (`virtio-gpu` preferred, then `fbdisplay`).
    fn attach_display(&mut self) {
        if self.display.is_some() {
            return;
        }
        let mut candidates: Vec<(u32, String)> = Vec::new();
        let mut from = 0u32;
        while let Ok(listed) = self.devices.list(manager::Class::Display, from) {
            for d in listed.devices.iter() {
                if !candidates.iter().any(|(id, _)| *id == d.id) {
                    candidates.push((d.id, String::from(d.driver)));
                }
            }
            if listed.next == 0 || listed.next <= from {
                break;
            }
            from = listed.next;
        }
        if candidates.is_empty() {
            return;
        }
        // Prefer `virtio-gpu` (multi-output + ZeroCopy + HW cursor) ahead of `fbdisplay`.
        candidates.sort_by_key(|(_, name)| if name == "virtio-gpu" { 0u8 } else { 1u8 });

        for (dev_id, driver_name) in candidates {
            if let Some(conn) = self.try_open_display(dev_id, &driver_name) {
                let count = conn.outputs.len();
                self.install_outputs(conn);
                if self.pending_display_recovery {
                    self.pending_display_recovery = false;
                    println!("compositor: recovered display {dev_id:#x} ({driver_name}, {count} output(s))");
                } else {
                    println!("compositor: attached display {dev_id:#x} ({driver_name}, {count} output(s))");
                }
                self.flush_outputs();
                return;
            }
        }
    }

    fn install_outputs(&mut self, conn: DisplayConn) {
        let geoms: Vec<OutputGeometry> = conn
            .outputs
            .iter()
            .enumerate()
            .map(|(idx, o)| OutputGeometry {
                id: o.id,
                x: o.x,
                y: o.y,
                width: o.width,
                height: o.height,
                refresh_mhz: o.refresh_mhz,
                primary: idx == 0,
                scale_pct: self.scale_pct,
            })
            .collect();

        self.core.set_outputs(geoms);
        self.display = Some(conn);

        self.flush_surface_events();
    }

    fn refresh_modes(&mut self) {
        let Some(mut conn) = self.display.take() else { return };
        // Coalesced signals are hints. Compare current facts, including
        // position and connection count, before revoking any scanout.
        let unchanged = conn.client.outputs().is_ok_and(|r| {
            r.outputs
                .iter()
                .filter(|o| o.connected)
                .map(|o| (o.id, o.x, o.y, o.mode.width, o.mode.height))
                .eq(conn.outputs.iter().map(|o| (o.id, o.x, o.y, o.width, o.height)))
        });
        // A -> B -> A may leave identical dimensions and a detached
        // resource. A zero-area present checks the binding without a DMA.
        if unchanged
            && conn.outputs.iter().all(|out| {
                let empty = DisplayRect { x: 0, y: 0, width: 0, height: 0 };
                conn.client.present_output(out.id, empty, 0, out.width, None).is_ok()
            })
        {
            self.display = Some(conn);
            return;
        }
        let DisplayConn { device_id, driver_name, client, outputs, cursor_shm, .. } = conn;
        drop(outputs);
        drop(cursor_shm);
        silica_rt::mem::trim();
        if let Some(next) = Self::connect_outputs(device_id, &driver_name, client, true) {
            self.install_outputs(next);
            self.flush_outputs();
        } else {
            self.attach_display();
        }
    }

    fn try_open_display(&mut self, device_id: u32, driver_name: &str) -> Option<DisplayConn> {
        let gone = lend(slots::EVENTS, Rights::WRITE, SIG_DISPLAY_GONE)?;
        let opened = self.devices.open(device_id, Some(gone)).ok()?;
        let client = display_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, DRIVER_CALL_LIMIT));

        Self::connect_outputs(device_id, driver_name, client, false)
    }

    fn connect_outputs(
        device_id: u32,
        driver_name: &str,
        mut client: display_dev::Client<Channel, Handle>,
        watching: bool,
    ) -> Option<DisplayConn> {
        struct RawOutput {
            id: u32,
            width: u32,
            height: u32,
            format: Format,
            x: i32,
            y: i32,
            refresh_mhz: u32,
        }

        // Enumerate outputs via v3 `outputs()`, falling back to v1/v2 `mode()`.
        let (v3, raw_outputs): (bool, Vec<RawOutput>) = match client.outputs() {
            Ok(rep) => {
                let mut list = Vec::new();
                for o in rep.outputs.iter() {
                    if !o.connected || o.mode.width == 0 || o.mode.height == 0 {
                        continue;
                    }
                    if list.len() >= MAX_OUTPUTS {
                        break;
                    }
                    list.push(RawOutput {
                        id: o.id,
                        width: o.mode.width,
                        height: o.mode.height,
                        format: o.mode.format,
                        x: o.x,
                        y: o.y,
                        refresh_mhz: o.refresh_mhz,
                    });
                }
                (true, list)
            }
            Err(_) => {
                let mode = client.mode().ok()?.mode;
                if mode.width == 0 || mode.height == 0 {
                    return None;
                }
                let list = silica_rt::alloc::vec![RawOutput {
                    id: 0,
                    width: mode.width,
                    height: mode.height,
                    format: mode.format,
                    x: 0,
                    y: 0,
                    refresh_mhz: 60_000,
                }];
                (false, list)
            }
        };
        if raw_outputs.is_empty() && !v3 {
            return None;
        }

        // Prepare optional 64x64 RGBA hardware cursor buffer (16 KiB) with exact (0, 0) hotspot.
        let mut init_hot = (0u32, 0u32);
        let cursor_shm = SharedMemory::new(14).ok().inspect(|shm| {
            let mut rgba = [0u8; 64 * 64 * 4];
            init_hot = render_hw_cursor_shape_rgba_scaled(Cursor::Default, None, 100, &mut rgba);
            shm.shared().write_bytes(0, &rgba);
        });

        let had_heads = !raw_outputs.is_empty();
        let mut outputs = Vec::new();
        for (out_idx, RawOutput { id, width, height, format, x, y, refresh_mhz }) in raw_outputs.into_iter().enumerate() {
            let px_count = (width as usize).checked_mul(height as usize)?;
            let scanout_bytes = px_count.checked_mul(4)?;
            let bits = scanout_bytes.next_power_of_two().max(4096).trailing_zeros() as u8;
            let Ok(scanout) = mem::ReadLentMemory::new(bits) else {
                continue;
            };
            let bgra = if format == Format::Rgbx {
                let mut buffer = Vec::new();
                if buffer.try_reserve_exact(px_count).is_err() {
                    continue;
                }
                buffer.resize(px_count, 0);
                Some(buffer)
            } else {
                None
            };
            let Ok(frame_cap) = scanout.lend() else {
                continue;
            };
            let attached = if v3 { client.attach_output(id, frame_cap).is_ok() } else { client.attach(frame_cap).is_ok() };
            if !attached {
                continue;
            }

            // Probe hardware cursor plane on v3 outputs (succeeds on virtio-gpu, cleanly refused on fbdisplay).
            let mut hw_cursor = false;
            let mut hw_cursor_visible = false;
            if v3
                && let Some(cshm) = &cursor_shm
                && let Some(ccap) = lend(cshm.frame(), Rights::READ, 0)
                && client.set_cursor(id, Some(ccap), (width / 2) as i32, (height / 2) as i32, init_hot.0, init_hot.1).is_ok()
            {
                hw_cursor = true;
                if out_idx == 0 {
                    hw_cursor_visible = true;
                } else {
                    // Hide on secondary outputs until the pointer enters them (zero multi-output ghosting).
                    let _ = client.set_cursor(id, None, i32::MIN, i32::MIN, 0, 0);
                }
            }

            outputs.push(OutputBuffer {
                id,
                width,
                height,
                x,
                y,
                refresh_mhz: if refresh_mhz == 0 { 60_000 } else { refresh_mhz },
                scanout,
                bgra,
                hw_cursor,
                hw_cursor_visible,
            });
        }
        let variable = if let Some(out) = outputs.first() {
            client.watch_modes(out.id, out.scanout.lend().ok()?, lend(slots::EVENTS, Rights::WRITE, SIG_MODES)?).is_ok()
        } else if v3 && (watching || !had_heads) {
            // Keep the connection and its mode watch even when the new
            // scanout could not be allocated. A later mode can fit again.
            true
        } else {
            return None;
        };
        Some(DisplayConn {
            variable,
            device_id,
            driver_name: String::from(driver_name),
            client,
            v3,
            outputs,
            cursor_shm,
            cursor_shape: Cursor::Default,
            cursor_scale_pct: 100,
            cursor_custom_gen: 0,
            cursor_hot: init_hot,
        })
    }

    fn handle_display_gone(&mut self) {
        if let Some(d) = self.display.take() {
            println!("compositor: display {:#x} ({}) gone; waiting for restart", d.device_id, d.driver_name);
        }
        self.vsync_waiting = false;
        self.deliver_inflight_frame_done();
        self.deliver_frame_done();
        self.pending_display_recovery = true;
        self.attach_display();
    }

    /// Synchronize connected `Class::Input` devices with `devmgr` (handles hotplug & driver restarts).
    fn sync_inputs(&mut self) {
        let mut listed_ids: Vec<u32> = Vec::new();
        let mut from = 0u32;
        while let Ok(listed) = self.devices.list(manager::Class::Input, from) {
            for d in listed.devices.iter() {
                if !listed_ids.contains(&d.id) {
                    listed_ids.push(d.id);
                }
            }
            if listed.next == 0 || listed.next <= from {
                break;
            }
            from = listed.next;
        }

        // Drop devices that disappeared from `devmgr`.
        self.inputs.retain(|inp| listed_ids.contains(&inp.device_id));

        // Open any newly arrived or restarted input devices.
        for dev_id in listed_ids {
            if self.inputs.len() >= MAX_INPUT_DEVICES {
                break;
            }
            if self.inputs.iter().any(|inp| inp.device_id == dev_id) {
                continue;
            }
            let Some(gone) = lend(slots::EVENTS, Rights::WRITE, SIG_INPUT_GONE) else {
                break;
            };
            let Ok(opened) = self.devices.open(dev_id, Some(gone)) else {
                continue;
            };
            let driver = opened.driver;
            let mut client = input_dev::Client::<Channel, Handle>::from(Channel::within(driver.cap(), DRIVER_CALL_LIMIT));
            let Ok(ring_mem) = SharedMemory::new(12) else {
                continue;
            };
            let Some(mut consumer) = Consumer::<8>::new(ring_mem.shared(), INPUT_RING_RECORDS) else {
                continue;
            };
            if !consumer.sleep() {
                continue;
            }
            let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
            let (Some(ring_cap), Some(wake_cap)) = (lend(ring_mem.frame(), rw, 0), lend(slots::EVENTS, Rights::WRITE, SIG_INPUT_DATA))
            else {
                continue;
            };
            if client.connect(ring_cap, wake_cap).is_ok() {
                self.inputs.push(InputConn { device_id: dev_id, consumer, _ring: ring_mem, _driver: driver });
            }
        }
    }

    /// Whether EVERY active output supports a hardware cursor plane (when false, SW cursor damage is tracked).
    fn all_outputs_hw_cursor(&self) -> bool {
        self.display.as_ref().is_some_and(|d| !d.outputs.is_empty() && d.outputs.iter().all(|o| o.hw_cursor))
    }

    /// Whether ANY active output supports a hardware cursor plane.
    fn any_output_hw_cursor(&self) -> bool {
        self.display.as_ref().is_some_and(|d| d.outputs.iter().any(|o| o.hw_cursor))
    }

    /// Update hardware cursor position, shape bitmap, HiDPI scale, custom cursor, hotspot, and
    /// visibility across all outputs (explicitly hiding on `!inside` or `Cursor::None`).
    fn update_hw_cursors(&mut self) {
        let (cx, cy, visible) = self.core.cursor();
        let shape = self.core.effective_cursor();
        let scale = self.core.cursor_scale_pct_at(cx, cy);
        let custom_gen = self.core.custom_cursor_generation();
        let custom = self.core.effective_custom_cursor().cloned();
        let hidden_shape = shape == Cursor::None;

        let Some(disp) = &mut self.display else {
            return;
        };
        let shape_changed = shape != disp.cursor_shape
            || scale != disp.cursor_scale_pct
            || (shape == Cursor::Custom && custom_gen != disp.cursor_custom_gen);
        if shape_changed {
            if let Some(cshm) = &disp.cursor_shm {
                let mut rgba = [0u8; 64 * 64 * 4];
                disp.cursor_hot = render_hw_cursor_shape_rgba_scaled(shape, custom.as_ref(), scale, &mut rgba);
                cshm.shared().write_bytes(0, &rgba);
            }
            disp.cursor_shape = shape;
            disp.cursor_scale_pct = scale;
            disp.cursor_custom_gen = custom_gen;
        }
        let (hx, hy) = disp.cursor_hot;

        let mut transport_failed = false;
        for out in &mut disp.outputs {
            if !out.hw_cursor {
                continue;
            }
            let lx = cx - out.x;
            let ly = cy - out.y;
            let inside = visible && !hidden_shape && lx >= 0 && ly >= 0 && (lx as u32) < out.width && (ly as u32) < out.height;
            if inside {
                let res = if out.hw_cursor_visible && !shape_changed {
                    disp.client.set_cursor(out.id, None, lx, ly, hx, hy)
                } else if let Some(cshm) = &disp.cursor_shm
                    && let Some(ccap) = lend(cshm.frame(), Rights::READ, 0)
                {
                    disp.client.set_cursor(out.id, Some(ccap), lx, ly, hx, hy)
                } else {
                    continue;
                };
                match res {
                    Ok(_) => out.hw_cursor_visible = true,
                    Err(CallError::Transport(_)) => {
                        transport_failed = true;
                        break;
                    }
                    Err(CallError::Error(_)) => {
                        out.hw_cursor = false;
                        out.hw_cursor_visible = false;
                    }
                }
            } else if out.hw_cursor_visible {
                match disp.client.set_cursor(out.id, None, i32::MIN, i32::MIN, 0, 0) {
                    Ok(_) => out.hw_cursor_visible = false,
                    Err(CallError::Transport(_)) => {
                        transport_failed = true;
                        break;
                    }
                    Err(CallError::Error(_)) => {
                        out.hw_cursor = false;
                        out.hw_cursor_visible = false;
                    }
                }
            }
        }
        if transport_failed {
            self.handle_display_gone();
        }
    }

    /// Drain all pending hardware input events from connected `silica.input.Device` rings.
    fn drain_inputs(&mut self) {
        let now_ns = silica_rt::clock().now();
        let all_hw_cursor = self.all_outputs_hw_cursor();
        let any_hw_cursor = self.any_output_hw_cursor();
        let mut cursor_touched = false;
        let mut broken_indices: Vec<usize> = Vec::new();

        for idx in 0..self.inputs.len() {
            loop {
                match self.inputs[idx].consumer.pop() {
                    Ok(Some(raw)) => {
                        if let Some(ev) = InputEvent::decode(raw) {
                            match ev {
                                InputEvent::Key { usage, down } => {
                                    let _ = self.core.handle_key(usage, down, now_ns);
                                    cursor_touched = true;
                                }
                                InputEvent::RelMotion { dx, dy } => {
                                    if !self.core.handle_locked_pointer_rel(i32::from(dx), i32::from(dy)) {
                                        self.core.handle_pointer_rel(i32::from(dx), i32::from(dy), all_hw_cursor);
                                        cursor_touched = true;
                                    }
                                }
                                InputEvent::AbsMotion { x, y } => {
                                    self.core.handle_pointer_abs(x, y, all_hw_cursor);
                                    cursor_touched = true;
                                }
                                InputEvent::Button { code, down } => {
                                    self.core.handle_pointer_button(code, down, now_ns);
                                    cursor_touched = true;
                                }
                                InputEvent::Wheel { dx, dy } => {
                                    self.core.handle_pointer_wheel(i32::from(dx), i32::from(dy));
                                }
                                InputEvent::Touch { slot: 0, phase, x, y } => {
                                    self.core.handle_pointer_abs(x, y, all_hw_cursor);
                                    if phase == 0 {
                                        self.core.handle_pointer_button(silica_input::BTN_LEFT, true, now_ns);
                                    } else if phase == 2 || phase == 3 {
                                        self.core.handle_pointer_button(silica_input::BTN_LEFT, false, now_ns);
                                    }
                                    cursor_touched = true;
                                }
                                InputEvent::Gesture { dx, dy, .. } => {
                                    self.core.handle_pointer_wheel(i32::from(dx), i32::from(dy));
                                }
                                InputEvent::Touch { .. } | InputEvent::Gamepad { .. } => {}
                            }
                        }
                    }
                    Ok(None) => {
                        if self.inputs[idx].consumer.sleep() {
                            break;
                        }
                    }
                    Err(_) => {
                        broken_indices.push(idx);
                        break;
                    }
                }
            }
        }

        for idx in broken_indices.into_iter().rev() {
            self.inputs.remove(idx);
        }

        self.flush_surface_events();
        self.notify_shell_if_pending();
        if cursor_touched && any_hw_cursor {
            self.update_hw_cursors();
        }
        if self.core.any_dirty() {
            self.flush_outputs();
        }
    }

    /// Publish latest level-triggered `SurfaceState` under each surface's seqlock,
    /// and push edge `UiEvent`s into its client-lent `Producer<16>` ring.
    fn flush_surface_events(&mut self) {
        const RESERVED_SLOTS: u32 = 16;
        const MAX_PENDING_CRITICAL: usize = 32;

        // Always sync the seqlock state slot for every live surface first so level-triggered
        // configure/focus/theme/accent/tile/closed state is never lost on ring overflow.
        for sr in &mut self.surfaces {
            if let Some(state) = self.core.latest_surface_state(sr.id) {
                sr.events.publish_state(state);
            }
        }

        let events = self.core.drain_surface_events();
        // First try draining any previously buffered critical events across all surfaces.
        for sr in &mut self.surfaces {
            if sr.pending_events.is_empty() {
                continue;
            }
            let ev_state = &mut sr.events;
            let mut pushed_any = false;
            while !sr.pending_events.is_empty() && ev_state.producer.room() > 0 {
                let ev = sr.pending_events.remove(0);
                if ev_state.producer.push(&ev.encode()).is_ok() {
                    pushed_any = true;
                } else {
                    sr.pending_events.insert(0, ev);
                    break;
                }
            }
            if pushed_any && ev_state.producer.wake_needed() {
                let _ = sys::signal(ev_state.wake.cap());
            }
        }

        if events.is_empty() {
            return;
        }
        for (sid, ev) in events {
            let Some(sr) = self.surfaces.iter_mut().find(|s| s.id == sid) else {
                continue;
            };
            let ev_state = &mut sr.events;
            let is_move = matches!(ev, UiEvent::PointerMove { .. });
            if is_move {
                // Drop redundant PointerMove whenever ring has < 16 free slots or critical events are backed up.
                if !sr.pending_events.is_empty() || ev_state.producer.room() < RESERVED_SLOTS {
                    continue;
                }
                if ev_state.producer.push(&ev.encode()).is_ok() && ev_state.producer.wake_needed() {
                    let _ = sys::signal(ev_state.wake.cap());
                }
            } else if sr.pending_events.is_empty() && ev_state.producer.room() > 0 {
                if ev_state.producer.push(&ev.encode()).is_ok() && ev_state.producer.wake_needed() {
                    let _ = sys::signal(ev_state.wake.cap());
                }
            } else {
                // Buffer critical events in a bounded pending queue. A `Configure`
                // carries the window's whole state, so the latest replaces any one
                // still pending and is never dropped.
                if matches!(ev, UiEvent::Configure { .. }) {
                    match sr.pending_events.iter_mut().find(|p| matches!(p, UiEvent::Configure { .. })) {
                        Some(pending) => *pending = ev,
                        None => sr.pending_events.push(ev),
                    }
                } else if sr.pending_events.len() < MAX_PENDING_CRITICAL {
                    sr.pending_events.push(ev);
                }
            }
        }
    }

    /// Wake the desktop shell if a global hotkey is queued or open windows changed.
    fn notify_shell_if_pending(&mut self) {
        if self.core.has_pending_hotkey()
            && let Some(wake) = &self.hotkey_wake
            && sys::signal(wake.cap()).is_err()
        {
            self.hotkey_wake = None;
        }
        self.notify_window_watchers();
    }

    fn notify_window_watchers(&mut self) {
        if self.core.take_windows_changed() {
            self.window_watchers.retain(|(_, note)| sys::signal(note.cap()).is_ok());
        }
    }

    /// Deliver pending `frame_done` notifications for all presented surfaces (including
    /// occluded and minimized surfaces so frame pacing never stalls).
    fn deliver_frame_done(&mut self) {
        let _ = self.core.take_frame_done_windows();
        for sr in &mut self.surfaces {
            if let Some(note) = sr.pending_frame_done.take() {
                let _ = sys::signal(note.cap());
            }
        }
    }

    /// Deliver `frame_done` notifications that were waiting on the in-flight VSync completion.
    fn deliver_inflight_frame_done(&mut self) {
        for note in self.inflight_frame_done.drain(..) {
            let _ = sys::signal(note.cap());
        }
    }

    /// Wake active `silica.ui.Screencast` consumers whose target just received a new frame.
    fn notify_screencasts(&mut self) {
        for sc in &mut self.screencasts {
            sc.dirty = true;
            if let Some(ref ready) = sc.ready {
                let _ = sys::signal(ready.cap());
            }
        }
    }

    /// Composite dirty rectangles directly into each read-lent scanout and present only
    /// damaged regions, paced by real v3 display VSync completion (`SIG_VSYNC_DONE`).
    fn flush_outputs(&mut self) {
        self.flush_outputs_inner(false);
    }

    fn flush_outputs_inner(&mut self, force_sync: bool) {
        if self.display.is_none() {
            self.deliver_frame_done();
            self.notify_screencasts();
            return;
        }
        if !force_sync && self.vsync_waiting {
            // Coalesce damage while the previous v3 display present batch is in flight;
            // `SIG_VSYNC_DONE` will immediately flush accumulated damage with zero wasted frames.
            return;
        }
        if !self.core.any_dirty() {
            // Nothing waits to be drawn: what was presented is on screen (or occluded/minimized).
            self.deliver_frame_done();
            self.core.mark_composited();
            self.signal_settled();
            return;
        }

        let start_ns = silica_rt::clock().now();
        self.core.update_startup(start_ns);
        let mut transport_failed = false;
        let mut armed_vsync = false;

        if let Some(disp) = &mut self.display {
            let surfaces = &self.surfaces;
            let mut present_list: Vec<(usize, Rect, Option<u32>)> = Vec::new();
            for (idx, out) in disp.outputs.iter_mut().enumerate() {
                if !self.core.output_dirty(idx) {
                    continue;
                }
                let width = out.width;
                let height = out.height;
                let hw_cursor = out.hw_cursor;
                // Zero-copy direct GPU scanout fast path: when an unoccluded fullscreen
                // surface has an imported GPU resource matching the output dimensions,
                // skip CPU composition and flip the GPU scanout plane directly.
                if disp.v3
                    && let Some(cand_sid) = self.core.direct_scanout_candidate(idx, hw_cursor)
                    && let Some(res_id) = surfaces
                        .iter()
                        .find(|s| s.id == cand_sid)
                        .and_then(|s| s.pixels.shown())
                        .filter(|p| p.width == width && p.height == height)
                        .and_then(SurfacePixels::gpu_res_id)
                {
                    let rects = self.core.consume_output_damage(idx);
                    for dirty in rects {
                        present_list.push((idx, dirty, Some(res_id)));
                    }
                    continue;
                }
                let fb = out.bgra.as_deref_mut().unwrap_or_else(|| out.scanout.words_mut());
                let dirty_rects = self.core.compose_output_rects(idx, fb, width, hw_cursor, |sid, sy, sx0, dst| {
                    surfaces.iter().find(|s| s.id == sid).and_then(|s| s.pixels.shown()).is_some_and(|p| p.read_row(sy, sx0, dst))
                });
                if dirty_rects.is_empty() {
                    continue;
                }

                for dirty in dirty_rects {
                    if let Some(bgra) = &out.bgra {
                        let rgbx = out.scanout.words_mut();
                        for row in dirty.y..dirty.bottom() {
                            let first = row as usize * width as usize + dirty.x as usize;
                            for i in first..first + dirty.w as usize {
                                let px = bgra[i];
                                rgbx[i] = (px & 0xff00_ff00) | ((px & 0xff) << 16) | ((px >> 16) & 0xff);
                            }
                        }
                    }
                    present_list.push((idx, dirty, None));
                }
            }

            let total_presents = present_list.len();
            for (p_idx, (idx, dirty, direct_gpu_res)) in present_list.into_iter().enumerate() {
                let is_last = p_idx + 1 == total_presents;
                let out = &disp.outputs[idx];
                let drect = DisplayRect { x: dirty.x as u32, y: dirty.y as u32, width: dirty.w, height: dirty.h };
                let offset = (u64::from(dirty.y as u32) * u64::from(out.width) + u64::from(dirty.x as u32)) * 4;
                let res = if disp.v3 {
                    let done = if is_last && !force_sync { lend(slots::EVENTS, Rights::WRITE, SIG_VSYNC_DONE) } else { None };
                    if let Some(gpu_res_id) = direct_gpu_res {
                        match disp.client.present_gpu(out.id, gpu_res_id, drect, done) {
                            Ok(_) => {
                                if is_last && !force_sync {
                                    armed_vsync = true;
                                }
                                Ok(())
                            }
                            Err(CallError::Error(_)) => {
                                // Software-only display (e.g. fbdisplay): mark dirty to repaint on CPU scanout.
                                self.core.mark_all_outputs_dirty();
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        if done.is_some() {
                            armed_vsync = true;
                        }
                        disp.client.present_output(out.id, drect, offset, out.width, done).map(|_| ())
                    }
                } else {
                    disp.client.present(drect, offset, out.width).map(|_| ())
                };
                if matches!(res, Err(CallError::Transport(_))) {
                    transport_failed = true;
                    armed_vsync = false;
                    break;
                }
            }
        }

        let elapsed_us = silica_rt::clock().now().saturating_sub(start_ns) / 1000;
        self.core.record_frame_us(elapsed_us);

        if transport_failed {
            self.vsync_waiting = false;
            self.deliver_inflight_frame_done();
            self.deliver_frame_done();
            self.handle_display_gone();
        } else if armed_vsync {
            // Defer `frame_done` delivery and `mark_composited` until `SIG_VSYNC_DONE` arrives
            // from the display driver (true VSync pacing with zero polling).
            self.vsync_waiting = true;
            let _ = self.core.take_frame_done_windows();
            for sr in &mut self.surfaces {
                if let Some(note) = sr.pending_frame_done.take() {
                    self.inflight_frame_done.push(note);
                }
            }
            self.notify_screencasts();
        } else {
            self.deliver_frame_done();
            self.core.mark_composited();
            self.signal_settled();
            self.notify_screencasts();
        }
        self.notify_window_watchers();
    }

    /// Signal every `watch_settled` waiter once every window on screen shows
    /// its latest state.
    fn signal_settled(&mut self) {
        if self.settled_waiters.is_empty() || self.core.unsettled() != 0 {
            return;
        }
        for (_, note) in self.settled_waiters.drain(..) {
            let _ = sys::signal(note.cap());
        }
    }

    /// Answer `silica.ui.A11y::snapshot` directly from the cached root tree + client-pushed
    /// subtrees (strictly non-blocking: zero outbound IPC calls to client apps).
    fn answer_a11y_snapshot(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let req = match SnapshotRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(e) => return status_reply(reply, reply_caps, SnapshotRequest::ORDINAL, a11y::VERSION, refusal(e)),
        };
        let tree = self.core.ensure_a11y_tree();
        let (page, total, generation) = tree.snapshot_page(req.start_index, PART_BYTES);
        let wire_nodes: Vec<a11y::Node<'_>> = page.iter().map(A11yNode::to_wire).collect();
        let rep = SnapshotReply { nodes: Array::new(&wire_nodes), total, generation };
        match rep.encode_message(reply, reply_caps) {
            Ok(n) => n,
            Err(_) => status_reply(reply, reply_caps, SnapshotRequest::ORDINAL, a11y::VERSION, Status::ReplyTooLarge),
        }
    }

    fn answer_windows(
        &mut self,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        if !caller.has(scope::COMPOSITOR_SHELL) {
            return status_reply(reply, reply_caps, WindowsRequest::ORDINAL, comp_proto::VERSION, Status::PermissionDenied);
        }
        if let Err(e) = WindowsRequest::decode_message(request, caps) {
            return status_reply(reply, reply_caps, WindowsRequest::ORDINAL, comp_proto::VERSION, refusal(e));
        }
        self.reap_revoked_surfaces();
        let list: Vec<WindowInfo<'_>> = self
            .core
            .application_windows()
            .map(|w| WindowInfo {
                surface_id: w.id,
                app_id: w.app_id.as_str(),
                title: w.title.as_str(),
                focused: w.focused,
                minimized: w.tile == Tile::Minimized,
                tile: w.tile.raw(),
                x: w.rect.x,
                y: w.rect.y,
                width: w.rect.w,
                height: w.rect.h,
            })
            .collect();
        let rep = WindowsReply { windows: Array::new(&list) };
        rep.encode_message(reply, reply_caps)
            .unwrap_or_else(|_| status_reply(reply, reply_caps, WindowsRequest::ORDINAL, comp_proto::VERSION, Status::ReplyTooLarge))
    }

    fn answer_clipboard_types(
        &mut self,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        if let Err(e) = ClipboardTypesRequest::decode_message(request, caps) {
            return status_reply(reply, reply_caps, ClipboardTypesRequest::ORDINAL, surface::VERSION, refusal(e));
        }
        let sid = self.active_surface_id;
        match self.core.clipboard_types(sid) {
            Ok(types) => {
                let refs: Vec<&str> = types.iter().map(String::as_str).collect();
                let rep = ClipboardTypesReply { mime_types: Array::new(&refs) };
                rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                    status_reply(reply, reply_caps, ClipboardTypesRequest::ORDINAL, surface::VERSION, Status::ReplyTooLarge)
                })
            }
            Err(e) => encode_error_reply(reply, reply_caps, ClipboardTypesRequest::ORDINAL, surface::VERSION, &e).unwrap_or(0),
        }
    }

    fn answer_drag_types(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        if let Err(e) = DragTypesRequest::decode_message(request, caps) {
            return status_reply(reply, reply_caps, DragTypesRequest::ORDINAL, surface::VERSION, refusal(e));
        }
        let sid = self.active_surface_id;
        match self.core.drag_types(sid) {
            Ok(types) => {
                let refs: Vec<&str> = types.iter().map(String::as_str).collect();
                let rep = DragTypesReply { mime_types: Array::new(&refs) };
                rep.encode_message(reply, reply_caps)
                    .unwrap_or_else(|_| status_reply(reply, reply_caps, DragTypesRequest::ORDINAL, surface::VERSION, Status::ReplyTooLarge))
            }
            Err(e) => encode_error_reply(reply, reply_caps, DragTypesRequest::ORDINAL, surface::VERSION, &e).unwrap_or(0),
        }
    }

    /// Clean shutdown on `silica_rt::END`.
    fn shutdown(&mut self) -> ! {
        self.screencasts.clear();
        self.surfaces.clear();
        self.inputs.clear();
        self.display = None;
        self.hotkey_wake = None;
        self.window_watchers.clear();
        silica_rt::exit(0)
    }
}

impl comp_proto::Server<Handle> for CompositorService {
    fn create_window<'a>(
        &'a mut self,
        title: &'a str,
        role: SurfaceRole,
        width: u32,
        height: u32,
        min_width: u32,
        min_height: u32,
        ring: Handle,
        events: Handle,
        ring_version: u32,
    ) -> Result<CreateWindowReply<Handle>, CompError> {
        // Whose window this is comes from the capability, never the request:
        // an application's from its `app_grant`; one with no application
        // only for the shell's own surfaces.
        let app_id = match self.active_app {
            Some(i) => self.apps.name(i).map(String::from).ok_or(CompError::NoIdentity)?,
            None if scope::has(self.active_badge, scope::COMPOSITOR_SHELL) && matches!(role, SurfaceRole::Login | SurfaceRole::Overlay) => {
                String::new()
            }
            None => return Err(CompError::NoIdentity),
        };
        if ring_version != EVENT_RING_VERSION {
            return Err(CompError::Unsupported);
        }
        self.reap_revoked_surfaces();
        if self.surfaces.len() >= MAX_SURFACES {
            return Err(CompError::TooManySurfaces);
        }
        let events = SurfaceEvents::lend(ring, events).ok_or(CompError::BadMemory)?;
        let w = width.clamp(1, MAX_SURFACE_DIM);
        let h = height.clamp(1, MAX_SURFACE_DIM);
        let min = (min_width.min(MAX_SURFACE_DIM), min_height.min(MAX_SURFACE_DIM));
        let surface_id = self.core.create_surface_with_min(title, &app_id, role, w, h, min).ok_or(CompError::TooManySurfaces)?;
        self.surfaces.push(SurfaceRuntime {
            id: surface_id,
            pixels: SurfaceBuffers::new(),
            events,
            pending_events: Vec::new(),
            pending_frame_done: None,
            active_release_note: None,
            pending_gpu_present: None,
        });
        // The window's first `Configure` is in its seqlock & ring before the reply.
        self.flush_surface_events();
        let badge = BADGE_CHILD_BIT | u64::from(surface_id);
        let surface = Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(CreateWindowReply { surface, surface_id })
    }

    fn create_panel(
        &mut self,
        anchor: Anchor,
        exclusive_zone: u32,
        width: u32,
        height: u32,
        ring: Handle,
        events: Handle,
        ring_version: u32,
    ) -> Result<CreatePanelReply<Handle>, CompError> {
        if ring_version != EVENT_RING_VERSION {
            return Err(CompError::Unsupported);
        }
        self.reap_revoked_surfaces();
        if self.surfaces.len() >= MAX_SURFACES {
            return Err(CompError::TooManySurfaces);
        }
        let events = SurfaceEvents::lend(ring, events).ok_or(CompError::BadMemory)?;
        let w = width.clamp(1, MAX_SURFACE_DIM);
        let h = height.clamp(1, MAX_SURFACE_DIM);
        let surface_id = self.core.create_panel(anchor, exclusive_zone, w, h).ok_or(CompError::TooManySurfaces)?;
        self.surfaces.push(SurfaceRuntime {
            id: surface_id,
            pixels: SurfaceBuffers::new(),
            events,
            pending_events: Vec::new(),
            pending_frame_done: None,
            active_release_note: None,
            pending_gpu_present: None,
        });
        self.flush_surface_events();
        let badge = BADGE_CHILD_BIT | u64::from(surface_id);
        let surface = Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(CreatePanelReply { surface, surface_id })
    }

    fn create_popup(
        &mut self,
        parent_id: u32,
        anchor_x: i32,
        anchor_y: i32,
        width: u32,
        height: u32,
        ring: Handle,
        events: Handle,
        ring_version: u32,
    ) -> Result<CreatePopupReply<Handle>, CompError> {
        if ring_version != EVENT_RING_VERSION {
            return Err(CompError::Unsupported);
        }
        // Trust boundary: a surface-scoped app may only anchor a popup to a window owned by its own app identity.
        let is_shell = scope::has(self.active_badge, scope::COMPOSITOR_SHELL);
        let parent_app = self.core.window(parent_id).map(|w| w.app_id.as_str()).ok_or(CompError::Unsupported)?;
        if !is_shell {
            let caller_app = self.active_app.and_then(|i| self.apps.name(i)).ok_or(CompError::NoIdentity)?;
            if !parent_app.eq_ignore_ascii_case(caller_app) {
                return Err(CompError::NoIdentity);
            }
        }
        self.reap_revoked_surfaces();
        if self.surfaces.len() >= MAX_SURFACES {
            return Err(CompError::TooManySurfaces);
        }
        let events = SurfaceEvents::lend(ring, events).ok_or(CompError::BadMemory)?;
        let w = width.clamp(1, MAX_SURFACE_DIM);
        let h = height.clamp(1, MAX_SURFACE_DIM);
        let surface_id = self.core.create_popup(parent_id, anchor_x, anchor_y, w, h).ok_or(CompError::TooManySurfaces)?;
        self.surfaces.push(SurfaceRuntime {
            id: surface_id,
            pixels: SurfaceBuffers::new(),
            events,
            pending_events: Vec::new(),
            pending_frame_done: None,
            active_release_note: None,
            pending_gpu_present: None,
        });
        self.flush_surface_events();
        let badge = BADGE_CHILD_BIT | u64::from(surface_id);
        let surface = Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(CreatePopupReply { surface, surface_id })
    }

    fn set_accent(&mut self, accent: u32) -> Result<SetAccentReply, CompError> {
        self.core.set_accent(accent.min(7) as u8);
        self.flush_surface_events();
        self.flush_outputs();
        Ok(SetAccentReply {})
    }

    fn app_grant<'a>(&'a mut self, app_id: &'a str) -> Result<AppGrantReply<Handle>, CompError> {
        let (index, added) = self.apps.grant(app_id).map_err(|e| match e {
            GrantError::BadAppId => CompError::BadAppId,
            GrantError::Full => CompError::TooManyApps,
        })?;
        if added {
            // Kept before the capability exists, so no capability ever names
            // an index a restarted compositor does not know.
            match &self.keep {
                Some(keep) => keep.write_bytes(0, &self.apps.encode()),
                // Without its kept page the compositor cannot promise an
                // index names the same application after a restart.
                None => return Err(CompError::Unsupported),
            }
        }
        let badge = BADGE_CHILD_BIT | BADGE_APP_BIT | index as u64;
        let compositor = Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(AppGrantReply { compositor })
    }

    fn displays<'a>(&'a mut self) -> DisplaysReply<'a> {
        self.idl_displays.clear();
        for o in self.core.outputs() {
            self.idl_displays.push(DisplayInfo {
                id: o.id,
                x: o.x,
                y: o.y,
                width: o.width,
                height: o.height,
                refresh_mhz: o.refresh_mhz,
                primary: o.primary,
            });
        }
        DisplaysReply { displays: Array::new(&self.idl_displays), theme: theme_to_wire(self.core.theme_kind()) }
    }

    fn set_theme(&mut self, theme: WireTheme) -> Result<SetThemeReply, CompError> {
        self.core.set_theme(wire_to_theme(theme));
        self.flush_surface_events();
        self.flush_outputs();
        Ok(SetThemeReply {})
    }

    fn set_locked(&mut self, locked: bool) -> Result<SetLockedReply, CompError> {
        self.core.set_locked(locked);
        self.flush_surface_events();
        self.flush_outputs();
        Ok(SetLockedReply {})
    }

    fn stats(&mut self) -> StatsReply {
        self.reap_revoked_surfaces();
        let s = self.core.stats();
        StatsReply {
            stats: WireStats {
                frames_rendered: s.frames_rendered,
                idle_wakeups: s.idle_wakeups,
                last_frame_us: s.last_frame_us,
                damage_pixels: s.damage_pixels,
                open_surfaces: self.core.windows().len() as u32,
                theme: theme_to_wire(self.core.theme_kind()),
                locked: self.core.is_locked(),
            },
        }
    }

    fn capture_frame(&mut self, output: u32, pixels: Handle) -> Result<CaptureFrameReply, CompError> {
        if self.core.any_dirty() {
            self.flush_outputs_inner(true);
        }
        let disp = self.display.as_mut().ok_or(CompError::NoDisplay)?;
        let out = disp.outputs.iter_mut().find(|o| o.id == output).ok_or(CompError::NoDisplay)?;
        let required_bytes =
            (out.width as usize).checked_mul(out.height as usize).and_then(|n| n.checked_mul(4)).ok_or(CompError::BadMemory)?;

        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, pixels.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(rw)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= required_bytes) =>
            {
                s.bits
            }
            _ => return Err(CompError::BadMemory),
        };
        let lent = mem::Lent::map(pixels.cap(), bits, rw).map_err(|_| CompError::BadMemory)?;
        let dst = lent.region();

        const CHUNK_PX: usize = 512;
        let mut raw = [0u8; CHUNK_PX * 4];
        let total_px = (out.width as usize) * (out.height as usize);
        let fb = out.bgra.as_deref().unwrap_or_else(|| out.scanout.words_mut());
        let mut done = 0usize;
        while done < total_px {
            let n = (total_px - done).min(CHUNK_PX);
            for i in 0..n {
                let bytes = fb[done + i].to_le_bytes();
                let o = i * 4;
                raw[o] = bytes[0];
                raw[o + 1] = bytes[1];
                raw[o + 2] = bytes[2];
                raw[o + 3] = bytes[3];
            }
            dst.write_bytes(done * 4, &raw[..n * 4]);
            done += n;
        }
        Ok(CaptureFrameReply { width: out.width, height: out.height, stride: out.width })
    }

    fn open_a11y(&mut self) -> Result<OpenA11yReply<Handle>, CompError> {
        let badge = BADGE_CHILD_BIT | BADGE_A11Y_BIT;
        let a11y = Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(OpenA11yReply { a11y })
    }

    fn inject_input(&mut self, kind: u32, code: u32, value_a: i32, value_b: i32) -> Result<InjectInputReply, CompError> {
        let now_ns = silica_rt::clock().now();
        let all_hw_cursor = self.all_outputs_hw_cursor();
        let any_hw_cursor = self.any_output_hw_cursor();
        let mut cursor_touched = false;
        match kind {
            0 => {
                let _ = self.core.handle_key(code as u16, value_a != 0, now_ns);
                cursor_touched = true;
            }
            1 => {
                self.core.handle_pointer_rel(value_a, value_b, all_hw_cursor);
                cursor_touched = true;
            }
            2 => {
                self.core.handle_pointer_move(value_a, value_b, all_hw_cursor);
                cursor_touched = true;
            }
            3 => {
                self.core.handle_pointer_button(code as u16, value_a != 0, now_ns);
                cursor_touched = true;
            }
            4 => {
                self.core.handle_pointer_wheel(value_a, value_b);
            }
            5 => {
                self.core.handle_pointer_wheel_120(value_a, value_b);
            }
            6 => {
                if let Some(c) = char::from_u32(code) {
                    let mut buf = [0u8; 4];
                    self.core.commit_text(c.encode_utf8(&mut buf));
                }
            }
            _ => return Err(CompError::Unsupported),
        }
        self.flush_surface_events();
        self.notify_shell_if_pending();
        if cursor_touched && any_hw_cursor {
            self.update_hw_cursors();
        }
        if self.core.any_dirty() {
            self.flush_outputs();
        }
        Ok(InjectInputReply {})
    }

    fn settled(&mut self) -> SettledReply {
        SettledReply { unsettled: self.core.unsettled() }
    }

    fn watch_settled(&mut self, note: Handle) -> Result<WatchSettledReply, CompError> {
        match sys::inspect_slot(slots::SPACE, note.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {}
            _ => return Err(CompError::BadMemory),
        }
        let badge = self.active_badge;
        self.settled_waiters.retain(|(b, _)| *b != badge);
        self.settled_waiters.push((badge, note));
        self.flush_outputs();
        Ok(WatchSettledReply {})
    }

    fn windows<'a>(&'a mut self) -> WindowsReply<'a> {
        // Handled directly in `Events::call` via `answer_windows`.
        WindowsReply { windows: Array::new(&[]) }
    }

    fn watch_windows(&mut self, note: Handle) -> Result<WatchWindowsReply, CompError> {
        match sys::inspect_slot(slots::SPACE, note.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {}
            _ => return Err(CompError::BadMemory),
        }
        let badge = self.active_badge;
        self.window_watchers.retain(|(b, _)| *b != badge);
        if self.window_watchers.len() >= 16 {
            self.window_watchers.remove(0);
        }
        self.window_watchers.push((badge, note));
        Ok(WatchWindowsReply {})
    }

    fn control_window(&mut self, surface_id: u32, action: WindowAction) -> Result<ControlWindowReply, CompError> {
        let now_ns = silica_rt::clock().now();
        self.core.control_window(surface_id, action, now_ns)?;
        self.flush_surface_events();
        self.flush_outputs();
        Ok(ControlWindowReply {})
    }

    fn set_keyboard_layout<'a>(&'a mut self, layout_id: &'a str) -> Result<SetKeyboardLayoutReply, CompError> {
        self.core.set_keyboard_layout(layout_id);
        Ok(SetKeyboardLayoutReply {})
    }

    fn poll_hotkey(&mut self, note: Option<Handle>) -> PollHotkeyReply {
        if let Some(n) = note
            && matches!(sys::inspect_slot(slots::SPACE, n.cap().0), Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE))
        {
            self.hotkey_wake = Some(n);
        }
        PollHotkeyReply { hotkey: self.core.take_hotkey() }
    }

    fn variable_mode(&mut self, output: u32) -> comp_proto::VariableModeReply {
        comp_proto::VariableModeReply {
            supported: self.display.as_ref().is_some_and(|d| d.variable && d.outputs.iter().any(|o| o.id == output)),
        }
    }

    fn select_mode(&mut self, output: u32, width: u32, height: u32) -> Result<comp_proto::SelectModeReply, CompError> {
        let d = self.display.as_mut().ok_or(CompError::NoDisplay)?;
        let o = d.outputs.iter().find(|o| o.id == output).ok_or(CompError::NoDisplay)?;
        let pixels = o.scanout.lend().map_err(|_| CompError::BadMemory)?;
        d.client.select_mode(output, pixels, width, height).map_err(|_| CompError::Unsupported)?;
        self.refresh_modes();
        if !self.core.outputs().iter().any(|o| o.id == output && o.width == width && o.height == height) {
            return Err(CompError::NoDisplay);
        }
        Ok(comp_proto::SelectModeReply {})
    }

    fn set_scale(&mut self, percent: u32) -> Result<comp_proto::SetScaleReply, CompError> {
        if !(100..=400).contains(&percent) {
            return Err(CompError::Unsupported);
        }
        self.scale_pct = percent;
        if let Some(d) = &self.display {
            for o in &d.outputs {
                self.core.set_output_scale(o.id, percent);
            }
        }
        self.flush_surface_events();
        self.flush_outputs();
        Ok(comp_proto::SetScaleReply {})
    }

    fn set_reduce_transparency(&mut self, enabled: bool) -> Result<SetReduceTransparencyReply, CompError> {
        self.core.set_reduce_transparency(enabled);
        self.flush_outputs();
        Ok(SetReduceTransparencyReply {})
    }

    fn displays_v2<'a>(&'a mut self) -> DisplaysV2Reply<'a> {
        self.idl_displays_v2.clear();
        for o in self.core.outputs() {
            self.idl_displays_v2.push(DisplayInfoV2 {
                id: o.id,
                x: o.x,
                y: o.y,
                width: o.width,
                height: o.height,
                refresh_mhz: o.refresh_mhz,
                primary: o.primary,
                scale_pct: o.effective_scale_pct(),
            });
        }
        DisplaysV2Reply { displays: Array::new(&self.idl_displays_v2), theme: theme_to_wire(self.core.theme_kind()) }
    }

    fn create_popup_v2(
        &mut self,
        parent_id: u32,
        anchor_x: i32,
        anchor_y: i32,
        anchor_w: u32,
        anchor_h: u32,
        width: u32,
        height: u32,
        grab: bool,
        activate: bool,
        ring: Handle,
        events: Handle,
        ring_version: u32,
    ) -> Result<CreatePopupV2Reply<Handle>, CompError> {
        if ring_version != EVENT_RING_VERSION {
            return Err(CompError::Unsupported);
        }
        let is_shell = scope::has(self.active_badge, scope::COMPOSITOR_SHELL);
        let parent_app = self.core.window(parent_id).map(|w| w.app_id.as_str()).ok_or(CompError::Unsupported)?;
        if !is_shell {
            let caller_app = self.active_app.and_then(|i| self.apps.name(i)).ok_or(CompError::NoIdentity)?;
            if !parent_app.eq_ignore_ascii_case(caller_app) {
                return Err(CompError::NoIdentity);
            }
        }
        self.reap_revoked_surfaces();
        if self.surfaces.len() >= MAX_SURFACES {
            return Err(CompError::TooManySurfaces);
        }
        let events = SurfaceEvents::lend(ring, events).ok_or(CompError::BadMemory)?;
        let w = width.clamp(1, MAX_SURFACE_DIM);
        let h = height.clamp(1, MAX_SURFACE_DIM);
        let surface_id = self
            .core
            .create_popup_v2(parent_id, anchor_x, anchor_y, anchor_w, anchor_h, w, h, grab, activate)
            .ok_or(CompError::TooManySurfaces)?;
        self.surfaces.push(SurfaceRuntime {
            id: surface_id,
            pixels: SurfaceBuffers::new(),
            events,
            pending_events: Vec::new(),
            pending_frame_done: None,
            active_release_note: None,
            pending_gpu_present: None,
        });
        self.flush_surface_events();
        let badge = BADGE_CHILD_BIT | u64::from(surface_id);
        let surface = Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(CreatePopupV2Reply { surface, surface_id })
    }

    fn open_screencast(&mut self, target_surface_id: u32, output_id: u32, watch: Handle) -> Result<OpenScreencastReply<Handle>, CompError> {
        self.reap_revoked_surfaces();
        if self.screencasts.len() >= MAX_SCREENCASTS {
            return Err(CompError::TooManySurfaces);
        }
        match sys::inspect_slot(slots::SPACE, watch.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification => {}
            _ => return Err(CompError::BadMemory),
        }
        let (target_kind, target_id) = if target_surface_id != 0 {
            if self.core.window(target_surface_id).is_none_or(|w| w.phase.is_dead()) {
                return Err(CompError::UnknownSurface);
            }
            (1u32, target_surface_id)
        } else {
            if !self.core.outputs().iter().any(|o| o.id == output_id) {
                return Err(CompError::NoDisplay);
            }
            (0u32, output_id)
        };
        let id = self.next_screencast_id;
        self.next_screencast_id = self.next_screencast_id.wrapping_add(1).max(1);
        let _watch_notice = watch_gone(watch.cap());
        self.screencasts.push(ScreencastStream {
            id,
            target_kind,
            target_id,
            _watch_notice,
            watch,
            buffer: None,
            ready: None,
            seq: 0,
            dirty: true,
            cached_title: String::new(),
        });
        let badge = BADGE_CHILD_BIT | BADGE_SCREENCAST_BIT | u64::from(id);
        let stream = Handle::mint(ENDPOINT, Rights(Rights::WRITE.0 | Rights::GRANT.0), badge);
        Ok(OpenScreencastReply { stream })
    }

    fn inject_ime<'a>(
        &'a mut self,
        kind: u32,
        text: &'a str,
        cursor_start: u32,
        cursor_end: u32,
        delete_before: u32,
        delete_after: u32,
    ) -> Result<InjectImeReply, CompError> {
        self.core.inject_ime(kind, text, cursor_start, cursor_end, delete_before, delete_after)?;
        self.flush_surface_events();
        Ok(InjectImeReply {})
    }

    fn set_privacy_indicators(
        &mut self,
        camera: bool,
        microphone: bool,
        screen_share: bool,
    ) -> Result<SetPrivacyIndicatorsReply, CompError> {
        self.core.set_privacy_indicators(camera, microphone, screen_share);
        if self.core.any_dirty() {
            self.flush_outputs();
        }
        Ok(SetPrivacyIndicatorsReply {})
    }
}

impl surface::Server<Handle> for CompositorService {
    fn attach(&mut self, pixels: Handle, width: u32, height: u32, stride: u32) -> Result<AttachReply, SurfError> {
        let sid = self.active_surface_id;
        if width == 0 || height == 0 || width > MAX_SURFACE_DIM || height > MAX_SURFACE_DIM || stride < width || stride > MAX_SURFACE_DIM {
            return Err(SurfError::InvalidSize);
        }
        // Only the size the compositor configured (and the client acknowledged):
        // refused before anything changes, so the buffers on screen stay.
        self.core.check_attach(sid, width, height)?;
        let bits = lent_frame_bits(&pixels, stride, height)?;
        let Some(sr) = self.surfaces.iter_mut().find(|s| s.id == sid) else {
            return Err(SurfError::Closed);
        };
        // Release the old lent mappings (front and back) first so their virtual
        // address ranges are immediately reused for the resized frame.
        sr.pixels = SurfaceBuffers::new();
        let mapped = mem::Lent::map(pixels.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let _notice = watch_gone(pixels.cap());
        sr.pixels.attach(SurfacePixels { _notice, frame: pixels, mapped, gpu_buf: None, width, height, stride });
        self.core.attach_surface(sid, width, height, stride)?;
        Ok(AttachReply {})
    }

    fn attach_back(&mut self, pixels: Handle) -> Result<AttachBackReply, SurfError> {
        let sid = self.active_surface_id;
        let Some(sr) = self.surfaces.iter_mut().find(|s| s.id == sid) else {
            return Err(SurfError::Closed);
        };
        let Some(front) = sr.pixels.front() else {
            return Err(SurfError::NotAttached);
        };
        let (width, height, stride) = (front.width, front.height, front.stride);
        let bits = lent_frame_bits(&pixels, stride, height)?;
        let mapped = mem::Lent::map(pixels.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let _notice = watch_gone(pixels.cap());
        let shown_back = sr.pixels.shown_index() == 1;
        drop(sr.pixels.attach_back(SurfacePixels { _notice, frame: pixels, mapped, gpu_buf: None, width, height, stride })?);
        if shown_back {
            // The frame on screen changed: recomposite the whole surface.
            self.core.show_surface(sid, &[]);
            self.flush_outputs();
        }
        Ok(AttachBackReply {})
    }

    fn present<'a>(
        &'a mut self,
        damage: Array<'a, SurfRect>,
        frame_done: Option<Handle>,
        buffer: u32,
        drawn_for: u64,
    ) -> Result<PresentReply, SurfError> {
        let sid = self.active_surface_id;
        let Some(sr) = self.surfaces.iter_mut().find(|s| s.id == sid) else {
            return Err(SurfError::Closed);
        };
        if sr.pixels.drop_dead(SurfacePixels::is_alive) && sr.pixels.front().is_none() {
            self.core.detach_surface(sid);
            return Err(SurfError::NotAttached);
        }
        sr.pixels.check_commit(buffer)?;
        if let Some(note) = frame_done {
            match sys::inspect_slot(slots::SPACE, note.cap().0) {
                Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {
                    sr.pending_frame_done = Some(note);
                }
                _ => return Err(SurfError::BadMemory),
            }
        }
        // From here on only `buffer` is read: the other is the client's to draw into.
        sr.pixels.commit(buffer)?;
        let mut rects = Vec::new();
        for r in damage.iter().take(32) {
            if r.width > 0 && r.height > 0 {
                rects.push(Rect::new(r.x, r.y, r.width, r.height));
            }
        }
        self.core.present_surface(sid, &rects, drawn_for)?;
        self.flush_surface_events();
        self.flush_outputs();
        Ok(PresentReply {})
    }

    fn set_window_title<'a>(&'a mut self, title: &'a str) -> Result<SetWindowTitleReply, SurfError> {
        let sid = self.active_surface_id;
        if !self.core.set_surface_title(sid, title) {
            return Err(SurfError::Closed);
        }
        self.notify_window_watchers();
        Ok(SetWindowTitleReply {})
    }

    fn set_regions<'a>(
        &'a mut self,
        drag: Array<'a, SurfRect>,
        controls: Array<'a, SurfRect>,
        material: Array<'a, SurfMaterialRegion>,
    ) -> Result<SetRegionsReply, SurfError> {
        let sid = self.active_surface_id;
        let drag_rects: Vec<Rect> = drag
            .iter()
            .take(MAX_CLIENT_REGIONS)
            .filter(|r| r.width > 0 && r.height > 0)
            .map(|r| Rect::new(r.x, r.y, r.width, r.height))
            .collect();
        let ctrl_rects: Vec<Rect> = controls
            .iter()
            .take(MAX_CLIENT_REGIONS)
            .filter(|r| r.width > 0 && r.height > 0)
            .map(|r| Rect::new(r.x, r.y, r.width, r.height))
            .collect();
        let mat_specs: Vec<MaterialRegionSpec> = material
            .iter()
            .take(MAX_CLIENT_REGIONS)
            .filter(|m| m.width > 0 && m.height > 0)
            .map(|m| MaterialRegionSpec {
                rect: Rect::new(m.x, m.y, m.width, m.height),
                radius: m.radius,
                kind: wire_to_material_kind(m.kind),
            })
            .collect();
        if !self.core.set_regions(sid, drag_rects, ctrl_rects, mat_specs) {
            return Err(SurfError::Closed);
        }
        Ok(SetRegionsReply {})
    }

    fn set_a11y_tree(&mut self, tree: Handle, len: u32, generation: u64) -> Result<SetA11yTreeReply, SurfError> {
        let sid = self.active_surface_id;
        let byte_len = len as usize;
        if byte_len > MAX_PUSHED_A11Y_BYTES {
            return Err(SurfError::InvalidSize);
        }
        let bits = match sys::inspect_slot(slots::SPACE, tree.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(Rights::READ)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(tree.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let mut buf = Vec::new();
        if buf.try_reserve_exact(byte_len).is_err() {
            return Err(SurfError::BadMemory);
        }
        buf.resize(byte_len, 0);
        lent.region().read_bytes(0, &mut buf);
        let Some(nodes) = decode_a11y_frame(&buf) else {
            return Err(SurfError::InvalidSize);
        };
        if !self.core.set_pushed_a11y(sid, nodes, generation) {
            return Err(SurfError::Closed);
        }
        Ok(SetA11yTreeReply {})
    }

    fn ack_configure(&mut self, serial: u64) -> Result<AckConfigureReply, SurfError> {
        self.core.ack_configure(self.active_surface_id, serial)?;
        Ok(AckConfigureReply {})
    }

    fn request_action(&mut self, tile: Tile, close: bool) -> Result<RequestActionReply, SurfError> {
        let sid = self.active_surface_id;
        let now_ns = silica_rt::clock().now();
        if close {
            if let Some(pos) = self.surfaces.iter().position(|s| s.id == sid) {
                self.surfaces.remove(pos);
            }
            if !self.core.remove_surface(sid) {
                return Err(SurfError::Closed);
            }
            self.flush_surface_events();
            self.flush_outputs();
            return Ok(RequestActionReply {});
        }
        if !self.core.request_surface_action(sid, tile, false, now_ns) {
            return Err(SurfError::Closed);
        }
        self.flush_surface_events();
        self.flush_outputs();
        Ok(RequestActionReply {})
    }

    fn set_cursor(&mut self, cursor: Cursor) -> Result<SetCursorReply, SurfError> {
        let sid = self.active_surface_id;
        let all_hw = self.all_outputs_hw_cursor();
        if !self.core.set_surface_cursor(sid, cursor, all_hw) {
            return Err(SurfError::Closed);
        }
        if self.any_output_hw_cursor() {
            self.update_hw_cursors();
        }
        if self.core.any_dirty() {
            self.flush_outputs();
        }
        Ok(SetCursorReply {})
    }

    fn clipboard_set<'a>(&'a mut self, text: &'a str) -> Result<ClipboardSetReply, SurfError> {
        let sid = self.active_surface_id;
        self.core.clipboard_set(sid, text)?;
        self.clear_lazy_clipboard();
        Ok(ClipboardSetReply {})
    }

    fn clipboard_get<'a>(&'a mut self) -> Result<ClipboardGetReply<'a>, SurfError> {
        let sid = self.active_surface_id;
        let text = self.core.clipboard_get(sid)?;
        Ok(ClipboardGetReply { text })
    }

    fn clipboard_offer<'a>(
        &'a mut self,
        mime_types: Array<'a, &'a str>,
        payload: Handle,
        len: u32,
    ) -> Result<ClipboardOfferReply, SurfError> {
        let sid = self.active_surface_id;
        let byte_len = len as usize;
        if byte_len > MAX_CLIPBOARD_OFFER_BYTES {
            return Err(SurfError::InvalidSize);
        }
        let bits = match sys::inspect_slot(slots::SPACE, payload.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(Rights::READ)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(payload.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let mut buf = Vec::new();
        if buf.try_reserve_exact(byte_len).is_err() {
            return Err(SurfError::BadMemory);
        }
        buf.resize(byte_len, 0);
        lent.region().read_bytes(0, &mut buf);
        let types: Vec<String> = mime_types.iter().take(8).map(String::from).collect();
        self.core.clipboard_offer(sid, types, buf)?;
        self.clear_lazy_clipboard();
        Ok(ClipboardOfferReply {})
    }

    fn clipboard_types<'a>(&'a mut self) -> Result<ClipboardTypesReply<'a>, SurfError> {
        // Handled directly in `Events::call` via `answer_clipboard_types`.
        Ok(ClipboardTypesReply { mime_types: Array::new(&[]) })
    }

    fn clipboard_read<'a>(&'a mut self, mime_type: &'a str, dst: Handle) -> Result<ClipboardReadReply, SurfError> {
        let sid = self.active_surface_id;
        let bytes = self.core.clipboard_read(sid, mime_type)?;
        let byte_len = bytes.len();
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, dst.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(rw)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(dst.cap(), bits, rw).map_err(|_| SurfError::BadMemory)?;
        lent.region().write_bytes(0, bytes);
        Ok(ClipboardReadReply { len: byte_len as u32 })
    }

    fn start_drag<'a>(&'a mut self, mime_types: Array<'a, &'a str>, payload: Handle, len: u32) -> Result<StartDragReply, SurfError> {
        let sid = self.active_surface_id;
        let byte_len = len as usize;
        if byte_len > MAX_CLIPBOARD_OFFER_BYTES {
            return Err(SurfError::InvalidSize);
        }
        let bits = match sys::inspect_slot(slots::SPACE, payload.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(Rights::READ)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(payload.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let mut buf = Vec::new();
        if buf.try_reserve_exact(byte_len).is_err() {
            return Err(SurfError::BadMemory);
        }
        buf.resize(byte_len, 0);
        lent.region().read_bytes(0, &mut buf);
        let types: Vec<String> = mime_types.iter().take(8).map(String::from).collect();
        self.core.start_drag(sid, types, buf)?;
        Ok(StartDragReply {})
    }

    fn set_text_input<'a>(
        &'a mut self,
        enabled: bool,
        cursor_x: i32,
        cursor_y: i32,
        cursor_h: u32,
        surrounding: &'a str,
    ) -> Result<SetTextInputReply, SurfError> {
        let sid = self.active_surface_id;
        self.core.set_text_input(sid, enabled, cursor_x, cursor_y, cursor_h, surrounding)?;
        Ok(SetTextInputReply {})
    }

    fn set_custom_cursor(
        &mut self,
        pixels: Handle,
        width: u32,
        height: u32,
        hotspot_x: i32,
        hotspot_y: i32,
    ) -> Result<SetCustomCursorReply, SurfError> {
        let sid = self.active_surface_id;
        if width == 0
            || height == 0
            || width > 64
            || height > 64
            || hotspot_x < 0
            || hotspot_y < 0
            || (hotspot_x as u32) >= width
            || (hotspot_y as u32) >= height
        {
            return Err(SurfError::InvalidSize);
        }
        let hot_x = hotspot_x as u32;
        let hot_y = hotspot_y as u32;
        let byte_len = (width as usize) * (height as usize) * 4;
        let bits = match sys::inspect_slot(slots::SPACE, pixels.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(Rights::READ)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(pixels.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let mut rgba = Vec::new();
        if rgba.try_reserve_exact(byte_len).is_err() {
            return Err(SurfError::BadMemory);
        }
        rgba.resize(byte_len, 0);
        lent.region().read_bytes(0, &mut rgba);
        let all_hw = self.all_outputs_hw_cursor();
        self.core.set_surface_custom_cursor(sid, width, height, hot_x, hot_y, rgba, all_hw)?;
        if self.any_output_hw_cursor() {
            self.update_hw_cursors();
        }
        if self.core.any_dirty() {
            self.flush_outputs();
        }
        Ok(SetCustomCursorReply {})
    }

    fn drag_types<'a>(&'a mut self) -> Result<DragTypesReply<'a>, SurfError> {
        // Handled directly in `Events::call` via `answer_drag_types`.
        Ok(DragTypesReply { mime_types: Array::new(&[]) })
    }

    fn drag_read<'a>(&'a mut self, mime_type: &'a str, dst: Handle) -> Result<DragReadReply, SurfError> {
        let sid = self.active_surface_id;
        let bytes = self.core.drag_read(sid, mime_type)?;
        let byte_len = bytes.len();
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, dst.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(rw)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(dst.cap(), bits, rw).map_err(|_| SurfError::BadMemory)?;
        lent.region().write_bytes(0, bytes);
        Ok(DragReadReply { len: byte_len as u32 })
    }

    fn drag_accept(&mut self, accepted: bool) -> Result<DragAcceptReply, SurfError> {
        let sid = self.active_surface_id;
        self.core.drag_accept(sid, accepted)?;
        if self.any_output_hw_cursor() {
            self.update_hw_cursors();
        }
        Ok(DragAcceptReply {})
    }

    fn ime_read(&mut self, dst: Handle) -> Result<ImeReadReply, SurfError> {
        let sid = self.active_surface_id;
        let p = self.core.ime_read(sid)?;
        let bytes = p.text.as_bytes();
        let byte_len = bytes.len();
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, dst.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(rw)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        if byte_len > 0 {
            let lent = mem::Lent::map(dst.cap(), bits, rw).map_err(|_| SurfError::BadMemory)?;
            lent.region().write_bytes(0, bytes);
        }
        Ok(ImeReadReply {
            kind: p.kind,
            cursor_start: p.cursor_start,
            cursor_end: p.cursor_end,
            delete_before: p.delete_before,
            delete_after: p.delete_after,
            len: byte_len as u32,
        })
    }

    fn attach_gpu_buffer(
        &mut self,
        buffer: Handle,
        width: u32,
        height: u32,
        stride: u32,
        _format: u32,
        slot: u32,
    ) -> Result<AttachGpuBufferReply, SurfError> {
        let sid = self.active_surface_id;
        if slot > 1
            || width == 0
            || height == 0
            || width > MAX_SURFACE_DIM
            || height > MAX_SURFACE_DIM
            || (stride & 3) != 0
            || stride < width.saturating_mul(4)
        {
            return Err(SurfError::InvalidSize);
        }
        let stride_px = stride / 4;
        if stride_px > MAX_SURFACE_DIM {
            return Err(SurfError::InvalidSize);
        }
        if slot == 0 {
            self.core.check_attach(sid, width, height)?;
        }
        // Verify and import the exported `silica.gpu.Buffer` capability strictly
        // through our own trusted GPU driver context (`Context::import_buffer @9`).
        // The compositor NEVER makes IPC calls into an untrusted client-supplied
        // endpoint (eliminating the confused-deputy / stalled-endpoint freeze).
        let buf_cap = buffer.cap();
        let need_bytes = u64::from(stride).checked_mul(u64::from(height)).ok_or(SurfError::InvalidSize)?;
        let gpu = self.gpu.as_mut().ok_or(SurfError::BadMemory)?;
        let dup = lend(buf_cap, Rights(Rights::WRITE.0 | Rights::GRANT.0), 0).ok_or(SurfError::BadMemory)?;
        let imported = gpu.ctx.import_buffer(dup, true).map_err(|_| SurfError::BadMemory)?;
        if imported.res_id == 0 || imported.size < need_bytes {
            return Err(SurfError::BadMemory);
        }
        let attached_res_id = imported.res_id;
        let backing_frame = imported.frame.ok_or(SurfError::BadMemory)?;
        let bits = lent_frame_bits(&backing_frame, stride_px, height)?;
        let mapped = mem::Lent::map(backing_frame.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let _notice = watch_gone(backing_frame.cap());
        let Some(sr) = self.surfaces.iter_mut().find(|s| s.id == sid) else {
            return Err(SurfError::Closed);
        };
        let sp = SurfacePixels {
            _notice,
            frame: backing_frame,
            mapped,
            gpu_buf: Some((buffer, attached_res_id)),
            width,
            height,
            stride: stride_px,
        };
        if slot == 0 {
            sr.pixels = SurfaceBuffers::new();
            sr.pixels.attach(sp);
            self.core.attach_surface(sid, width, height, stride_px)?;
        } else {
            let shown_back = sr.pixels.shown_index() == 1;
            drop(sr.pixels.attach_back(sp)?);
            if shown_back {
                self.core.show_surface(sid, &[]);
                self.flush_outputs();
            }
        }
        Ok(AttachGpuBufferReply {})
    }

    fn present_gpu<'a>(
        &'a mut self,
        damage: Array<'a, SurfRect>,
        frame_done: Option<Handle>,
        buffer: u32,
        drawn_for: u64,
        acquire_fence: Option<Handle>,
        release_note: Option<Handle>,
    ) -> Result<PresentGpuReply, SurfError> {
        let sid = self.active_surface_id;
        let next_release = match release_note {
            Some(note) => match sys::inspect_slot(slots::SPACE, note.cap().0) {
                Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => Some(note),
                _ => return Err(SurfError::BadMemory),
            },
            None => None,
        };
        if let Some(fence) = acquire_fence {
            // Verify and wait asynchronously on `acquire_fence` strictly via our
            // trusted GPU driver context (`Context::import_fence @10`).
            let gpu = self.gpu.as_mut().ok_or(SurfError::BadMemory)?;
            let note = lend(slots::EVENTS, Rights::WRITE, SIG_GPU_FENCE).ok_or(SurfError::BadMemory)?;
            let rep = gpu.ctx.import_fence(fence, note).map_err(|_| SurfError::BadMemory)?;
            if !rep.already_signaled {
                let mut rects = Vec::with_capacity(damage.len());
                for r in damage.iter() {
                    rects.push(Rect::new(r.x, r.y, r.width, r.height));
                }
                if let Some(sr) = self.surfaces.iter_mut().find(|s| s.id == sid) {
                    sr.pending_gpu_present =
                        Some(PendingGpuPresent { damage: rects, frame_done, buffer, drawn_for, release_note: next_release });
                    return Ok(PresentGpuReply {});
                }
                return Err(SurfError::Closed);
            }
        }
        let prev_release = self.surfaces.iter_mut().find(|s| s.id == sid).and_then(|sr| {
            let prev = sr.active_release_note.take();
            sr.active_release_note = next_release;
            prev
        });
        self.present(damage, frame_done, buffer, drawn_for)?;
        if let Some(prev) = prev_release {
            let _ = sys::signal(prev.cap());
        }
        Ok(PresentGpuReply {})
    }

    fn lock_pointer(&mut self, locked: bool) -> Result<LockPointerReply, SurfError> {
        self.core.lock_pointer(self.active_surface_id, locked)?;
        Ok(LockPointerReply {})
    }

    fn clipboard_offer_mime<'a>(
        &'a mut self,
        mime_type: &'a str,
        payload: Handle,
        len: u32,
        clear_others: bool,
    ) -> Result<ClipboardOfferMimeReply, SurfError> {
        let sid = self.active_surface_id;
        let byte_len = len as usize;
        if byte_len > MAX_CLIPBOARD_TOTAL_BYTES {
            return Err(SurfError::InvalidSize);
        }
        let bits = match sys::inspect_slot(slots::SPACE, payload.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(Rights::READ)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(payload.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(byte_len).is_err() {
            return Err(SurfError::BadMemory);
        }
        bytes.resize(byte_len, 0);
        lent.region().read_bytes(0, &mut bytes);
        self.core.clipboard_offer_mime(sid, String::from(mime_type), bytes, clear_others)?;
        self.clear_lazy_clipboard();
        Ok(ClipboardOfferMimeReply {})
    }

    fn patch_a11y_tree(
        &mut self,
        patch: Handle,
        len: u32,
        base_generation: u64,
        new_generation: u64,
    ) -> Result<PatchA11yTreeReply, SurfError> {
        let sid = self.active_surface_id;
        let byte_len = len as usize;
        if !(4..=MAX_PUSHED_A11Y_BYTES).contains(&byte_len) {
            return Err(SurfError::InvalidSize);
        }
        let bits = match sys::inspect_slot(slots::SPACE, patch.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(Rights::READ)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => return Err(SurfError::BadMemory),
        };
        let lent = mem::Lent::map(patch.cap(), bits, Rights::READ).map_err(|_| SurfError::BadMemory)?;
        let mut buf = Vec::new();
        if buf.try_reserve_exact(byte_len).is_err() {
            return Err(SurfError::BadMemory);
        }
        buf.resize(byte_len, 0);
        lent.region().read_bytes(0, &mut buf);
        // Delta patch wire format: u32 removal_count, followed by removal_count * u32 node ids,
        // followed by standard `decode_a11y_frame` payload for upserted nodes (if non-empty).
        let rem_count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let rem_end = 4usize.checked_add(rem_count.checked_mul(4).ok_or(SurfError::InvalidSize)?).ok_or(SurfError::InvalidSize)?;
        if rem_end > buf.len() {
            return Err(SurfError::InvalidSize);
        }
        let mut removals = Vec::new();
        if removals.try_reserve_exact(rem_count).is_err() {
            return Err(SurfError::BadMemory);
        }
        for i in 0..rem_count {
            let off = 4 + i * 4;
            removals.push(u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]));
        }
        let upserts = if rem_end < buf.len() { decode_a11y_frame(&buf[rem_end..]).ok_or(SurfError::InvalidSize)? } else { Vec::new() };
        self.core.patch_pushed_a11y(sid, base_generation, new_generation, upserts, &removals)?;
        Ok(PatchA11yTreeReply {})
    }

    fn clipboard_offer_lazy<'a>(
        &'a mut self,
        mime_types: Array<'a, &'a str>,
        request_note: Handle,
        ring: Handle,
    ) -> Result<ClipboardOfferLazyReply, SurfError> {
        let sid = self.active_surface_id;
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let note_ok = matches!(
            sys::inspect_slot(slots::SPACE, request_note.cap().0),
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE)
        );
        if !note_ok {
            return Err(SurfError::BadMemory);
        }
        let ring_bits = match sys::inspect_slot(slots::SPACE, ring.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.rights.has(rw) && s.bits >= 12 => s.bits,
            _ => return Err(SurfError::BadMemory),
        };
        let types: Vec<String> = mime_types.iter().take(16).map(String::from).collect();
        let lent = mem::Lent::map(ring.cap(), ring_bits, rw).map_err(|_| SurfError::BadMemory)?;
        self.core.clipboard_offer_lazy(sid, types)?;
        self.clear_lazy_clipboard();
        self.lazy_clipboard = Some(LazyClipboardSource { source_sid: sid, request_note, _ring_handle: ring, ring: lent });
        Ok(ClipboardOfferLazyReply {})
    }

    fn clipboard_paste_lazy<'a>(&'a mut self, mime_type: &'a str, dst: Handle, done: Handle) -> Result<ClipboardPasteLazyReply, SurfError> {
        let sid = self.active_surface_id;
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let dst_bits = match sys::inspect_slot(slots::SPACE, dst.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.rights.has(rw) && s.bits >= 12 => s.bits,
            _ => return Err(SurfError::BadMemory),
        };
        let done_ok = matches!(
            sys::inspect_slot(slots::SPACE, done.cap().0),
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE)
        );
        if !done_ok {
            return Err(SurfError::BadMemory);
        }
        // Eager fast path when no lazy clipboard source is active.
        if self.lazy_clipboard.is_none() {
            let bytes = self.core.clipboard_read(sid, mime_type)?;
            let cap_bytes = 1usize.checked_shl(u32::from(dst_bits)).unwrap_or(0);
            if bytes.len() > cap_bytes {
                return Err(SurfError::InvalidSize);
            }
            let lent = mem::Lent::map(dst.cap(), dst_bits, rw).map_err(|_| SurfError::BadMemory)?;
            lent.region().write_bytes(0, bytes);
            let _ = sys::signal(done.cap());
            return Ok(ClipboardPasteLazyReply { request_id: 0, immediate_len: bytes.len() as u32 });
        }
        if !self.core.clipboard_has_mime(sid, mime_type)? {
            return Err(SurfError::Denied);
        }
        // Replace any prior pending paste from this surface and bound total queue.
        self.pending_pastes.retain(|p| p.paster_sid != sid);
        if self.pending_pastes.len() >= MAX_PENDING_PASTES {
            if let Some(pos) = self.pending_pastes.iter().position(|p| !matches!(p.state, PasteState::Pending { .. })) {
                self.pending_pastes.remove(pos);
            } else {
                return Err(SurfError::Denied);
            }
        }
        let req_id = self.next_paste_id;
        self.next_paste_id = self.next_paste_id.wrapping_add(1).max(1);
        let mime_bytes = mime_type.as_bytes();
        let mime_len = mime_bytes.len().min(128);
        let mut hdr = [0u8; 140];
        hdr[0..8].copy_from_slice(&req_id.to_le_bytes());
        hdr[8..12].copy_from_slice(&(mime_len as u32).to_le_bytes());
        hdr[12..12 + mime_len].copy_from_slice(&mime_bytes[..mime_len]);
        if let Some(lazy) = &self.lazy_clipboard {
            lazy.ring.region().write_bytes(0, &hdr);
            let _ = sys::signal(lazy.request_note.cap());
        }
        self.pending_pastes.push(PendingClipboardPaste {
            request_id: req_id,
            paster_sid: sid,
            state: PasteState::Pending { dst, dst_bits, done },
        });
        Ok(ClipboardPasteLazyReply { request_id: req_id, immediate_len: 0 })
    }

    fn clipboard_fulfill(&mut self, request_id: u64, payload: Option<Handle>, len: u32) -> Result<ClipboardFulfillReply, SurfError> {
        let sid = self.active_surface_id;
        if self.lazy_clipboard.as_ref().map(|l| l.source_sid) != Some(sid) {
            return Err(SurfError::Denied);
        }
        let Some(p) = self.pending_pastes.iter_mut().find(|p| p.request_id == request_id) else {
            return Err(SurfError::Outside);
        };
        let PasteState::Pending { dst, dst_bits, done } = core::mem::replace(&mut p.state, PasteState::Closed) else {
            return Err(SurfError::Outside);
        };
        let byte_len = len as usize;
        let Some(src_handle) = payload else {
            let _ = sys::signal(done.cap());
            return Ok(ClipboardFulfillReply {});
        };
        let dst_cap = 1usize.checked_shl(u32::from(dst_bits)).unwrap_or(0);
        if byte_len > MAX_CLIPBOARD_TOTAL_BYTES || byte_len > dst_cap {
            let _ = sys::signal(done.cap());
            return Err(SurfError::InvalidSize);
        }
        let src_bits = match sys::inspect_slot(slots::SPACE, src_handle.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame
                    && s.rights.has(Rights::READ)
                    && 1usize.checked_shl(u32::from(s.bits)).is_some_and(|n| n >= byte_len) =>
            {
                s.bits
            }
            _ => {
                let _ = sys::signal(done.cap());
                return Err(SurfError::BadMemory);
            }
        };
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let src_lent = mem::Lent::map(src_handle.cap(), src_bits, Rights::READ).map_err(|_| {
            let _ = sys::signal(done.cap());
            SurfError::BadMemory
        })?;
        let dst_lent = mem::Lent::map(dst.cap(), dst_bits, rw).map_err(|_| {
            let _ = sys::signal(done.cap());
            SurfError::BadMemory
        })?;
        // Direct Frame -> Frame copy in 16 KiB stack chunks (zero compositor heap allocation).
        let mut chunk = [0u8; 16384];
        let mut off = 0usize;
        while off < byte_len {
            let n = (byte_len - off).min(chunk.len());
            src_lent.region().read_bytes(off, &mut chunk[..n]);
            dst_lent.region().write_bytes(off, &chunk[..n]);
            off += n;
        }
        p.state = PasteState::Done(len);
        let _ = sys::signal(done.cap());
        Ok(ClipboardFulfillReply {})
    }

    fn clipboard_paste_status(&mut self, request_id: u64) -> Result<ClipboardPasteStatusReply, SurfError> {
        let sid = self.active_surface_id;
        let Some(pos) = self.pending_pastes.iter().position(|p| p.request_id == request_id && p.paster_sid == sid) else {
            return Err(SurfError::Outside);
        };
        match self.pending_pastes[pos].state {
            PasteState::Pending { .. } => Ok(ClipboardPasteStatusReply { done: false, len: 0 }),
            PasteState::Done(len) => {
                self.pending_pastes.remove(pos);
                Ok(ClipboardPasteStatusReply { done: true, len })
            }
            PasteState::Closed => {
                self.pending_pastes.remove(pos);
                Err(SurfError::Closed)
            }
        }
    }
}

impl a11y::Server<Handle> for CompositorService {
    fn snapshot<'a>(&'a mut self, _start_index: u32) -> SnapshotReply<'a> {
        // Handled directly in `Events::call` via `answer_a11y_snapshot`.
        SnapshotReply { nodes: Array::new(&[]), total: 0, generation: self.core.a11y_tree().generation() }
    }

    fn perform(&mut self, node_id: u32, action: A11yAction) -> Result<PerformReply, A11yError> {
        let now_ns = silica_rt::clock().now();
        self.core.perform_a11y_action(node_id, action, now_ns)?;
        self.flush_surface_events();
        self.notify_shell_if_pending();
        if self.core.any_dirty() {
            self.flush_outputs();
        }
        Ok(PerformReply {})
    }

    fn snapshot_frame(&mut self, dst: Handle) -> Result<SnapshotFrameReply, A11yError> {
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let (bits, frame_bytes) = match sys::inspect_slot(slots::SPACE, dst.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.rights.has(rw) => {
                let len = 1usize.checked_shl(u32::from(s.bits)).ok_or(A11yError::Disabled)?;
                (s.bits, len.min(MAX_PUSHED_A11Y_BYTES))
            }
            _ => return Err(A11yError::Disabled),
        };
        let lent = mem::Lent::map(dst.cap(), bits, rw).map_err(|_| A11yError::Disabled)?;
        let tree = self.core.ensure_a11y_tree();
        let total = tree.nodes().len() as u32;
        let generation = tree.generation();
        let encoded = encode_a11y_frame(tree.nodes(), frame_bytes);
        if !encoded.is_empty() {
            lent.region().write_bytes(0, &encoded);
        }
        Ok(SnapshotFrameReply { bytes: encoded.len() as u32, total, generation })
    }

    fn perform_value<'a>(&'a mut self, node_id: u32, action: A11yAction, value: &'a str) -> Result<PerformValueReply, A11yError> {
        let now_ns = silica_rt::clock().now();
        if action == A11yAction::SetValue {
            self.core.perform_a11y_value(node_id, value, now_ns)?;
        } else {
            self.core.perform_a11y_action(node_id, action, now_ns)?;
        }
        self.flush_surface_events();
        self.notify_shell_if_pending();
        if self.core.any_dirty() {
            self.flush_outputs();
        }
        Ok(PerformValueReply {})
    }
}

impl screencast::Server<Handle> for CompositorService {
    fn info<'a>(&'a mut self) -> Result<ScreencastInfoReply<'a>, ScreencastError> {
        self.reap_revoked_surfaces();
        let sc_id = self.active_screencast_id;
        let Some(pos) = self.screencasts.iter().position(|s| s.id == sc_id) else {
            return Err(ScreencastError::Closed);
        };
        if !self.screencasts[pos].is_alive() {
            self.screencasts.remove(pos);
            return Err(ScreencastError::Closed);
        }
        let target_kind = self.screencasts[pos].target_kind;
        let target_id = self.screencasts[pos].target_id;
        let (width, height, stride, title, is_output) = if target_kind == 0 {
            let Some(out) = self.core.outputs().iter().find(|o| o.id == target_id) else {
                return Err(ScreencastError::Closed);
            };
            (out.width, out.height, out.width, String::from("Display"), true)
        } else {
            let Some(win) = self.core.window(target_id).filter(|w| !w.phase.is_dead()) else {
                return Err(ScreencastError::Closed);
            };
            let w = if win.width > 0 { win.width } else { win.rect.w };
            let h = if win.height > 0 { win.height } else { win.rect.h };
            let s = if win.stride > 0 { win.stride } else { w };
            (w, h, s, win.title.clone(), false)
        };
        self.screencasts[pos].cached_title = title;
        Ok(ScreencastInfoReply { width, height, stride, target_title: self.screencasts[pos].cached_title.as_str(), is_output })
    }

    fn attach_buffer(&mut self, pixels: Handle, ready: Handle) -> Result<AttachBufferReply, ScreencastError> {
        self.reap_revoked_surfaces();
        let sc_id = self.active_screencast_id;
        let Some(sc) = self.screencasts.iter_mut().find(|s| s.id == sc_id) else {
            return Err(ScreencastError::Closed);
        };
        if !sc.is_alive() {
            return Err(ScreencastError::Closed);
        }
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let (bits, frame_bytes) = match sys::inspect_slot(slots::SPACE, pixels.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.rights.has(rw) => {
                let len = 1usize.checked_shl(u32::from(s.bits)).ok_or(ScreencastError::BadMemory)?;
                (s.bits, len)
            }
            _ => return Err(ScreencastError::BadMemory),
        };
        match sys::inspect_slot(slots::SPACE, ready.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {}
            _ => return Err(ScreencastError::BadMemory),
        }
        let lent = mem::Lent::map(pixels.cap(), bits, rw).map_err(|_| ScreencastError::BadMemory)?;
        sc.buffer = Some((pixels, lent, frame_bytes));
        sc.ready = Some(ready);
        sc.dirty = true;
        Ok(AttachBufferReply {})
    }

    fn next_frame(&mut self) -> Result<NextFrameReply, ScreencastError> {
        self.reap_revoked_surfaces();
        let sc_id = self.active_screencast_id;
        let Some(pos) = self.screencasts.iter().position(|s| s.id == sc_id) else {
            return Err(ScreencastError::Closed);
        };
        if !self.screencasts[pos].is_alive() {
            self.screencasts.remove(pos);
            return Err(ScreencastError::Closed);
        }
        if !self.screencasts[pos].dirty {
            return Err(ScreencastError::WouldBlock);
        }
        let target_kind = self.screencasts[pos].target_kind;
        let target_id = self.screencasts[pos].target_id;
        let Some((_, _, buf_bytes)) = self.screencasts[pos].buffer.as_ref() else {
            return Err(ScreencastError::BadMemory);
        };
        let buf_bytes = *buf_bytes;

        if target_kind == 0 {
            if self.core.any_dirty() {
                self.flush_outputs_inner(true);
            }
            let Some(disp) = self.display.as_mut() else {
                return Err(ScreencastError::Closed);
            };
            let Some(out) = disp.outputs.iter_mut().find(|o| o.id == target_id) else {
                return Err(ScreencastError::Closed);
            };
            let need =
                (out.width as usize).checked_mul(out.height as usize).and_then(|n| n.checked_mul(4)).ok_or(ScreencastError::BadMemory)?;
            if need > buf_bytes {
                return Err(ScreencastError::BadMemory);
            }
            let (width, height) = (out.width, out.height);
            let fb = out.bgra.as_deref().unwrap_or_else(|| out.scanout.words_mut());
            let sc = &mut self.screencasts[pos];
            let Some((_, ref lent, _)) = sc.buffer else {
                return Err(ScreencastError::BadMemory);
            };
            let dst = lent.region();
            const CHUNK_PX: usize = 512;
            let mut raw = [0u8; CHUNK_PX * 4];
            let total_px = (width as usize) * (height as usize);
            let mut done = 0usize;
            while done < total_px {
                let n = (total_px - done).min(CHUNK_PX);
                for i in 0..n {
                    let b = fb[done + i].to_le_bytes();
                    let o = i * 4;
                    raw[o] = b[0];
                    raw[o + 1] = b[1];
                    raw[o + 2] = b[2];
                    raw[o + 3] = b[3];
                }
                dst.write_bytes(done * 4, &raw[..n * 4]);
                done += n;
            }
            sc.seq = sc.seq.saturating_add(1);
            sc.dirty = false;
            return Ok(NextFrameReply {
                frame: ScreencastFrameInfo { width, height, stride: width, seq: sc.seq, timestamp_ns: silica_rt::clock().now() },
            });
        }

        // Window capture: copy directly from the target surface's shown BGRA buffer.
        let Some(sr) = self.surfaces.iter().find(|s| s.id == target_id) else {
            return Err(ScreencastError::Closed);
        };
        let Some(px) = sr.pixels.shown() else {
            return Err(ScreencastError::WouldBlock);
        };
        let (width, height) = (px.width, px.height);
        let need = (width as usize).checked_mul(height as usize).and_then(|n| n.checked_mul(4)).ok_or(ScreencastError::BadMemory)?;
        if need > buf_bytes {
            return Err(ScreencastError::BadMemory);
        }
        let sc = &mut self.screencasts[pos];
        let Some((_, ref lent, _)) = sc.buffer else {
            return Err(ScreencastError::BadMemory);
        };
        let dst = lent.region();
        let row_bytes = (width as usize) * 4;
        let mut row_buf = Vec::new();
        if row_buf.try_reserve_exact(row_bytes).is_err() {
            return Err(ScreencastError::BadMemory);
        }
        row_buf.resize(row_bytes, 0);
        let src_region = px.mapped.region();
        for y in 0..height {
            let src_off = (u64::from(y) * u64::from(px.stride) * 4) as usize;
            let dst_off = (u64::from(y) * u64::from(width) * 4) as usize;
            if src_off + row_bytes > src_region.len() {
                break;
            }
            src_region.read_bytes(src_off, &mut row_buf);
            dst.write_bytes(dst_off, &row_buf);
        }
        sc.seq = sc.seq.saturating_add(1);
        sc.dirty = false;
        Ok(NextFrameReply {
            frame: ScreencastFrameInfo { width, height, stride: width, seq: sc.seq, timestamp_ns: silica_rt::clock().now() },
        })
    }

    fn stop(&mut self) -> Result<StopReply, ScreencastError> {
        let sc_id = self.active_screencast_id;
        if let Some(pos) = self.screencasts.iter().position(|s| s.id == sc_id) {
            self.screencasts.remove(pos);
            Ok(StopReply {})
        } else {
            Err(ScreencastError::Closed)
        }
    }
}

impl Events for CompositorService {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        if badge & BADGE_CHILD_BIT == 0 || badge & BADGE_APP_BIT != 0 {
            // A service manager grant carries its scopes; an `app_grant`
            // capability carries `surface` and the application it names.
            let (scopes, app) = if badge & BADGE_CHILD_BIT == 0 {
                (scope::of(badge), None)
            } else {
                (scope::COMPOSITOR_SURFACE, Some((badge & BADGE_SURFACE_ID_MASK) as usize))
            };
            self.active_badge = badge;
            self.active_app = app;
            let caller = Caller::new(scopes);
            if let Ok(h) = Header::decode(request)
                && !h.reply
                && h.version == comp_proto::VERSION
                && h.ordinal == WindowsRequest::ORDINAL
            {
                return self.answer_windows(caller, request, caps, reply.buf(), reply_caps);
            }
            return comp_proto::dispatch_scoped(self, caller, request, caps, reply, reply_caps);
        }
        if badge & BADGE_A11Y_BIT != 0 {
            if let Ok(h) = Header::decode(request)
                && !h.reply
                && h.ordinal == SnapshotRequest::ORDINAL
            {
                return self.answer_a11y_snapshot(request, caps, reply.buf(), reply_caps);
            }
            return a11y::dispatch(self, request, caps, reply, reply_caps);
        }
        if badge & BADGE_SCREENCAST_BIT != 0 {
            self.active_screencast_id = (badge & BADGE_SURFACE_ID_MASK) as u32;
            return screencast::dispatch(self, request, caps, reply, reply_caps);
        }
        self.active_surface_id = (badge & BADGE_SURFACE_ID_MASK) as u32;
        if let Ok(h) = Header::decode(request)
            && !h.reply
            && h.version == surface::VERSION
        {
            if h.ordinal == ClipboardTypesRequest::ORDINAL {
                return self.answer_clipboard_types(request, caps, reply.buf(), reply_caps);
            }
            if h.ordinal == DragTypesRequest::ORDINAL {
                return self.answer_drag_types(request, caps, reply.buf(), reply_caps);
            }
        }
        surface::dispatch(self, request, caps, reply, reply_caps)
    }

    fn signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.shutdown();
        }
        if bits & SIG_DEVMGR_RESTART != 0 {
            self.register_watches();
            self.attach_display();
            self.attach_gpu();
            self.sync_inputs();
        }
        if bits & SIG_DISPLAY_GONE != 0 {
            self.handle_display_gone();
        }
        if bits & SIG_GPU_GONE != 0 {
            self.gpu = None;
            println!("compositor: GPU driver exited; continuing on CPU compositing");
        }
        if bits & SIG_GPU_CHANGED != 0 {
            self.attach_gpu();
        }
        if bits & SIG_MODES != 0 {
            self.refresh_modes();
        }
        if bits & SIG_DISPLAY_CHANGED != 0 {
            self.attach_display();
        }
        if bits & (SIG_INPUT_GONE | SIG_INPUT_CHANGED) != 0 {
            self.sync_inputs();
        }
        if bits & SIG_INPUT_DATA != 0 {
            self.drain_inputs();
        }
        if bits & SIG_SURFACE_GONE != 0 {
            // Reap revoked surfaces/buffers/screencasts via kernel `cap_notice` and repaint what was under them.
            self.reap_revoked_surfaces();
            self.flush_outputs();
        }
        if bits & SIG_GPU_FENCE != 0 {
            let mut ready: Vec<(u32, PendingGpuPresent)> = Vec::new();
            for sr in &mut self.surfaces {
                if let Some(p) = sr.pending_gpu_present.take() {
                    ready.push((sr.id, p));
                }
            }
            for (sid, p) in ready {
                let prev_release = self.surfaces.iter_mut().find(|s| s.id == sid).and_then(|sr| {
                    let _ = sr.pixels.commit(p.buffer);
                    if let Some(done) = p.frame_done {
                        sr.pending_frame_done = Some(done);
                    }
                    let prev = sr.active_release_note.take();
                    sr.active_release_note = p.release_note;
                    prev
                });
                let _ = self.core.present_surface(sid, &p.damage, p.drawn_for);
                if let Some(prev) = prev_release {
                    let _ = sys::signal(prev.cap());
                }
            }
            self.flush_outputs();
        }
        if bits & SIG_VSYNC_DONE != 0 {
            self.vsync_waiting = false;
            self.deliver_inflight_frame_done();
            self.core.mark_composited();
            self.signal_settled();
            if self.core.any_dirty() {
                self.flush_outputs();
            }
        }
    }

    fn deadline(&self) -> Option<u64> {
        // Strictly `None` whenever no animation or held-key repeat is active -> 0 idle wakeups over 60 s.
        self.core.next_deadline()
    }

    fn timer(&mut self) {
        let now_ns = silica_rt::clock().now();
        let anim = self.core.tick_animation(now_ns);
        let rep = self.core.tick_key_repeat(now_ns);
        if rep {
            self.flush_surface_events();
        }
        if anim {
            self.flush_outputs();
        }
        if !anim && !rep {
            self.core.record_idle_wakeup();
        }
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
    let mut service = CompositorService::new(devices);
    service.register_watches();
    service.attach_display();
    service.attach_gpu();
    service.sync_inputs();
    if service.display.is_none() {
        println!("compositor: no display yet; watching device manager");
    }
    serve_events(ENDPOINT, slots::EVENTS, &mut service)
}

/// The application identities kept in `keep` (empty on a first start).
fn kept_apps(keep: &Mmio) -> AppIdentities {
    let mut page = silica_rt::alloc::vec![0u8; 1 << slots::KEEP_BITS];
    keep.read_bytes(0, &mut page);
    AppIdentities::decode(&page)
}
