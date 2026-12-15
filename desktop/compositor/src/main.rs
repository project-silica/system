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
    AppIdentities, CompositorCore, EVENT_RING_CAPACITY, GrantError, MAX_CLIENT_REGIONS, MAX_CLIPBOARD_OFFER_BYTES, MAX_OUTPUTS,
    MAX_SURFACES, MaterialRegionSpec, OutputGeometry, cursor_hotspot, render_hw_cursor_shape_rgba, theme_to_wire, wire_to_material_kind,
    wire_to_theme,
};
use silica_idl_rt::{Array, CallError, Caller, CapList, Header, ReplyBuf, Status, encode_error_reply, refusal, status_reply};
use silica_input::{Event as InputEvent, RING_RECORDS as INPUT_RING_RECORDS};
use silica_protocols::device::manager;
use silica_protocols::display::device::{self as display_dev, Format, Rect as DisplayRect};
use silica_protocols::input::device as input_dev;
use silica_protocols::paging::PART_BYTES;
use silica_protocols::scope;
use silica_protocols::ui::MAX_SURFACE_DIM;
use silica_protocols::ui::a11y::{self, Action as A11yAction, Error as A11yError, PerformReply, SnapshotReply, SnapshotRequest};
use silica_protocols::ui::compositor::{
    self as comp_proto, Anchor, AppGrantReply, CaptureFrameReply, ControlWindowReply, CreatePanelReply, CreatePopupReply,
    CreateWindowReply, DisplayInfo, DisplaysReply, Error as CompError, InjectInputReply, OpenA11yReply, PollHotkeyReply, SetAccentReply,
    SetKeyboardLayoutReply, SetLockedReply, SetReduceTransparencyReply, SetThemeReply, SettledReply, Stats as WireStats, StatsReply,
    SurfaceRole, Theme as WireTheme, WatchSettledReply, WatchWindowsReply, WindowAction, WindowInfo, WindowsReply, WindowsRequest,
};
use silica_protocols::ui::events::{EVENT_RING_VERSION, RECORD_SIZE as UI_EVENT_RECORD_SIZE, STATE_SLOT_OFFSET, STATE_SLOT_WORDS, UiEvent};
use silica_protocols::ui::surface::{
    self, AckConfigureReply, AttachBackReply, AttachReply, ClipboardGetReply, ClipboardOfferReply, ClipboardReadReply, ClipboardSetReply,
    ClipboardTypesReply, ClipboardTypesRequest, Cursor, Error as SurfError, MaterialRegion as SurfMaterialRegion, PresentReply,
    Rect as SurfRect, RequestActionReply, SetA11yTreeReply, SetCursorReply, SetRegionsReply, SetTextInputReply, SetWindowTitleReply,
    StartDragReply, Tile,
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
use silica_ui::a11y::{A11yNode, decode_a11y_frame};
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

/// Single-endpoint badge routing bits (bit 63 is always 0 for service-manager grants).
const BADGE_CHILD_BIT: u64 = 1 << 63;
const BADGE_A11Y_BIT: u64 = 1 << 62;
/// A `Compositor` capability minted by `app_grant`: the low 32 bits index
/// `CompositorService::apps`, the application its windows belong to.
const BADGE_APP_BIT: u64 = 1 << 61;
const BADGE_SURFACE_ID_MASK: u64 = 0xFFFF_FFFF;

/// Maximum simultaneous `Class::Input` devices connected at once.
const MAX_INPUT_DEVICES: usize = 8;
/// Maximum serialized byte length accepted in `Surface::set_a11y_tree`.
const MAX_PUSHED_A11Y_BYTES: usize = 64 * 1024;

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
    format: Format,
    x: i32,
    y: i32,
    refresh_mhz: u32,
    shm: SharedMemory,
    fb: Vec<u32>,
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
}

/// Active connection to one `silica.input.Device` driver.
struct InputConn {
    device_id: u32,
    consumer: Consumer<8>,
    _ring: SharedMemory,
    _driver: Handle,
}

/// Client-lent read-only BGRA8888 pixel frame for one surface.
struct SurfacePixels {
    /// Kernel `cap_notice` watch on `frame` (`SIG_SURFACE_GONE`) so revoked pixel buffers
    /// are detected via kernel facts rather than per-frame polling (Move #2).
    _notice: Option<Handle>,
    frame: Handle,
    mapped: mem::Lent,
    width: u32,
    height: u32,
    stride: u32,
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

/// Per-surface kernel capability/memory bindings paired with `CompositorCore` state.
struct SurfaceRuntime {
    id: u32,
    pixels: SurfaceBuffers<SurfacePixels>,
    events: SurfaceEvents,
    pending_events: Vec<UiEvent>,
    pending_frame_done: Option<Handle>,
}

impl SurfaceRuntime {
    /// Whether the client ended: it let go of its event ring or wakeup.
    fn has_ended(&self) -> bool {
        !self.events.is_alive()
    }
}

/// Runtime state of the `compositor` service.
struct CompositorService {
    devices: manager::Client<Channel, Handle>,
    core: CompositorCore,
    display: Option<DisplayConn>,
    inputs: Vec<InputConn>,
    surfaces: Vec<SurfaceRuntime>,
    /// Active surface ID during a `silica.ui.Surface` dispatch.
    active_surface_id: u32,
    /// Notification armed by `poll_hotkey @24` to wake the desktop shell on global hotkeys.
    hotkey_wake: Option<Handle>,
    /// Watchers registered via `watch_windows @21` (signaled on window/focus/title/tile/theme/lock changes).
    window_watchers: Vec<(u64, Handle)>,
    /// Reusable reply buffers borrowed by `Compositor::Server` methods.
    idl_displays: Vec<DisplayInfo>,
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
}

impl CompositorService {
    fn new(devices: manager::Client<Channel, Handle>) -> Self {
        let keep = mem::peer(slots::KEEP, slots::KEEP_BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
        let apps = keep.as_ref().map_or_else(|| AppIdentities::empty(0), kept_apps);
        Self {
            devices,
            core: CompositorCore::new(),
            display: None,
            inputs: Vec::new(),
            surfaces: Vec::new(),
            active_surface_id: 0,
            hotkey_wake: None,
            window_watchers: Vec::new(),
            idl_displays: Vec::new(),
            scale_pct: 0,
            pending_display_recovery: false,
            active_badge: 0,
            active_app: None,
            apps,
            keep,
            settled_waiters: Vec::new(),
        }
    }

    /// Register `devmgr` watches for both `Class::Display` and `Class::Input` hotplug/restart.
    fn register_watches(&mut self) {
        if let Some(changed) = lend(slots::EVENTS, Rights::WRITE, SIG_DISPLAY_CHANGED) {
            let _ = self.devices.watch(manager::Class::Display, changed);
        }
        if let Some(changed) = lend(slots::EVENTS, Rights::WRITE, SIG_INPUT_CHANGED) {
            let _ = self.devices.watch(manager::Class::Input, changed);
        }
    }

    /// Reap any surface whose client ended (its event ring was revoked), and
    /// let go of the pixel buffers a client let go of. A revoked buffer is a
    /// buffer gone, not a client gone: a client lets go of the one it draws
    /// into to lend a larger size (maximize, resize), and its window stays,
    /// drawn from whatever buffer is still shown, until it attaches again.
    fn reap_revoked_surfaces(&mut self) {
        let mut i = 0;
        while i < self.surfaces.len() {
            if self.surfaces[i].has_ended() {
                let removed = self.surfaces.remove(i);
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
        if unchanged {
            self.display = Some(conn);
            return;
        }
        let DisplayConn { device_id, driver_name, client, outputs, cursor_shm, .. } = conn;
        drop(outputs);
        drop(cursor_shm);
        silica_rt::mem::trim();
        if let Some(next) = Self::connect_outputs(device_id, &driver_name, client) {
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

        Self::connect_outputs(device_id, driver_name, client)
    }

    fn connect_outputs(device_id: u32, driver_name: &str, mut client: display_dev::Client<Channel, Handle>) -> Option<DisplayConn> {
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
            init_hot = render_hw_cursor_shape_rgba(Cursor::Default, &mut rgba);
            shm.shared().write_bytes(0, &rgba);
        });

        let had_heads = !raw_outputs.is_empty();
        let mut outputs = Vec::new();
        for (out_idx, RawOutput { id, width, height, format, x, y, refresh_mhz }) in raw_outputs.into_iter().enumerate() {
            let px_count = (width as usize).checked_mul(height as usize)?;
            let scanout_bytes = px_count.checked_mul(4)?;
            let bits = scanout_bytes.next_power_of_two().max(4096).trailing_zeros() as u8;
            let Ok(shm) = SharedMemory::new(bits) else {
                continue;
            };
            let Some(frame_cap) = lend(shm.frame(), Rights::READ, 0) else {
                continue;
            };
            let attached = if v3 { client.attach_output(id, frame_cap).is_ok() } else { client.attach(frame_cap).is_ok() };
            if !attached {
                continue;
            }
            let mut fb = Vec::new();
            if fb.try_reserve_exact(px_count).is_err() {
                continue;
            }
            fb.resize(px_count, 0);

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
                format,
                x,
                y,
                refresh_mhz: if refresh_mhz == 0 { 60_000 } else { refresh_mhz },
                shm,
                fb,
                hw_cursor,
                hw_cursor_visible,
            });
        }
        let variable = if let Some(out) = outputs.first() {
            client.watch_modes(out.id, lend(out.shm.frame(), Rights::READ, 0)?, lend(slots::EVENTS, Rights::WRITE, SIG_MODES)?).is_ok()
        } else if v3 && !had_heads {
            // No connected heads. The existing mode watch stays armed.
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
        })
    }

    fn handle_display_gone(&mut self) {
        if let Some(d) = self.display.take() {
            println!("compositor: display {:#x} ({}) gone; waiting for restart", d.device_id, d.driver_name);
        }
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

    /// Update hardware cursor position, shape bitmap, hotspot, and visibility across all outputs
    /// (explicitly hiding the cursor on outputs where `!inside` to eliminate multi-output ghosting).
    fn update_hw_cursors(&mut self) {
        let (cx, cy, visible) = self.core.cursor();
        let shape = self.core.effective_cursor();
        let (hot_x, hot_y) = cursor_hotspot(shape);
        let hx = hot_x.max(0) as u32;
        let hy = hot_y.max(0) as u32;

        let Some(disp) = &mut self.display else {
            return;
        };
        let shape_changed = shape != disp.cursor_shape;
        if shape_changed {
            if let Some(cshm) = &disp.cursor_shm {
                let mut rgba = [0u8; 64 * 64 * 4];
                let _ = render_hw_cursor_shape_rgba(shape, &mut rgba);
                cshm.shared().write_bytes(0, &rgba);
            }
            disp.cursor_shape = shape;
        }

        let mut transport_failed = false;
        for out in &mut disp.outputs {
            if !out.hw_cursor {
                continue;
            }
            let lx = cx - out.x;
            let ly = cy - out.y;
            let inside = visible && lx >= 0 && ly >= 0 && (lx as u32) < out.width && (ly as u32) < out.height;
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
                                    self.core.handle_pointer_rel(i32::from(dx), i32::from(dy), all_hw_cursor);
                                    cursor_touched = true;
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

    /// Composite all dirty outputs per disjoint dirty rectangle into their scanout `SharedMemory`
    /// and present only the damaged regions.
    fn flush_outputs(&mut self) {
        if self.display.is_none() {
            self.deliver_frame_done();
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
        let mut transport_failed = false;

        if let Some(disp) = &mut self.display {
            let out_count = disp.outputs.len();
            let surfaces = &self.surfaces;
            for idx in 0..out_count {
                if !self.core.output_dirty(idx) {
                    continue;
                }
                let out = &mut disp.outputs[idx];
                let width = out.width;
                let hw_cursor = out.hw_cursor;
                let dirty_rects = self.core.compose_output_rects(idx, &mut out.fb, width, hw_cursor, |sid, sy, sx0, dst| {
                    surfaces.iter().find(|s| s.id == sid).and_then(|s| s.pixels.shown()).is_some_and(|p| p.read_row(sy, sx0, dst))
                });
                if dirty_rects.is_empty() {
                    continue;
                }

                for dirty in dirty_rects {
                    // Stream ONLY this dirty rectangle into scanout `SharedMemory`.
                    copy_rect_to_shm(&out.fb, out.width, out.format, &out.shm, dirty);

                    let drect = DisplayRect { x: dirty.x as u32, y: dirty.y as u32, width: dirty.w, height: dirty.h };
                    let offset = (u64::from(dirty.y as u32) * u64::from(out.width) + u64::from(dirty.x as u32)) * 4;
                    let res = if disp.v3 {
                        disp.client.present_output(out.id, drect, offset, out.width, None).map(|_| ())
                    } else {
                        disp.client.present(drect, offset, out.width).map(|_| ())
                    };
                    if matches!(res, Err(CallError::Transport(_))) {
                        transport_failed = true;
                        break;
                    }
                }
                if transport_failed {
                    break;
                }
            }
        }

        let elapsed_us = silica_rt::clock().now().saturating_sub(start_ns) / 1000;
        self.core.record_frame_us(elapsed_us);

        // Signal pending `frame_done` notifications on committed surfaces (including occluded/minimized).
        self.deliver_frame_done();

        if transport_failed {
            self.handle_display_gone();
        } else {
            self.core.mark_composited();
            self.signal_settled();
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
            .windows()
            .iter()
            .rev()
            .filter(|w| !w.phase.is_dead() && matches!(w.role, SurfaceRole::Normal | SurfaceRole::Dialog))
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

    /// Clean shutdown on `silica_rt::END`.
    fn shutdown(&mut self) -> ! {
        self.surfaces.clear();
        self.inputs.clear();
        self.display = None;
        self.hotkey_wake = None;
        self.window_watchers.clear();
        silica_rt::exit(0)
    }
}

/// Stream damaged BGRA8888 rectangle `dirty` from `fb` into scanout `SharedMemory`,
/// performing BGRA->RGBX swap only when the hardware display expects `Format::Rgbx`.
fn copy_rect_to_shm(fb: &[u32], width: u32, format: Format, shm: &SharedMemory, dirty: Rect) {
    if dirty.is_empty() || width == 0 {
        return;
    }
    const CHUNK_PX: usize = 512;
    let mut raw = [0u8; CHUNK_PX * 4];
    let dst = shm.shared();
    let stride = width as usize;
    let swap_rb = format == Format::Rgbx;

    for y in dirty.y..dirty.bottom() {
        let y_u = y as usize;
        let mut x_cur = dirty.x as usize;
        let mut x_rem = dirty.w as usize;
        while x_rem > 0 {
            let n = x_rem.min(CHUNK_PX);
            let s_off = y_u * stride + x_cur;
            let d_off = s_off * 4;
            if s_off + n > fb.len() || d_off + n * 4 > dst.len() {
                break;
            }
            if swap_rb {
                for i in 0..n {
                    let px = fb[s_off + i];
                    let b = (px & 0xFF) as u8;
                    let g = ((px >> 8) & 0xFF) as u8;
                    let r = ((px >> 16) & 0xFF) as u8;
                    let a = ((px >> 24) & 0xFF) as u8;
                    let o = i * 4;
                    raw[o] = r;
                    raw[o + 1] = g;
                    raw[o + 2] = b;
                    raw[o + 3] = a;
                }
            } else {
                for i in 0..n {
                    let bytes = fb[s_off + i].to_le_bytes();
                    let o = i * 4;
                    raw[o] = bytes[0];
                    raw[o + 1] = bytes[1];
                    raw[o + 2] = bytes[2];
                    raw[o + 3] = bytes[3];
                }
            }
            dst.write_bytes(d_off, &raw[..n * 4]);
            x_cur += n;
            x_rem -= n;
        }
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
            self.flush_outputs();
        }
        let disp = self.display.as_ref().ok_or(CompError::NoDisplay)?;
        let out = disp.outputs.iter().find(|o| o.id == output).ok_or(CompError::NoDisplay)?;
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
        let mut done = 0usize;
        while done < total_px {
            let n = (total_px - done).min(CHUNK_PX);
            for i in 0..n {
                let bytes = out.fb[done + i].to_le_bytes();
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
        let pixels = lend(o.shm.frame(), Rights::READ, 0).ok_or(CompError::BadMemory)?;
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
        sr.pixels.attach(SurfacePixels { _notice, frame: pixels, mapped, width, height, stride });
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
        drop(sr.pixels.attach_back(SurfacePixels { _notice, frame: pixels, mapped, width, height, stride })?);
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
        self.active_surface_id = (badge & BADGE_SURFACE_ID_MASK) as u32;
        if let Ok(h) = Header::decode(request)
            && !h.reply
            && h.version == surface::VERSION
            && h.ordinal == ClipboardTypesRequest::ORDINAL
        {
            return self.answer_clipboard_types(request, caps, reply.buf(), reply_caps);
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
            self.sync_inputs();
        }
        if bits & SIG_DISPLAY_GONE != 0 {
            self.handle_display_gone();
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
            // Reap revoked surfaces/buffers via kernel `cap_notice` and repaint what was under them.
            self.reap_revoked_surfaces();
            self.flush_outputs();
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
