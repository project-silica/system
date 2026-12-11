//! Silica OS M6 capability-scoped desktop **Terminal** binary.
//!
//! Connects to `silica.ui.Compositor` (`FIRST_GRANT + 0`), queries live telemetry
//! from `silica.system.Manager` (`FIRST_GRANT + 1`) and `silica.session.Manager`
//! (`FIRST_GRANT + 2`), wires focus-gated clipboard (`clipboard_set` / `clipboard_get`),
//! cursor shapes (`set_cursor`), serves its `silica.ui.A11y` tree on the same
//! single-thread event loop via `Listener::recv_listening(..., Wait::Forever)` with
//! strictly `0` idle wakeups, recovers transparently from compositor restarts without
//! losing terminal history or scrollback, and degrades gracefully when any capability
//! is revoked mid-run.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use ::terminal::{
    DEFAULT_HEIGHT, DEFAULT_WIDTH, GrantRow, HEADER_HEIGHT, ServiceRow, SessionSnapshot, TelemetryError, TelemetryProvider, TerminalAction,
    TerminalState,
};
use silica_idl_rt::{Array, CallError, CapList, Header, Status, TransportError, refusal, status_reply};
use silica_protocols::paging::PART_BYTES;
use silica_protocols::session::manager as session_mgr;
use silica_protocols::system::manager as system_mgr;
use silica_protocols::ui::a11y::{self, Action as A11yAction, Error as A11yError};
use silica_protocols::ui::compositor::{self, SurfaceRole};
use silica_protocols::ui::events::{RECORD_SIZE, UiEvent};
use silica_protocols::ui::surface::{self, Cursor, Rect as WireRect, Tile};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{OwnedObject, SharedMemory};
use silica_rt::ring;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_ui::a11y::A11yTree;
use silica_ui::chrome::WindowHeaderHits;
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::ThemeKind;

silica_rt::main!(main);

/// Exact grant slots received from `sessiond` (`silica_rt::slots::FIRST_GRANT + n`).
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 1);
const SESSION: Cap = Cap(slots::FIRST_GRANT + 2);

/// Notification bitmasks on `slots::EVENTS` (`bit 0` = compositor restarted, `bit 31` = `END`).
const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
const SIG_SURFACE_EVENTS: u64 = 1 << 16;

/// Power-of-two capacity of the 4 KiB `UiEvent` ring (`64 + 128 * 16 = 2112 <= 4096`).
const UI_EVENT_RING_CAP: u32 = 128;

/// IPC timeout for peer service calls so a stalled peer never hangs the Terminal UI.
const SERVICE_CALL_LIMIT: u64 = 1_500_000_000;

/// Upper surface resize clamp matching `silica-sdk` (`3840x2160`).
const MAX_SURFACE_W: u32 = 3840;
const MAX_SURFACE_H: u32 = 2160;

/// Maximum UTF-8 bytes accepted by `silica.ui.Surface::clipboard_set`.
const MAX_CLIPBOARD_BYTES: usize = 4096;

/// Rights required for IPC endpoints carrying capabilities.
const fn call_rights() -> Rights {
    Rights(Rights::WRITE.0 | Rights::GRANT.0)
}

/// Derive a capability from `src` with `rights` and `badge` into a newly allocated slot.
fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

/// Check whether capability slot `cap` still holds an endpoint (not revoked/deleted).
fn endpoint_alive(cap: Cap) -> bool {
    matches!(sys::inspect_slot(slots::SPACE, cap.0), Ok(Some(info)) if info.ty == ObjectType::Endpoint)
}

/// Map an IPC call error to a [`TelemetryError`], distinguishing revocation from restarts.
fn map_telemetry_err<E>(cap: Cap, err: CallError<E>) -> TelemetryError {
    if !endpoint_alive(cap) {
        return TelemetryError::Revoked;
    }
    match err {
        CallError::Transport(TransportError::Revoked | TransportError::PermissionDenied) => TelemetryError::Revoked,
        _ => TelemetryError::Unavailable,
    }
}

/// Decode a wire `Tile` value from `Configure::flags` bits `2..5`.
const fn tile_from_bits(raw: u32) -> Tile {
    match raw {
        2 => Tile::Left,
        3 => Tile::Right,
        4 => Tile::Maximized,
        5 => Tile::Minimized,
        _ => Tile::Floating,
    }
}

const fn is_maximized_or_tiled(tile: Tile) -> bool {
    matches!(tile, Tile::Left | Tile::Right | Tile::Maximized)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

/// Live capability-backed telemetry provider querying `silica.system.Manager` and
/// `silica.session.Manager`.
struct LiveTelemetry {
    system: system_mgr::Client<Channel, Handle>,
    session: session_mgr::Client<Channel, Handle>,
}

impl LiveTelemetry {
    fn new() -> Self {
        Self {
            system: system_mgr::Client::from(Channel::within(SYSTEM, SERVICE_CALL_LIMIT)),
            session: session_mgr::Client::from(Channel::within(SESSION, SERVICE_CALL_LIMIT)),
        }
    }
}

impl TelemetryProvider for LiveTelemetry {
    fn uptime_secs(&self) -> u64 {
        silica_rt::clock().now() / 1_000_000_000
    }

    fn session_status(&mut self) -> Result<SessionSnapshot, TelemetryError> {
        if !endpoint_alive(SESSION) {
            return Err(TelemetryError::Revoked);
        }
        let rep = self.session.status().map_err(|e| map_telemetry_err(SESSION, e))?;
        let st = rep.status;
        let state = match st.state {
            session_mgr::State::Locked => "locked",
            session_mgr::State::Active => "active",
            session_mgr::State::Restoring => "restoring",
            session_mgr::State::Unknown(_) => "unknown",
        };
        Ok(SessionSnapshot {
            user: String::from(st.user),
            state,
            tpm_verified: st.tpm_verified,
            dark_theme: st.dark_theme,
            compositor_restarts: st.compositor_restarts,
        })
    }

    fn list_grants(&mut self) -> Result<Vec<GrantRow>, TelemetryError> {
        if !endpoint_alive(SESSION) {
            return Err(TelemetryError::Revoked);
        }
        let rep = self.session.list_grants().map_err(|e| map_telemetry_err(SESSION, e))?;
        let mut out = Vec::new();
        for g in rep.grants.iter() {
            out.push(GrantRow {
                grant_id: g.grant_id,
                app_name: String::from(g.app_name),
                scope_label: String::from(g.scope_label),
                active: g.active,
            });
        }
        Ok(out)
    }

    fn list_services(&mut self) -> Result<Vec<ServiceRow>, TelemetryError> {
        if !endpoint_alive(SYSTEM) {
            return Err(TelemetryError::Revoked);
        }
        let mut out = Vec::new();
        let mut from = 0u32;
        loop {
            let rep = self.system.list(from).map_err(|e| map_telemetry_err(SYSTEM, e))?;
            for s in rep.services.iter() {
                let state = match s.state {
                    system_mgr::State::Running => "running",
                    system_mgr::State::Stopped => "stopped",
                    system_mgr::State::Failed => "failed",
                    system_mgr::State::Unknown(_) => "unknown",
                };
                out.push(ServiceRow { name: String::from(s.name), state, failures: s.failures, provides: String::from(s.provides) });
            }
            if rep.next == 0 || rep.next <= from {
                break;
            }
            from = rep.next;
        }
        Ok(out)
    }
}

/// Active compositor surface connection and its client-owned pixel/event frames.
struct SurfaceConn {
    surface: surface::Client<Channel, Handle>,
    width: u32,
    height: u32,
    last_cursor: Cursor,
    pixels_bits: u8,
    pixels_mem: SharedMemory,
    /// Kept alive for the lifetime of `events_consumer`.
    _event_ring_mem: SharedMemory,
    events_consumer: ring::Consumer<RECORD_SIZE>,
    /// Intermediate revocable gate for the compositor's `silica.ui.A11y` endpoint handle.
    a11y_gate: Option<Handle>,
}

impl Drop for SurfaceConn {
    fn drop(&mut self) {
        if let Some(gate) = self.a11y_gate.take() {
            let _ = gate.revoke();
        }
    }
}

/// Complete runtime state of the `terminal` application process.
struct TerminalApp {
    compositor: compositor::Client<Channel, Handle>,
    a11y_endpoint: OwnedObject,
    telemetry: LiveTelemetry,
    terminal: TerminalState,
    surface: Option<SurfaceConn>,
    render_buf: Vec<u32>,
    atlas: GlyphAtlas,
    a11y: A11yTree,
    hits: WindowHeaderHits,
    width: u32,
    height: u32,
    focused: bool,
    dark_theme: bool,
    tile: Tile,
    should_exit: bool,
}

impl TerminalApp {
    fn new(a11y_endpoint: OwnedObject, initial_dark: bool) -> Self {
        let mut telemetry = LiveTelemetry::new();
        let mut terminal = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        if let Ok(st) = telemetry.session_status() {
            terminal.set_user(&st.user);
        }
        Self {
            compositor: compositor::Client::from(Channel::within(COMPOSITOR, SERVICE_CALL_LIMIT)),
            a11y_endpoint,
            telemetry,
            terminal,
            surface: None,
            render_buf: Vec::new(),
            atlas: GlyphAtlas::with_capacity(256),
            a11y: A11yTree::new(),
            hits: WindowHeaderHits::default(),
            width: DEFAULT_WIDTH,
            height: DEFAULT_HEIGHT,
            focused: true,
            dark_theme: initial_dark,
            tile: Tile::Floating,
            should_exit: false,
        }
    }

    /// Connect to `Compositor`, create & attach the `Terminal` surface, declare glass
    /// regions, attach the 4 KiB event ring, register `silica.ui.A11y`, and paint.
    fn ensure_surface(&mut self) -> bool {
        if self.surface.is_some() {
            return true;
        }
        if !endpoint_alive(COMPOSITOR) {
            return false;
        }

        let w = self.width.clamp(240, MAX_SURFACE_W);
        let h = self.height.clamp(160, MAX_SURFACE_H);
        let Ok(created) = self.compositor.create_surface("Terminal", "terminal", SurfaceRole::Normal, w, h) else {
            return false;
        };
        let mut surf = surface::Client::<Channel, Handle>::from(Channel::owned_within(created.surface, SERVICE_CALL_LIMIT));

        let byte_len = (w as usize).saturating_mul(h as usize).saturating_mul(4);
        let pixels_bits = byte_len.next_power_of_two().trailing_zeros().max(12) as u8;
        let Ok(pixels_mem) = SharedMemory::new(pixels_bits) else {
            return false;
        };
        let Ok(event_ring_mem) = SharedMemory::new(12) else {
            return false;
        };

        let Some(ro_pixels) = derive_handle(pixels_mem.frame(), Rights::READ, 0) else {
            return false;
        };
        if surf.attach(ro_pixels, w, h, w).is_err() {
            return false;
        }

        let glass = [WireRect { x: 0, y: 0, width: w, height: HEADER_HEIGHT.min(h) }];
        if surf.set_glass_regions(Array::new(&glass)).is_err() {
            return false;
        }

        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let Some(ring_cap) = derive_handle(event_ring_mem.frame(), rw, 0) else {
            return false;
        };
        let Some(ev_note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_SURFACE_EVENTS) else {
            return false;
        };
        let Ok(att) = surf.attach_events(ring_cap, ev_note) else {
            return false;
        };
        let _ = surf.ack_configure(att.configure.serial);

        let Some(mut events_consumer) = ring::Consumer::<RECORD_SIZE>::new(event_ring_mem.shared(), UI_EVENT_RING_CAP) else {
            return false;
        };
        let _ = events_consumer.sleep();

        let a11y_gate = derive_handle(self.a11y_endpoint.cap(), call_rights(), 0);
        if let Some(ref gate) = a11y_gate
            && let Some(a11y_cap) = derive_handle(gate.cap(), call_rights(), 0)
        {
            let _ = surf.set_a11y(a11y_cap);
        }

        let cfg = att.configure;
        self.focused = cfg.focused;
        self.dark_theme = cfg.dark_theme;
        self.tile = cfg.tile;
        self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(cfg.tile));

        self.surface = Some(SurfaceConn {
            surface: surf,
            width: w,
            height: h,
            last_cursor: Cursor::Default,
            pixels_bits,
            pixels_mem,
            _event_ring_mem: event_ring_mem,
            events_consumer,
            a11y_gate,
        });

        let target_w = if cfg.width >= 200 { cfg.width } else { w };
        let target_h = if cfg.height >= 120 { cfg.height } else { h };
        if target_w != w || target_h != h {
            self.resize_surface(target_w, target_h);
        } else {
            self.width = w;
            self.height = h;
            self.terminal.resize_pixels(w, h);
        }

        self.render_and_commit();
        true
    }

    /// Drop any stale compositor surface handle and reconnect while preserving all
    /// terminal history, scrollback, and input buffer state.
    fn reconnect_surface(&mut self) {
        self.surface = None;
        let _ = self.ensure_surface();
    }

    /// Resize the surface pixel buffer, re-attach to compositor, update glass regions,
    /// and reflow the terminal character grid safely up to `3840x2160`.
    fn resize_surface(&mut self, new_w: u32, new_h: u32) {
        let w = new_w.clamp(200, MAX_SURFACE_W);
        let h = new_h.clamp(120, MAX_SURFACE_H);
        let Some(px_count) = (w as usize).checked_mul(h as usize) else {
            return;
        };
        let Some(byte_len) = px_count.checked_mul(4) else {
            return;
        };
        let need_bits = byte_len.next_power_of_two().trailing_zeros().max(12) as u8;

        let mut peer_gone = false;
        let mut resized = false;
        if let Some(conn) = self.surface.as_mut() {
            if need_bits > conn.pixels_bits {
                self.render_buf = Vec::new();
                let _ = silica_rt::mem::trim();
                let Ok(mut new_shm) = SharedMemory::new(need_bits) else {
                    return;
                };
                if let Some(ro_pixels) = derive_handle(new_shm.frame(), Rights::READ, 0) {
                    match conn.surface.attach(ro_pixels, w, h, w) {
                        Ok(_) => {
                            core::mem::swap(&mut conn.pixels_mem, &mut new_shm);
                            drop(new_shm);
                            conn.pixels_bits = need_bits;
                            conn.width = w;
                            conn.height = h;
                            let _ = silica_rt::mem::trim();
                            let glass = [WireRect { x: 0, y: 0, width: w, height: HEADER_HEIGHT.min(h) }];
                            if matches!(
                                conn.surface.set_glass_regions(Array::new(&glass)),
                                Err(CallError::Transport(TransportError::PeerGone))
                            ) {
                                peer_gone = true;
                            } else {
                                resized = true;
                            }
                        }
                        Err(CallError::Transport(TransportError::PeerGone)) => peer_gone = true,
                        Err(_) => {}
                    }
                }
            } else if let Some(ro_pixels) = derive_handle(conn.pixels_mem.frame(), Rights::READ, 0) {
                match conn.surface.attach(ro_pixels, w, h, w) {
                    Ok(_) => {
                        conn.width = w;
                        conn.height = h;
                        let glass = [WireRect { x: 0, y: 0, width: w, height: HEADER_HEIGHT.min(h) }];
                        if matches!(conn.surface.set_glass_regions(Array::new(&glass)), Err(CallError::Transport(TransportError::PeerGone)))
                        {
                            peer_gone = true;
                        } else {
                            resized = true;
                        }
                    }
                    Err(CallError::Transport(TransportError::PeerGone)) => peer_gone = true,
                    Err(_) => {}
                }
            }
        }

        if peer_gone {
            self.reconnect_surface();
            return;
        }
        if resized {
            self.width = w;
            self.height = h;
            self.terminal.resize_pixels(w, h);
            // Invalidate old cached hits so subsequent pointer events in the same batch use
            // TerminalState's freshly recomputed header button rects.
            self.hits = WindowHeaderHits::default();
        }
    }

    /// Push cursor shape update to compositor only when it changed.
    fn sync_cursor(&mut self) {
        let desired = self.terminal.desired_cursor();
        if let Some(conn) = self.surface.as_mut()
            && conn.last_cursor != desired
            && conn.surface.set_cursor(desired).is_ok()
        {
            conn.last_cursor = desired;
        }
    }

    /// Render the current terminal frame into `pixels_mem` and commit full damage.
    fn render_and_commit(&mut self) {
        let Some(conn) = self.surface.as_mut() else {
            return;
        };
        let w = conn.width;
        let h = conn.height;
        let px_count = (w as usize).saturating_mul(h as usize);
        if self.render_buf.len() != px_count {
            self.render_buf.clear();
            if self.render_buf.try_reserve_exact(px_count).is_err() {
                return;
            }
            self.render_buf.resize(px_count, 0);
        }

        let kind = if self.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        let mut canvas = Canvas::new(&mut self.render_buf, w, h, w);
        self.hits = self.terminal.render(&mut canvas, &mut self.atlas, kind, self.focused, &mut self.a11y);
        canvas.copy_to_mmio(&conn.pixels_mem.shared(), w, Rect::new(0, 0, w, h));

        let damage = [WireRect { x: 0, y: 0, width: w, height: h }];
        match conn.surface.commit(Array::new(&damage), None, 0) {
            Ok(_) => {}
            Err(CallError::Transport(TransportError::PeerGone)) => {
                self.reconnect_surface();
            }
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.surface = None;
            }
            Err(_) => {}
        }
    }

    /// Apply a [`TerminalAction`] returned by input or A11y handling.
    fn apply_action(&mut self, action: TerminalAction) -> bool {
        match action {
            TerminalAction::None => false,
            TerminalAction::Redraw => true,
            TerminalAction::Copy(text) => {
                if let Some(conn) = self.surface.as_mut() {
                    let clip = truncate_utf8(&text, MAX_CLIPBOARD_BYTES);
                    let _ = conn.surface.clipboard_set(clip);
                }
                false
            }
            TerminalAction::RequestPaste => {
                let pasted = if let Some(conn) = self.surface.as_mut() {
                    conn.surface.clipboard_get().ok().map(|rep| String::from(rep.text))
                } else {
                    None
                };
                if let Some(text) = pasted { self.terminal.paste_text(&text) } else { false }
            }
            TerminalAction::RequestMinimize => {
                self.send_window_action(Tile::Minimized, false);
                false
            }
            TerminalAction::RequestSplit => {
                let next_tile = match self.tile {
                    Tile::Left => Tile::Right,
                    Tile::Right => Tile::Floating,
                    _ => Tile::Left,
                };
                self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(next_tile));
                self.send_window_action(next_tile, false);
                true
            }
            TerminalAction::RequestExpand => {
                let next_tile = if self.tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(next_tile));
                self.send_window_action(next_tile, false);
                true
            }
            TerminalAction::RequestClose => {
                self.send_window_action(Tile::Floating, true);
                self.should_exit = true;
                false
            }
        }
    }

    fn send_window_action(&mut self, tile: Tile, close: bool) {
        let mut peer_gone = false;
        if let Some(conn) = self.surface.as_mut() {
            match conn.surface.request_action(tile, close) {
                Ok(_) => {
                    if !close {
                        self.tile = tile;
                    }
                }
                Err(CallError::Transport(TransportError::PeerGone)) => peer_gone = true,
                Err(_) => {}
            }
        }
        if peer_gone && !close {
            self.reconnect_surface();
        }
    }

    /// Drain all pending `UiEvent`s from the surface ring with zero polling.
    fn drain_surface_events(&mut self) {
        let mut pending = Vec::new();
        if let Some(conn) = self.surface.as_mut() {
            loop {
                match conn.events_consumer.pop() {
                    Ok(Some(raw)) => {
                        if let Some(ev) = UiEvent::decode(&raw) {
                            pending.push(ev);
                        }
                    }
                    Ok(None) => {
                        if conn.events_consumer.sleep() {
                            break;
                        }
                    }
                    Err(_) => {
                        conn.events_consumer.skip();
                    }
                }
            }
        }

        let mut dirty = false;
        for ev in pending {
            if self.should_exit {
                break;
            }
            match ev {
                UiEvent::Configure { width, height, flags } => {
                    let focused = (flags & 1) != 0;
                    let dark = (flags & 2) != 0;
                    let tile = tile_from_bits((flags >> 2) & 0x7);
                    if focused != self.focused {
                        self.focused = focused;
                        dirty = true;
                    }
                    if dark != self.dark_theme {
                        self.dark_theme = dark;
                        dirty = true;
                    }
                    self.tile = tile;
                    dirty |= self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(tile));
                    if width >= 200 && height >= 120 && (width != self.width || height != self.height) {
                        self.resize_surface(width, height);
                        dirty = true;
                    }
                }
                UiEvent::Focus { focused } => {
                    if self.focused != focused {
                        self.focused = focused;
                        dirty = true;
                    }
                    let hits = self.hits.clone();
                    let act = self.terminal.handle_ui_event(ev, &hits, &mut self.telemetry);
                    dirty |= self.apply_action(act);
                }
                UiEvent::Theme { dark } => {
                    if self.dark_theme != dark {
                        self.dark_theme = dark;
                        dirty = true;
                    }
                }
                other => {
                    let hits = self.hits.clone();
                    let action = self.terminal.handle_ui_event(other, &hits, &mut self.telemetry);
                    dirty |= self.apply_action(action);
                }
            }
        }

        self.sync_cursor();

        if dirty && !self.should_exit {
            self.render_and_commit();
        }
    }

    /// Answer incoming `silica.ui.A11y` requests (`snapshot`, `perform`) on our endpoint.
    fn answer_a11y(
        &mut self,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> (usize, TerminalAction) {
        let ordinal = match Header::decode(request) {
            Ok(h) if !h.reply => h.ordinal,
            _ => return (status_reply(reply, reply_caps, 0, a11y::VERSION, Status::MalformedRequest), TerminalAction::None),
        };
        match ordinal {
            1 => {
                let req = match a11y::SnapshotRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return (status_reply(reply, reply_caps, 1, a11y::VERSION, refusal(e)), TerminalAction::None),
                };
                let (page, total, generation) = self.a11y.snapshot_page(req.start_index, PART_BYTES);
                let wire_nodes: Vec<a11y::Node<'_>> = page.iter().map(|n| n.to_wire()).collect();
                let rep = a11y::SnapshotReply { nodes: Array::new(&wire_nodes), total, generation };
                let len = match rep.encode_message(reply, reply_caps) {
                    Ok(n) => n,
                    Err(_) => status_reply(reply, reply_caps, 1, a11y::VERSION, Status::ReplyTooLarge),
                };
                (len, TerminalAction::None)
            }
            2 => {
                let req = match a11y::PerformRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return (status_reply(reply, reply_caps, 2, a11y::VERSION, refusal(e)), TerminalAction::None),
                };
                let mut follow_up = TerminalAction::None;
                let res: Result<a11y::PerformReply, A11yError> = match self.a11y.find(req.node_id) {
                    None => Err(A11yError::UnknownNode),
                    Some(node) => {
                        let name = node.name.clone();
                        match req.action {
                            A11yAction::Focus => {
                                self.a11y.set_focus(Some(req.node_id));
                                Ok(a11y::PerformReply {})
                            }
                            A11yAction::ScrollUp => {
                                if self.terminal.scroll_up(3) {
                                    follow_up = TerminalAction::Redraw;
                                }
                                Ok(a11y::PerformReply {})
                            }
                            A11yAction::ScrollDown => {
                                if self.terminal.scroll_down(3) {
                                    follow_up = TerminalAction::Redraw;
                                }
                                Ok(a11y::PerformReply {})
                            }
                            A11yAction::Activate => {
                                if name == "Minimize Window" {
                                    follow_up = TerminalAction::RequestMinimize;
                                    Ok(a11y::PerformReply {})
                                } else if name == "Tile Window" {
                                    follow_up = TerminalAction::RequestSplit;
                                    Ok(a11y::PerformReply {})
                                } else if name == "Expand Window" || name == "Restore Window" {
                                    follow_up = TerminalAction::RequestExpand;
                                    Ok(a11y::PerformReply {})
                                } else if name == "Close Window" {
                                    follow_up = TerminalAction::RequestClose;
                                    Ok(a11y::PerformReply {})
                                } else {
                                    Err(A11yError::UnsupportedAction)
                                }
                            }
                            _ => Err(A11yError::UnsupportedAction),
                        }
                    }
                };
                let len = match res {
                    Ok(rep) => rep.encode_message(reply, reply_caps),
                    Err(err) => silica_idl_rt::encode_error_reply(reply, reply_caps, 2, a11y::VERSION, &err),
                }
                .unwrap_or_else(|_| status_reply(reply, reply_caps, 2, a11y::VERSION, Status::ReplyTooLarge));
                (len, follow_up)
            }
            _ => (status_reply(reply, reply_caps, ordinal, a11y::VERSION, Status::UnknownMethod), TerminalAction::None),
        }
    }

    /// Handle signals delivered on `slots::EVENTS`.
    fn handle_signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.should_exit = true;
            return;
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 {
            self.reconnect_surface();
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.drain_surface_events();
        }
    }
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Ok(a11y_endpoint) = OwnedObject::new(ObjectType::Endpoint, 0) else {
        println!("ERROR: terminal: failed to create A11y endpoint");
        return 1;
    };
    let a11y_cap = a11y_endpoint.cap();
    let initial_dark = info.args[0] != 0;

    let mut app = TerminalApp::new(a11y_endpoint, initial_dark);
    let _ = app.ensure_surface();

    // Heap-allocate Listener (16 KiB request/reply buffers) to keep thread stack lean.
    let mut listener = Box::new(Listener::new(a11y_cap));
    while !app.should_exit {
        match listener.recv_listening(slots::EVENTS, Wait::Forever) {
            Ok(msg) => {
                if let Some(bits) = msg.signals() {
                    app.handle_signals(bits);
                    continue;
                }
                let mut follow_up = TerminalAction::None;
                listener.answer(&msg, |req, caps, reply, reply_caps| {
                    let (len, act) = app.answer_a11y(req, caps, reply, reply_caps);
                    follow_up = act;
                    len
                });
                if app.apply_action(follow_up) && !app.should_exit {
                    app.render_and_commit();
                }
            }
            Err(_) => {
                println!("ERROR: terminal: A11y event loop lost endpoint");
                return 1;
            }
        }
    }

    // Release compositor surface cleanly before exiting.
    app.surface = None;
    0
}
