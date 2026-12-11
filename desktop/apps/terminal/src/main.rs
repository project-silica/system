//! Silica OS M6 capability-scoped desktop **Terminal** binary.
//!
//! Connects to `silica.ui.Compositor` (`FIRST_GRANT + 0`), queries live telemetry
//! from `silica.system.Manager` (`FIRST_GRANT + 1`) and `silica.session.Manager`
//! (`FIRST_GRANT + 2`), wires focus-gated clipboard (`clipboard_set` / `clipboard_get`),
//! cursor shapes (`set_cursor`), serves its `silica.ui.A11y` tree on the same
//! single-thread event loop via `Listener::recv_listening(..., Wait::Forever)` with
//! strictly `0` idle wakeups, recovers transparently from compositor restarts without
//! losing terminal history or scrollback, and degrades gracefully when any capability
//! is revoked mid-run. The surface itself is `silica_sdk::surface::Surface`.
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
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::session::manager as session_mgr;
use silica_protocols::system::manager as system_mgr;
use silica_protocols::ui::a11y::{Action as A11yAction, Error as A11yError};
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_rt::ipc::{Channel, Handle, Listener};
use silica_rt::mem::OwnedObject;
use silica_rt::sys::{self, Cap, ObjectType, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_sdk::Surface;
use silica_sdk::surface::{A11yServer, SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec, answer_a11y};
use silica_sdk::{next_expand_tile, next_split_tile};
use silica_ui::a11y::A11yTree;
use silica_ui::chrome::WindowHeaderHits;
use silica_ui::font::GlyphAtlas;
use silica_ui::tokens::ThemeKind;

silica_rt::main!(main);

/// Exact grant slots received from `sessiond` (`silica_rt::slots::FIRST_GRANT + n`).
/// Every provider is more trusted than the terminal, so no call carries a
/// time limit: one that exits or is revoked ends the call from the kernel.
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 1);
const SESSION: Cap = Cap(slots::FIRST_GRANT + 2);

/// Smallest size the terminal grid lays out.
const MIN_WIDTH: u32 = 200;
const MIN_HEIGHT: u32 = 120;

/// Maximum UTF-8 bytes accepted by `silica.ui.Surface::clipboard_set`.
const MAX_CLIPBOARD_BYTES: usize = 4096;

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
        Self { system: system_mgr::Client::from(Channel::new(SYSTEM)), session: session_mgr::Client::from(Channel::new(SESSION)) }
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

/// Complete runtime state of the `terminal` application process.
struct TerminalApp {
    a11y_endpoint: OwnedObject,
    telemetry: LiveTelemetry,
    terminal: TerminalState,
    surface: Surface,
    /// Size the terminal grid was last laid out for.
    laid_out: (u32, u32),
    atlas: GlyphAtlas,
    a11y: A11yTree,
    hits: WindowHeaderHits,
    should_exit: bool,
}

impl TerminalApp {
    fn new(a11y_endpoint: OwnedObject, initial_dark: bool) -> Self {
        let mut telemetry = LiveTelemetry::new();
        let mut terminal = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        if let Ok(st) = telemetry.session_status() {
            terminal.set_user(&st.user);
        }
        let spec = SurfaceSpec {
            title: String::from("Terminal"),
            app_id: String::from("terminal"),
            role: SurfaceRole::Normal,
            min_width: MIN_WIDTH,
            min_height: MIN_HEIGHT,
            glass_height: HEADER_HEIGHT,
        };
        let mut surface = Surface::on(COMPOSITOR, spec, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        surface.set_initial_dark_theme(initial_dark);
        Self {
            a11y_endpoint,
            telemetry,
            terminal,
            surface,
            laid_out: (DEFAULT_WIDTH, DEFAULT_HEIGHT),
            atlas: GlyphAtlas::with_capacity(256),
            a11y: A11yTree::new(),
            hits: WindowHeaderHits::default(),
            should_exit: false,
        }
    }

    /// Create (or recreate after a compositor restart) the surface and paint,
    /// keeping all terminal history, scrollback, and input.
    fn connect_surface(&mut self) {
        if !endpoint_alive(COMPOSITOR) || !self.surface.connect(Some(self.a11y_endpoint.cap())) {
            return;
        }
        self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
        self.relayout();
        self.render_and_commit();
    }

    /// Reflow the grid for the attached size. Returns `true` if it changed.
    fn relayout(&mut self) -> bool {
        let size = (self.surface.width(), self.surface.height());
        if size == self.laid_out {
            return false;
        }
        self.laid_out = size;
        self.terminal.resize_pixels(size.0, size.1);
        // Old hits would route pointer events in the same batch to stale header rects.
        self.hits = WindowHeaderHits::default();
        true
    }

    /// Push cursor shape update to compositor only when it changed.
    fn sync_cursor(&mut self) {
        let desired = self.terminal.desired_cursor();
        self.surface.set_cursor(desired);
    }

    /// Render the terminal into the buffer the compositor is not showing and commit it.
    /// A lost compositor drops the surface; `SIG_COMPOSITOR_RESTART` reconnects.
    fn render_and_commit(&mut self) {
        let kind = if self.surface.dark_theme() { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        let focused = self.surface.focused();
        let Some(mut canvas) = self.surface.canvas() else {
            return;
        };
        self.hits = self.terminal.render(&mut canvas, &mut self.atlas, kind, focused, &mut self.a11y);
        self.surface.commit(&[]);
    }

    /// Apply a [`TerminalAction`] returned by input or A11y handling.
    fn apply_action(&mut self, action: TerminalAction) -> bool {
        match action {
            TerminalAction::None => false,
            TerminalAction::Redraw => true,
            TerminalAction::Copy(text) => {
                self.surface.clipboard_set(truncate_utf8(&text, MAX_CLIPBOARD_BYTES));
                false
            }
            TerminalAction::RequestPaste => match self.surface.clipboard_get() {
                Some(text) => self.terminal.paste_text(&text),
                None => false,
            },
            TerminalAction::RequestMinimize => {
                self.surface.request_action(Tile::Minimized, false);
                false
            }
            TerminalAction::RequestSplit => {
                let next = next_split_tile(self.surface.tile());
                self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(next));
                self.surface.request_action(next, false);
                true
            }
            TerminalAction::RequestExpand => {
                let next = next_expand_tile(self.surface.tile());
                self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(next));
                self.surface.request_action(next, false);
                true
            }
            TerminalAction::RequestClose => {
                self.surface.request_action(Tile::Floating, true);
                self.should_exit = true;
                false
            }
        }
    }

    /// Drain all pending `UiEvent`s from the surface ring with zero polling.
    fn drain_surface_events(&mut self) {
        let before = (self.surface.focused(), self.surface.dark_theme());
        let mut pending = Vec::new();
        self.surface.poll_events(&mut pending);
        let mut dirty = before != (self.surface.focused(), self.surface.dark_theme());

        for ev in pending {
            if self.should_exit {
                break;
            }
            match ev {
                UiEvent::Configure { .. } => {
                    dirty |= self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
                    dirty |= self.relayout();
                }
                UiEvent::Theme { .. } => {}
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

    /// Handle signals delivered on `slots::EVENTS`.
    fn handle_signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.should_exit = true;
            return;
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 {
            self.connect_surface();
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.drain_surface_events();
        }
    }
}

impl A11yServer for TerminalApp {
    fn tree(&self) -> &A11yTree {
        &self.a11y
    }

    fn perform(&mut self, node: u32, action: A11yAction) -> Result<(), A11yError> {
        let act = self.terminal.perform_a11y(node, action, &self.hits)?;
        if action == A11yAction::Focus {
            self.a11y.set_focus(Some(node));
        }
        if self.apply_action(act) && !self.should_exit {
            self.render_and_commit();
        }
        Ok(())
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
    app.connect_surface();

    // Heap-allocate Listener (16 KiB request/reply buffers) to keep thread stack lean.
    let mut listener = Box::new(Listener::new(a11y_cap));
    while !app.should_exit {
        match listener.recv_listening(slots::EVENTS, Wait::Forever) {
            Ok(msg) => {
                if let Some(bits) = msg.signals() {
                    app.handle_signals(bits);
                    continue;
                }
                listener.answer(&msg, |req, caps, reply, reply_caps| answer_a11y(req, caps, reply, reply_caps, &mut app));
            }
            Err(_) => {
                println!("ERROR: terminal: A11y event loop lost endpoint");
                return 1;
            }
        }
    }
    0
}
