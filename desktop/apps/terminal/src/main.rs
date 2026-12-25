#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use ::terminal::{
    DEFAULT_HEIGHT, DEFAULT_WIDTH, GrantRow, HEADER_HEIGHT, ServiceRow, SessionSnapshot, TelemetryError, TelemetryProvider, TerminalAction,
    TerminalWindow,
};
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::session::manager as session_mgr;
use silica_protocols::system::manager as system_mgr;
use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::{self, Cap, ObjectType, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_sdk::surface::{SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec};
use silica_sdk::{HeaderControl, SLOT_COMPOSITOR, SLOT_SESSION, SLOT_SYSTEM, Surface};
use silica_ui::a11y::A11yTree;
use silica_ui::chrome::WindowHeaderHits;
use silica_ui::font::GlyphAtlas;
use silica_ui::tokens::{AccentColor, ThemeKind};

silica_rt::main!(main);

const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT + SLOT_COMPOSITOR);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + SLOT_SYSTEM);
const SESSION: Cap = Cap(slots::FIRST_GRANT + SLOT_SESSION);

const MIN_WIDTH: u32 = 200;
const MIN_HEIGHT: u32 = 120;

fn endpoint_alive(cap: Cap) -> bool {
    matches!(sys::inspect_slot(slots::SPACE, cap.0), Ok(Some(info)) if info.ty == ObjectType::Endpoint)
}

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

struct TerminalApp {
    telemetry: LiveTelemetry,
    terminal: TerminalWindow,
    surface: Surface,
    laid_out: (u32, u32),
    atlas: GlyphAtlas,
    a11y: A11yTree,
    hits: WindowHeaderHits,
    should_exit: bool,
}

impl TerminalApp {
    fn new(initial_dark: bool) -> Self {
        let mut telemetry = LiveTelemetry::new();
        let mut terminal = TerminalWindow::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        if let Ok(st) = telemetry.session_status() {
            terminal.set_user(&st.user);
        }
        let spec = SurfaceSpec {
            title: String::from("Terminal"),
            role: SurfaceRole::Normal,
            min_width: MIN_WIDTH,
            min_height: MIN_HEIGHT,
            glass_height: HEADER_HEIGHT,
        };
        let mut surface = Surface::on(COMPOSITOR, spec, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        surface.set_initial_dark_theme(initial_dark);
        Self {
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

    fn connect_surface(&mut self) {
        if !endpoint_alive(COMPOSITOR) || !self.surface.connect() {
            return;
        }
        self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
        self.terminal.set_accent(AccentColor::from_u8(self.surface.accent()));
        self.relayout();
        self.render_and_present();
    }

    fn relayout(&mut self) -> bool {
        let size = (self.surface.width(), self.surface.height());
        if size == self.laid_out {
            return false;
        }
        self.laid_out = size;
        self.terminal.resize_pixels(size.0, size.1);
        self.hits = WindowHeaderHits::default();
        true
    }

    fn sync_cursor(&mut self) {
        let desired = self.terminal.desired_cursor();
        self.surface.set_cursor(desired);
    }

    fn render_and_present(&mut self) {
        let kind = if self.surface.dark_theme() { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        self.terminal.set_accent(AccentColor::from_u8(self.surface.accent()));
        let focused = self.surface.focused();
        let Some(mut canvas) = self.surface.canvas() else {
            return;
        };
        self.hits = self.terminal.render(&mut canvas, &mut self.atlas, kind, focused, &mut self.a11y);
        let _ = self.surface.push_a11y_tree(&self.a11y);
        self.surface.set_window_header(&self.hits);
        self.surface.present(&[]);
    }

    fn tile_with(&mut self, control: HeaderControl) -> bool {
        let Some(next) = self.surface.activate(control) else { return false };
        self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(next));
        true
    }

    fn apply_action(&mut self, action: TerminalAction) -> bool {
        match action {
            TerminalAction::None => false,
            TerminalAction::Redraw => true,
            TerminalAction::Copy(text) => {
                self.surface.clipboard_set(&text);
                false
            }
            TerminalAction::RequestPaste => match self.surface.clipboard_get() {
                Some(text) => self.terminal.paste_text(&text),
                None => false,
            },
            TerminalAction::RequestMinimize => {
                self.surface.activate(HeaderControl::Minimize);
                false
            }
            TerminalAction::RequestSplit => self.tile_with(HeaderControl::Split),
            TerminalAction::RequestExpand => self.tile_with(HeaderControl::Expand),
            TerminalAction::RequestClose => {
                self.surface.activate(HeaderControl::Close);
                self.should_exit = true;
                false
            }
        }
    }

    fn drain_surface_events(&mut self) {
        let mut pending = Vec::new();
        self.surface.poll_events(&mut pending);
        let mut dirty = self.surface.behind() | self.terminal.set_accent(AccentColor::from_u8(self.surface.accent()));

        for ev in pending {
            if self.should_exit {
                break;
            }
            match ev {
                UiEvent::Configure { .. } => {
                    dirty |= self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
                    dirty |= self.relayout();
                    let hits = self.hits.clone();
                    let action = self.terminal.handle_ui_event(ev, &hits, &mut self.telemetry);
                    dirty |= self.apply_action(action);
                }
                UiEvent::A11yPerform { node_id, action } => {
                    let act = A11yAction::from_raw(action);
                    if let Ok(ta) = self.terminal.perform_a11y(node_id, act, &self.hits) {
                        if act == A11yAction::Focus {
                            self.a11y.set_focus(Some(node_id));
                        }
                        dirty |= self.apply_action(ta);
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
            self.render_and_present();
        }
    }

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

fn main(info: &'static ProcessInfo) -> i64 {
    let initial_dark = info.args[0] != 0;

    let mut app = TerminalApp::new(initial_dark);
    app.connect_surface();

    while !app.should_exit {
        match sys::recv(slots::EVENTS, Wait::Forever) {
            Ok(msg) => app.handle_signals(msg.badge),
            Err(_) => {
                println!("ERROR: terminal: events notification closed");
                return 1;
            }
        }
    }
    0
}
