//! Silica Glass Desktop Shell (`shelld`) — unprivileged, restartable desktop
//! chrome process (`Dock`, `Popovers`, `Command Prism`, `App Switcher`,
//! `Notification Banners`, and `Lock / Login`).
//!
//! Holds ZERO root filesystem authority. Talks strictly over typed IDL protocols:
//! - `silica.ui.Compositor:surface+shell`
//! - `silica.session.Manager:observe+control+launch`
//! - `silica.audio.Mixer:control`
//! - `silica.net.Tcp:observe`
//! - `silica.ui.Notifications:shell` (obtained from `sessiond::open_notifications`)
//! - Read-only `/home/<user>` `silica.fs.Directory` (obtained from `sessiond::open_home`, dropped on lock)

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;
mod pictures;

use alloc::string::String;
use alloc::vec::Vec;
use silica_idl_rt::{Array, CallError, TransportError};
use silica_protocols::audio::mixer;
use silica_protocols::fs::directory::{self, EntryKind};
use silica_protocols::net::tcp;
use silica_protocols::session::manager::{self, PowerAction, State as SessionState};
use silica_protocols::ui::compositor::{self, Anchor, ShellHotkey, SurfaceRole, WindowAction};
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::notifications as notif_proto;
use silica_protocols::ui::surface::{MaterialKind, MaterialRegion};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::sys::{self, Cap, Rights, Wait};
use silica_rt::{ProcessInfo, slots};
use silica_sdk::{Surface, SurfaceKind, SurfaceSpec};
use silica_ui::font::GlyphAtlas;
use silica_ui::kit::KitRuntime;
use silica_ui::tokens::{AccentColor, Radii, Theme, ThemeKind};

use shelld::dock::{DOCK_EXCLUSIVE_ZONE, DOCK_RADIUS, DOCK_SURFACE_H, DockTarget, DockView};
use shelld::login::{LoginAction, LoginView};
use shelld::model::{
    AudioInput, AudioOutput, HomeFileEntry, NetSnapshot, OverlayKind, PopoverKind, ShellApp, ShellCommand, ShellGrant, ShellModel,
    ShellNotif, ShellWindow,
};
use shelld::notifications::{BANNER_SIZE, build_banner_view};
use shelld::popovers::{build_popover_view, popover_size};
use shelld::prism::{PRISM_SIZE, apply_prism_msg, build_prism_view, handle_prism_key};
use shelld::switcher::{build_switcher_view, handle_switcher_key, switcher_size};

silica_rt::main!(shell_main);

// Non-colliding `slots::EVENTS` bits for zero-poll event-driven wakeups.
const SIG_DOCK_EV: u64 = 1 << 16;
const SIG_POPUP_EV: u64 = 1 << 17;
const SIG_OVERLAY_EV: u64 = 1 << 18;
const SIG_BANNER_EV: u64 = 1 << 19;
const SIG_LOGIN_EV: u64 = 1 << 20;
const SIG_WINDOWS_CHANGED: u64 = 1 << 21;
const SIG_HOTKEY: u64 = 1 << 22;
const SIG_PREFS_CHANGED: u64 = 1 << 23;
const SIG_NOTIF_CHANGED: u64 = 1 << 24;

// Canonical init service grant order from `system/desktop/shell/Cargo.toml`:
//   needs = [
//     "silica.ui.Compositor:surface+shell",
//     "silica.session.Manager:observe+control+launch",
//     "silica.audio.Mixer:control",
//     "silica.net.Tcp:observe",
//   ]
const SLOT_COMPOSITOR: Cap = Cap(slots::FIRST_GRANT);
const SLOT_SESSION: Cap = Cap(slots::FIRST_GRANT + 1);
const SLOT_AUDIO: Cap = Cap(slots::FIRST_GRANT + 2);
const SLOT_NET: Cap = Cap(slots::FIRST_GRANT + 3);

const FILE_RO_RIGHTS: u32 = 1 << 0;
const DIR_RO_RIGHTS: u32 = 1 << 0;
const HOME_WALK_LIMIT: usize = 160;
const HOME_WALK_MAX_DEPTH: usize = 2;

use silica_ui::kit::preferences::OwnedPrefs;

struct ShellAppState {
    comp: compositor::Client<Channel, Handle>,
    sess: manager::Client<Channel, Handle>,
    audio: mixer::Client<Channel, Handle>,
    net: tcp::Client<Channel, Handle>,
    notifs: Option<notif_proto::Client<Channel, Handle>>,
    home: Option<directory::Client<Channel, Handle>>,

    model: ShellModel,
    full_prefs: Option<OwnedPrefs>,
    compositor_restarts: u32,
    compositor_needs_reconnect: bool,
    display_w: u32,
    display_h: u32,
    atlas: GlyphAtlas,

    // Active surfaces (created/destroyed strictly on demand).
    login_surf: Option<Surface>,
    login_view: LoginView,
    dock_surf: Option<Surface>,
    dock_view: DockView,
    icon_sources: Vec<(String, String, String)>,
    picture: Option<Surface>,
    picture_path: String,
    dock_mode: Option<(bool, bool)>,

    popup_surf: Option<Surface>,
    popup_kind: Option<PopoverKind>,
    popup_rt: KitRuntime,

    overlay_surf: Option<Surface>,
    overlay_kind: OverlayKind,
    overlay_rt: KitRuntime,

    banner_surf: Option<Surface>,
    banner_notif_id: Option<u64>,
    banner_rt: KitRuntime,

    dirty_dock: bool,
    dirty_popup: bool,
    dirty_overlay: bool,
    dirty_banner: bool,
    dirty_login: bool,
}

impl ShellAppState {
    fn new() -> Self {
        Self {
            comp: compositor::Client::from(Channel::new(SLOT_COMPOSITOR)),
            sess: manager::Client::from(Channel::new(SLOT_SESSION)),
            audio: mixer::Client::from(Channel::new(SLOT_AUDIO)),
            net: tcp::Client::from(Channel::new(SLOT_NET)),
            notifs: None,
            home: None,
            model: ShellModel::new(),
            full_prefs: None,
            compositor_restarts: 0,
            compositor_needs_reconnect: false,
            display_w: 1280,
            display_h: 720,
            atlas: GlyphAtlas::new(),
            login_surf: None,
            login_view: LoginView::default(),
            dock_surf: None,
            dock_view: DockView::default(),
            icon_sources: Vec::new(),
            picture: None,
            picture_path: String::new(),
            dock_mode: None,
            popup_surf: None,
            popup_kind: None,
            popup_rt: KitRuntime::new(),
            overlay_surf: None,
            overlay_kind: OverlayKind::None,
            overlay_rt: KitRuntime::new(),
            banner_surf: None,
            banner_notif_id: None,
            banner_rt: KitRuntime::new(),
            dirty_dock: true,
            dirty_popup: false,
            dirty_overlay: false,
            dirty_banner: false,
            dirty_login: true,
        }
    }

    fn current_theme(&self) -> Theme {
        let kind = if self.model.prefs.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        Theme::with_accent(kind, AccentColor::from_u8(self.model.prefs.accent))
    }

    fn derive_event_note(bit: u64) -> Option<Handle> {
        let slot = free_slot()?;
        if sys::cap_derive(slots::SPACE, slot, slots::EVENTS, Rights::WRITE, bit).is_ok() {
            Some(Handle::new(Cap(slot)))
        } else {
            release_slot(slot);
            None
        }
    }

    fn register_compositor_watches(&mut self) {
        if let Some(n) = Self::derive_event_note(SIG_WINDOWS_CHANGED) {
            let _ = self.comp.watch_windows(n);
        }
        if let Some(n) = Self::derive_event_note(SIG_HOTKEY) {
            let _ = self.comp.poll_hotkey(Some(n));
        }
    }

    fn register_session_watches(&mut self) {
        if let Some(n) = Self::derive_event_note(SIG_PREFS_CHANGED) {
            let _ = self.sess.watch_preferences(n);
        }
    }

    fn register_notif_watch(&mut self) {
        if let Some(ref mut nc) = self.notifs
            && let Some(n) = Self::derive_event_note(SIG_NOTIF_CHANGED)
        {
            let _ = nc.watch(n);
        }
    }

    fn ensure_notifications_client(&mut self) {
        if self.notifs.is_some() {
            return;
        }
        if let Ok(r) = self.sess.open_notifications() {
            self.notifs = Some(notif_proto::Client::from(Channel::owned(r.notifications)));
            self.register_notif_watch();
        }
    }

    fn refresh_clock(&mut self) {
        self.model.uptime_secs = silica_rt::clock().now() / 1_000_000_000;
        self.model.wall_secs = silica_rt::time::now().map(|w| w.ns / 1_000_000_000);
    }

    fn refresh_displays(&mut self) {
        if let Ok(r) = self.comp.displays_v2()
            && let Some(d) = r.displays.iter().next()
            && d.width >= 320
            && d.height >= 240
        {
            self.display_w = d.width;
            self.display_h = d.height;
            return;
        }
        if let Ok(r) = self.comp.displays()
            && let Some(d) = r.displays.iter().next()
            && d.width >= 320
            && d.height >= 240
        {
            self.display_w = d.width;
            self.display_h = d.height;
        }
    }

    fn refresh_session(&mut self) {
        let prev_locked = self.model.locked;
        if let Ok(r) = self.sess.status() {
            if r.status.compositor_restarts != self.compositor_restarts {
                if self.compositor_restarts != 0 || self.dock_surf.is_some() || self.login_surf.is_some() {
                    self.compositor_needs_reconnect = true;
                }
                self.compositor_restarts = r.status.compositor_restarts;
            }
            self.model.locked = r.status.state == SessionState::Locked;
            self.model.user = String::from(r.status.user);
            self.model.tpm_verified = r.status.tpm_verified;
            self.model.prefs.dark_theme = r.status.dark_theme;
            self.login_view.user = self.model.user.clone();
        }
        if let Ok(c) = self.sess.credential_status() {
            self.model.configured = c.configured;
            if !c.user.is_empty() {
                self.model.user = String::from(c.user);
                self.login_view.user = self.model.user.clone();
            }
        }
        if let Ok(p) = self.sess.get_preferences() {
            let owned = OwnedPrefs::from_wire(&p.prefs);
            self.model.prefs.dark_theme = owned.dark_theme;
            self.model.prefs.accent = owned.accent;
            self.model.prefs.dock_pins = owned.dock_pins.clone();
            self.model.prefs.dock_size = owned.dock_size;
            self.model.prefs.dock_magnify = owned.dock_magnify;
            self.model.prefs.reduce_motion = owned.reduce_motion;
            self.model.prefs.dock_autohide = owned.dock_autohide;
            self.model.prefs.timezone = owned.timezone.clone();
            self.model.prefs.locale = owned.locale.clone();
            self.model.prefs.dnd = owned.dnd;
            self.full_prefs = Some(owned);
        }
        if let Ok(a) = self.sess.apps() {
            let sources: Vec<_> = a
                .apps
                .iter()
                .filter(|e| !e.icon_path.is_empty())
                .map(|e| (String::from(e.app_id), String::from(e.version), String::from(e.icon_path)))
                .collect();
            if self.icon_sources != sources {
                self.dock_view.icons = pictures::icons(&sources);
                self.icon_sources = sources;
            }
            self.model.apps = a
                .apps
                .iter()
                .map(|e| ShellApp {
                    app_id: String::from(e.app_id),
                    name: String::from(e.name),
                    description: String::from(e.description),
                    version: String::from(e.version),
                    running: e.running,
                    restarts: e.restarts,
                })
                .collect();
        }
        if let Ok(g) = self.sess.list_grants() {
            self.model.grants = g
                .grants
                .iter()
                .filter(|x| x.active)
                .map(|x| ShellGrant {
                    grant_id: x.grant_id,
                    app_id: String::from(x.app_id),
                    app_name: String::from(x.app_name),
                    scope_label: String::from(x.scope_label),
                })
                .collect();
        }

        if prev_locked != self.model.locked {
            self.sync_lock_surfaces();
        }
        self.sync_picture();
        self.dirty_dock = true;
        self.dirty_login = true;
        self.dirty_popup = true;
        self.dirty_overlay = true;
    }

    fn refresh_windows(&mut self) {
        if let Ok(r) = self.comp.windows() {
            let prev_fs = self.model.has_fullscreen_window();
            self.model.windows = r
                .windows
                .iter()
                .map(|w| ShellWindow {
                    surface_id: w.surface_id,
                    app_id: String::from(w.app_id),
                    title: String::from(w.title),
                    focused: w.focused,
                    minimized: w.minimized,
                    fullscreen: w.tile == silica_protocols::ui::surface::Tile::Fullscreen.raw(),
                })
                .collect();
            if self.model.has_fullscreen_window() != prev_fs {
                self.ensure_dock_surface();
            }
            self.dirty_dock = true;
            if self.overlay_kind == OverlayKind::Switcher {
                self.dirty_overlay = true;
            }
        }
    }

    fn refresh_audio(&mut self) {
        if let Ok(r) = self.audio.list_outputs() {
            self.model.audio.volume_pct = r.master_volume_pct;
            self.model.audio.muted = r.muted;
            self.model.audio.outputs =
                r.outputs.iter().map(|o| AudioOutput { id: o.id, name: String::from(o.name), active: o.active }).collect();
            self.dirty_dock = true;
            self.dirty_popup = true;
        }
        if let Ok(r) = self.audio.list_inputs() {
            self.model.audio.input_muted = r.muted;
            self.model.audio.inputs =
                r.inputs.iter().map(|i| AudioInput { id: i.id, name: String::from(i.name), active: i.active }).collect();
            self.dirty_popup = true;
        }
    }

    fn refresh_net(&mut self) {
        if let Ok(r) = self.net.inspect() {
            self.model.net = NetSnapshot { ipv4: r.ipv4, prefix: r.prefix, router: r.router, active_conns: r.active_conns };
            self.dirty_dock = true;
            self.dirty_popup = true;
        }
    }

    fn refresh_notifications(&mut self) {
        self.ensure_notifications_client();
        let mut drop_client = false;
        if let Some(ref mut nc) = self.notifs {
            match nc.list() {
                Ok(r) => {
                    self.model.prefs.dnd = r.dnd;
                    self.model.notifications = r
                        .items
                        .iter()
                        .map(|n| ShellNotif {
                            id: n.id,
                            app_id: String::from(n.app_id),
                            title: String::from(n.title),
                            body: String::from(n.body),
                            actions: n.actions.iter().map(String::from).collect(),
                            timestamp_s: n.timestamp_s,
                            read: n.read,
                        })
                        .collect();
                    self.dirty_dock = true;
                    self.dirty_popup = true;
                    self.dirty_banner = true;
                }
                Err(CallError::Transport(TransportError::PeerGone | TransportError::Revoked)) => {
                    drop_client = true;
                }
                Err(_) => {}
            }
        }
        if drop_client {
            self.notifs = None;
        }
        self.sync_banner_surface();
    }

    fn refresh_home_index(&mut self) {
        if self.model.locked {
            self.home = None;
            self.model.home_files.clear();
            return;
        }
        if self.home.is_none()
            && let Ok(r) = self.sess.open_home()
        {
            self.home = Some(directory::Client::from(Channel::owned(r.home)));
        }
        let Some(ref mut dir) = self.home else { return };
        let mut entries = Vec::new();
        walk_home_dir(dir, "", 0, &mut entries);
        self.model.home_files = entries;
    }

    /// Tear down or spawn Login vs Dock surfaces whenever locked state flips.
    fn sync_lock_surfaces(&mut self) {
        if self.model.locked {
            self.picture = None;
            self.dock_view.revealed = false;
            self.dock_surf = None;
            self.popup_surf = None;
            self.popup_kind = None;
            self.overlay_surf = None;
            self.overlay_kind = OverlayKind::None;
            self.banner_surf = None;
            self.banner_notif_id = None;
            self.model.popover = None;
            self.model.overlay = OverlayKind::None;
            self.home = None;
            self.model.home_files.clear();
            self.login_view.clear_secrets();
            self.ensure_login_surface();
        } else {
            self.login_view.clear_secrets();
            self.login_surf = None;
            self.login_view.release_wallpaper();
            self.ensure_dock_surface();
            self.refresh_home_index();
            self.sync_banner_surface();
        }
    }

    fn ensure_login_surface(&mut self) {
        if !self.model.locked {
            return;
        }
        if self.login_surf.as_ref().is_some_and(|s| s.is_connected() && s.lost().is_none()) {
            return;
        }
        let spec = SurfaceSpec {
            title: String::from("Silica Login"),
            role: SurfaceRole::Login,
            min_width: self.display_w,
            min_height: self.display_h,
            glass_height: 0,
        };
        let mut surf = Surface::on(SLOT_COMPOSITOR, spec, self.display_w, self.display_h);
        surf.set_event_signal(SIG_LOGIN_EV);
        surf.set_initial_dark_theme(self.model.prefs.dark_theme);
        if surf.connect() {
            self.login_surf = Some(surf);
            self.dirty_login = true;
        }
    }

    fn ensure_dock_surface(&mut self) {
        if self.model.locked {
            return;
        }
        let hide = self.model.prefs.dock_autohide || self.model.has_fullscreen_window();
        let collapsed = hide && !self.dock_view.revealed && self.popup_surf.is_none() && !self.dock_view.animating();
        if self.dock_mode != Some((hide, collapsed)) {
            self.dock_surf = None;
            self.dock_mode = Some((hide, collapsed));
            self.dirty_dock = true;
        }
        let height = if collapsed { 5 } else { DOCK_SURFACE_H };
        if self.dock_surf.as_ref().is_some_and(|s| s.is_connected() && s.lost().is_none()) {
            return;
        }
        let spec = SurfaceSpec {
            title: String::from("Dock"),
            role: SurfaceRole::Panel,
            min_width: self.display_w,
            min_height: height,
            glass_height: 0,
        };
        let mut surf = Surface::on(SLOT_COMPOSITOR, spec, self.display_w, height);
        surf.set_kind(SurfaceKind::Panel { anchor: Anchor::Bottom, exclusive_zone: if hide { 0 } else { DOCK_EXCLUSIVE_ZONE } });
        surf.set_event_signal(SIG_DOCK_EV);
        surf.set_initial_dark_theme(self.model.prefs.dark_theme);
        if surf.connect() {
            self.dock_surf = Some(surf);
            self.dirty_dock = true;
        }
    }

    fn open_popover(&mut self, kind: PopoverKind) {
        if self.model.locked {
            return;
        }
        if self.model.popover.as_ref() == Some(&kind) {
            self.close_popover();
            return;
        }
        match &kind {
            PopoverKind::Sound | PopoverKind::ControlCenter => self.refresh_audio(),
            PopoverKind::Network => self.refresh_net(),
            PopoverKind::Shield => {
                if let Ok(g) = self.sess.list_grants() {
                    self.model.grants = g
                        .grants
                        .iter()
                        .filter(|x| x.active)
                        .map(|x| ShellGrant {
                            grant_id: x.grant_id,
                            app_id: String::from(x.app_id),
                            app_name: String::from(x.app_name),
                            scope_label: String::from(x.scope_label),
                        })
                        .collect();
                }
            }
            PopoverKind::Clock => self.refresh_notifications(),
            PopoverKind::AppMenu(_) => {}
        }
        self.close_overlay();
        self.model.popover = Some(kind.clone());
        self.popup_kind = Some(kind.clone());
        self.popup_rt = KitRuntime::new();

        let (pw, ph) = popover_size(&kind, &self.model);
        let target = match &kind {
            PopoverKind::Clock => DockTarget::Clock,
            PopoverKind::Network => DockTarget::Network,
            PopoverKind::Sound => DockTarget::Sound,
            PopoverKind::Shield => DockTarget::Shield,
            PopoverKind::ControlCenter => DockTarget::ControlCenter,
            PopoverKind::AppMenu(id) => DockTarget::App(id.clone()),
        };
        let (ax, ay) = self.dock_view.layout.popup_anchor(&target, pw, ph);
        let parent_id = self.dock_surf.as_ref().map_or(0, Surface::surface_id);

        let spec =
            SurfaceSpec { title: String::from("Shell Popover"), role: SurfaceRole::Popup, min_width: pw, min_height: ph, glass_height: 0 };
        let mut surf = Surface::on(SLOT_COMPOSITOR, spec, pw, ph);
        surf.set_kind(SurfaceKind::Popup { parent_surface_id: parent_id, anchor_x: ax, anchor_y: ay });
        surf.set_event_signal(SIG_POPUP_EV);
        surf.set_initial_dark_theme(self.model.prefs.dark_theme);
        if surf.connect() {
            let mat = [MaterialRegion { x: 0, y: 0, width: pw, height: ph, radius: Radii::CARD, kind: MaterialKind::Popover }];
            surf.set_regions(&[], &[], &mat);
            self.popup_surf = Some(surf);
            self.dirty_popup = true;
            self.dirty_dock = true;
        } else {
            self.close_popover();
        }
    }

    fn close_popover(&mut self) {
        if let Some(mut surface) = self.popup_surf.take() {
            surface.activate(silica_sdk::HeaderControl::Close);
        }
        self.popup_kind = None;
        self.model.popover = None;
        self.dirty_popup = false;
        self.dirty_dock = true;
    }

    fn open_overlay(&mut self, kind: OverlayKind) {
        if self.model.locked || kind == OverlayKind::None {
            self.close_overlay();
            return;
        }
        self.close_popover();
        if kind == OverlayKind::Prism {
            self.model.prism_query.clear();
            self.model.prism_selected = 0;
            self.refresh_home_index();
        } else if kind == OverlayKind::Switcher {
            self.refresh_windows();
            self.model.switcher_selected = if self.model.windows.len() > 1 { 1 } else { 0 };
        }
        self.model.overlay = kind;
        self.overlay_kind = kind;
        self.overlay_rt = if kind == OverlayKind::Prism { shelld::prism::prism_runtime() } else { KitRuntime::new() };
        let (ow, oh) = match kind {
            OverlayKind::Prism => PRISM_SIZE,
            OverlayKind::Switcher => switcher_size(&self.model),
            OverlayKind::None => return,
        };
        let title = if kind == OverlayKind::Prism { "Command Prism" } else { "Switch Window" };
        let spec = SurfaceSpec { title: String::from(title), role: SurfaceRole::Overlay, min_width: ow, min_height: oh, glass_height: 0 };
        let mut surf = Surface::on(SLOT_COMPOSITOR, spec, ow, oh);
        surf.set_event_signal(SIG_OVERLAY_EV);
        surf.set_initial_dark_theme(self.model.prefs.dark_theme);
        if surf.connect() {
            let mat = [MaterialRegion { x: 0, y: 0, width: ow, height: oh, radius: Radii::PANEL, kind: MaterialKind::Popover }];
            // A launcher is all content. The fallback window title bar would
            // steal presses on the search field and Escape button.
            let content = silica_protocols::ui::surface::Rect { x: 0, y: 0, width: ow, height: oh };
            surf.set_regions(&[], &[content], &mat);
            self.overlay_surf = Some(surf);
            self.dirty_overlay = true;
            self.dirty_dock = true;
        } else {
            self.close_overlay();
        }
    }

    fn close_overlay(&mut self) {
        // Explicitly remove the input grab before focusing the selected window.
        if let Some(mut surface) = self.overlay_surf.take() {
            surface.activate(silica_sdk::HeaderControl::Close);
        }
        self.overlay_kind = OverlayKind::None;
        self.model.overlay = OverlayKind::None;
        self.dirty_overlay = false;
        self.dirty_dock = true;
    }

    fn sync_banner_surface(&mut self) {
        if self.model.locked {
            self.banner_surf = None;
            self.banner_notif_id = None;
            return;
        }
        let next_id = self.model.banner_notification().map(|n| n.id);
        if next_id == self.banner_notif_id {
            if next_id.is_some() {
                self.dirty_banner = true;
            }
            return;
        }
        self.banner_notif_id = next_id;
        let Some(_) = next_id else {
            self.banner_surf = None;
            self.dirty_banner = false;
            return;
        };
        let (bw, bh) = BANNER_SIZE;
        let parent_id = self.dock_surf.as_ref().map_or(0, Surface::surface_id);
        let ax = (self.display_w as i32) - (bw as i32) - 16;
        let ay = -((self.display_h as i32) - (DOCK_SURFACE_H as i32)) + 16;
        let spec =
            SurfaceSpec { title: String::from("Notification"), role: SurfaceRole::Popup, min_width: bw, min_height: bh, glass_height: 0 };
        let mut surf = Surface::on(SLOT_COMPOSITOR, spec, bw, bh);
        surf.set_kind(SurfaceKind::Popup { parent_surface_id: parent_id, anchor_x: ax, anchor_y: ay });
        surf.set_event_signal(SIG_BANNER_EV);
        surf.set_initial_dark_theme(self.model.prefs.dark_theme);
        if surf.connect() {
            let mat = [MaterialRegion { x: 0, y: 0, width: bw, height: bh, radius: Radii::CARD, kind: MaterialKind::Popover }];
            surf.set_regions(&[], &[], &mat);
            self.banner_rt = KitRuntime::new();
            self.banner_surf = Some(surf);
            self.dirty_banner = true;
        }
    }

    fn execute_command(&mut self, cmd: ShellCommand) {
        match cmd {
            ShellCommand::LaunchApp(target) => {
                self.close_overlay();
                self.close_popover();
                if !self.model.prefs.reduce_motion {
                    self.dock_view.launch(target.split(':').next().unwrap_or(&target), silica_rt::clock().now());
                    self.dirty_dock = true;
                }
                // Activation delivers arguments to an existing app. Only the
                // shell can bring its window back in front of the desktop.
                let launched = if let Some(page) = target.strip_prefix("settings:") {
                    let args = [page];
                    self.sess.launch_with_args("settings", Array::new(&args)).ok().map(|_| "settings")
                } else if let Some(rel) = target.strip_prefix("open:") {
                    self.open_home_file(rel);
                    None
                } else {
                    self.sess.launch(&target).ok().map(|_| target.as_str())
                };
                if let Some(app) = launched
                    && let Some(w) = self.model.windows.iter().find(|w| w.app_id == app)
                {
                    let _ = self.comp.control_window(w.surface_id, WindowAction::Focus);
                }
                self.refresh_windows();
            }
            ShellCommand::FocusWindow(id) => {
                self.close_overlay();
                self.close_popover();
                let _ = self.comp.control_window(id, WindowAction::Focus);
                self.refresh_windows();
            }
            ShellCommand::MinimizeWindow(id) => {
                self.close_popover();
                let _ = self.comp.control_window(id, WindowAction::Minimize);
                self.refresh_windows();
            }
            ShellCommand::RestoreWindow(id) => {
                self.close_overlay();
                self.close_popover();
                let _ = self.comp.control_window(id, WindowAction::Restore);
                self.refresh_windows();
            }
            ShellCommand::CloseWindow(id) => {
                self.close_popover();
                let _ = self.comp.control_window(id, WindowAction::Close);
                self.refresh_windows();
            }
            ShellCommand::ForceQuitApp(app_id) => {
                self.close_popover();
                let _ = self.sess.force_quit(&app_id);
                self.refresh_session();
                self.refresh_windows();
            }
            ShellCommand::MovePin(app_id, index) => {
                self.model.move_pin(app_id, index);
                self.persist_prefs();
                self.dirty_dock = true;
            }
            ShellCommand::TogglePinApp(app_id) => {
                if let Some(pos) = self.model.prefs.dock_pins.iter().position(|p| p == &app_id) {
                    self.model.prefs.dock_pins.remove(pos);
                } else {
                    self.model.prefs.dock_pins.push(app_id);
                }
                self.persist_prefs();
                self.dirty_dock = true;
                self.dirty_popup = true;
            }
            ShellCommand::SetTheme(dark) => {
                self.model.prefs.dark_theme = dark;
                let _ = self.sess.set_theme(dark);
                self.persist_prefs();
                self.dirty_dock = true;
                self.dirty_popup = true;
                self.dirty_overlay = true;
                self.dirty_banner = true;
                self.dirty_login = true;
            }
            ShellCommand::SetAccent(accent) => {
                self.model.prefs.accent = accent;
                self.persist_prefs();
                self.dirty_dock = true;
                self.dirty_popup = true;
            }
            ShellCommand::SetDnd(enabled) => {
                self.model.prefs.dnd = enabled;
                self.ensure_notifications_client();
                if let Some(ref mut nc) = self.notifs {
                    let _ = nc.set_dnd(enabled);
                }
                self.persist_prefs();
                self.sync_banner_surface();
                self.dirty_dock = true;
                self.dirty_popup = true;
            }
            ShellCommand::SetVolume(pct, muted) => {
                let clamped = pct.min(100);
                self.model.audio.volume_pct = clamped;
                self.model.audio.muted = muted;
                let _ = self.audio.set_master_volume(clamped, muted);
                self.dirty_dock = true;
                self.dirty_popup = true;
            }
            ShellCommand::SelectAudioOutput(id) => {
                let _ = self.audio.select_output(id);
                self.refresh_audio();
            }
            ShellCommand::SelectAudioInput(id) => {
                let _ = self.audio.select_input(id);
                self.refresh_audio();
            }
            ShellCommand::SetInputMute(muted) => {
                self.model.audio.input_muted = muted;
                let _ = self.audio.set_input_mute(muted);
                self.dirty_popup = true;
            }
            ShellCommand::RevokeGrant(grant_id) => {
                let _ = self.sess.revoke_grant(grant_id);
                self.model.grants.retain(|g| g.grant_id != grant_id);
                self.dirty_dock = true;
                self.dirty_popup = true;
            }
            ShellCommand::DismissNotif(id) => {
                self.ensure_notifications_client();
                if let Some(ref mut nc) = self.notifs {
                    let _ = nc.dismiss(id);
                }
                self.model.notifications.retain(|n| n.id != id);
                self.sync_banner_surface();
                self.dirty_dock = true;
                self.dirty_popup = true;
            }
            ShellCommand::RespondNotif(id, action_index) => {
                self.ensure_notifications_client();
                if let Some(ref mut nc) = self.notifs {
                    let _ = nc.respond(id, action_index);
                }
                self.model.notifications.retain(|n| n.id != id);
                self.sync_banner_surface();
                self.dirty_dock = true;
                self.dirty_popup = true;
            }
            ShellCommand::Power(action) => {
                self.close_overlay();
                self.close_popover();
                let _ = self.sess.power(action);
                if action == PowerAction::Lock || action == PowerAction::LogOut {
                    self.model.locked = true;
                    self.sync_lock_surfaces();
                }
            }
            ShellCommand::OpenPopover(kind) => self.open_popover(kind),
            ShellCommand::ClosePopover => self.close_popover(),
            ShellCommand::OpenPrism => {
                if self.overlay_kind == OverlayKind::Prism {
                    self.close_overlay();
                } else {
                    self.open_overlay(OverlayKind::Prism);
                }
            }
            ShellCommand::CloseOverlay => self.close_overlay(),
        }
    }

    fn open_home_file(&mut self, rel_path: &str) {
        let Some(ref mut home) = self.home else { return };
        let parts: Vec<&str> = rel_path.split('/').filter(|p| !p.is_empty()).collect();
        let Some((&leaf, dirs)) = parts.split_last() else { return };
        if dirs.is_empty() {
            if let Ok(r) = home.open_file(leaf, FILE_RO_RIGHTS) {
                let _ = self.sess.open(r.file, leaf, guess_mime(leaf));
            }
            return;
        }
        let mut cur = match home.open_dir(dirs[0], DIR_RO_RIGHTS) {
            Ok(r) => directory::Client::from(Channel::owned(r.dir)),
            Err(_) => return,
        };
        for &seg in &dirs[1..] {
            cur = match cur.open_dir(seg, DIR_RO_RIGHTS) {
                Ok(r) => directory::Client::from(Channel::owned(r.dir)),
                Err(_) => return,
            };
        }
        if let Ok(r) = cur.open_file(leaf, FILE_RO_RIGHTS) {
            let _ = self.sess.open(r.file, leaf, guess_mime(leaf));
        }
    }

    fn persist_prefs(&mut self) {
        if let Some(ref mut pr) = self.full_prefs {
            pr.dark_theme = self.model.prefs.dark_theme;
            pr.accent = self.model.prefs.accent;
            pr.dock_pins = self.model.prefs.dock_pins.clone();
            pr.dock_size = self.model.prefs.dock_size;
            pr.dock_magnify = self.model.prefs.dock_magnify;
            pr.dock_autohide = self.model.prefs.dock_autohide;
            pr.timezone = self.model.prefs.timezone.clone();
            pr.dnd = self.model.prefs.dnd;

            let _ = pr.with_wire(|prefs| self.sess.set_preferences(prefs));
        }
    }

    fn drain_hotkeys(&mut self) {
        loop {
            let note = Self::derive_event_note(SIG_HOTKEY);
            match self.comp.poll_hotkey(note) {
                Ok(r) => match r.hotkey {
                    ShellHotkey::None | ShellHotkey::Unknown(_) => break,
                    ShellHotkey::CommandPrism => {
                        if !self.model.locked {
                            self.execute_command(ShellCommand::OpenPrism);
                        }
                    }
                    ShellHotkey::AppSwitcher => {
                        if !self.model.locked {
                            if self.overlay_kind == OverlayKind::Switcher {
                                let count = self.model.windows.len();
                                if count > 0 {
                                    self.model.switcher_selected = (self.model.switcher_selected + 1) % count;
                                    self.dirty_overlay = true;
                                }
                            } else {
                                self.open_overlay(OverlayKind::Switcher);
                            }
                        }
                    }
                    ShellHotkey::Lock => {
                        if !self.model.locked {
                            self.execute_command(ShellCommand::Power(PowerAction::Lock));
                        }
                    }
                    ShellHotkey::ToggleTheme => {
                        let next = !self.model.prefs.dark_theme;
                        self.execute_command(ShellCommand::SetTheme(next));
                    }
                },
                Err(_) => break,
            }
        }
    }

    fn poll_surfaces(&mut self) {
        let now_ns = silica_rt::clock().now();
        let mut cmds: Vec<ShellCommand> = Vec::new();
        let mut login_acts: Vec<LoginAction> = Vec::new();

        // 1. Login surface events
        if let Some(ref mut surf) = self.login_surf {
            let mut evs = Vec::new();
            surf.poll_events(&mut evs);
            for ev in evs {
                if matches!(ev, UiEvent::Configure { .. }) {
                    self.dirty_login = true;
                } else {
                    let (dirty, act) = self.login_view.handle_event(ev, self.model.configured);
                    if dirty {
                        self.dirty_login = true;
                    }
                    if let Some(a) = act {
                        login_acts.push(a);
                    }
                }
            }
        }
        for act in login_acts {
            match act {
                LoginAction::ToggleTheme => {
                    let next = !self.model.prefs.dark_theme;
                    self.execute_command(ShellCommand::SetTheme(next));
                }
                LoginAction::Power(p) => {
                    let _ = self.sess.power(p);
                }
                LoginAction::Setup(user, pass) => match self.sess.set_credentials(&user, "", &pass) {
                    Ok(_) => {
                        let _ = self.sess.login(&user, &pass);
                        self.refresh_session();
                        self.refresh_windows();
                    }
                    Err(_) => {
                        self.login_view.status = String::from("Could not save credentials.");
                        self.dirty_login = true;
                    }
                },
                LoginAction::Unlock(user, pass) => match self.sess.login(&user, &pass) {
                    Ok(_) => {
                        self.login_view.status.clear();
                        self.refresh_session();
                        self.refresh_windows();
                    }
                    Err(_) => {
                        self.login_view.status = String::from("Incorrect passphrase. Try again.");
                        self.dirty_login = true;
                    }
                },
            }
        }

        if let Some(s) = &mut self.picture {
            s.poll_events(&mut Vec::new());
        }
        // 2. Dock surface events
        let mut dock_configured = false;
        if let Some(ref mut surf) = self.dock_surf {
            let mut evs = Vec::new();
            surf.poll_events(&mut evs);
            for ev in evs {
                if matches!(ev, UiEvent::Configure { .. }) {
                    dock_configured = true;
                    self.dirty_dock = true;
                } else {
                    let (dirty, cmd) = self.dock_view.handle_event(&ev, &mut self.model);
                    if dirty {
                        self.dirty_dock = true;
                    }
                    if let Some(c) = cmd {
                        cmds.push(c);
                    }
                }
            }
        }
        if dock_configured {
            self.refresh_windows();
            self.refresh_session();
        }

        // 3. Popover surface events
        if let (Some(kind), Some(surf)) = (self.popup_kind.clone(), self.popup_surf.as_mut()) {
            let mut evs = Vec::new();
            surf.poll_events(&mut evs);
            let tree = build_popover_view(&kind, &self.model);
            let mut close_it = false;
            for ev in evs {
                match ev {
                    UiEvent::Configure { .. } => {
                        self.popup_rt.invalidate();
                        self.dirty_popup = true;
                        if !surf.focused() {
                            close_it = true;
                        }
                    }
                    UiEvent::Close => close_it = true,
                    other => {
                        let out = self.popup_rt.handle_event(other, &tree, now_ns, || None);
                        if out.redraw {
                            self.dirty_popup = true;
                        }
                        cmds.extend(out.messages);
                    }
                }
            }
            if close_it {
                cmds.push(ShellCommand::ClosePopover);
            }
        }

        // 4. Overlay surface events (Prism or Switcher)
        if self.overlay_kind != OverlayKind::None
            && let Some(surf) = self.overlay_surf.as_mut()
        {
            let mut evs = Vec::new();
            surf.poll_events(&mut evs);
            let mut close_it = false;
            for ev in evs {
                match ev {
                    UiEvent::Configure { .. } => {
                        self.overlay_rt.invalidate();
                        self.dirty_overlay = true;
                        if !surf.focused() {
                            close_it = true;
                        }
                    }
                    UiEvent::Close => close_it = true,
                    other => match self.overlay_kind {
                        OverlayKind::Prism => {
                            let (consumed, key_cmd) = handle_prism_key(&mut self.model, &other);
                            if let Some(c) = key_cmd {
                                cmds.push(c);
                            }
                            if consumed {
                                self.dirty_overlay = true;
                            } else {
                                let results = self.model.prism_results();
                                let tree = build_prism_view(&self.model, &results);
                                let out = self.overlay_rt.handle_event(other, &tree, now_ns, || None);
                                if out.redraw {
                                    self.dirty_overlay = true;
                                }
                                for msg in out.messages {
                                    if let Some(c) = apply_prism_msg(&mut self.model, &results, msg) {
                                        cmds.push(c);
                                    }
                                    self.dirty_overlay = true;
                                }
                            }
                        }
                        OverlayKind::Switcher => {
                            let (consumed, key_cmd) = handle_switcher_key(&mut self.model, &other);
                            if let Some(c) = key_cmd {
                                cmds.push(c);
                            }
                            if consumed {
                                self.dirty_overlay = true;
                            } else {
                                let tree = build_switcher_view(&self.model);
                                let out = self.overlay_rt.handle_event(other, &tree, now_ns, || None);
                                if out.redraw {
                                    self.dirty_overlay = true;
                                }
                                cmds.extend(out.messages);
                            }
                        }
                        OverlayKind::None => {}
                    },
                }
            }
            if close_it {
                cmds.push(ShellCommand::CloseOverlay);
            }
        }

        // 5. Notification banner events
        if let (Some(nid), Some(surf)) = (self.banner_notif_id, self.banner_surf.as_mut())
            && let Some(notif) = self.model.notifications.iter().find(|n| n.id == nid).cloned()
        {
            let mut evs = Vec::new();
            surf.poll_events(&mut evs);
            let tree = build_banner_view(&notif);
            for ev in evs {
                if matches!(ev, UiEvent::Configure { .. }) {
                    self.banner_rt.invalidate();
                    self.dirty_banner = true;
                } else {
                    let out = self.banner_rt.handle_event(ev, &tree, now_ns, || None);
                    if out.redraw {
                        self.dirty_banner = true;
                    }
                    cmds.extend(out.messages);
                }
            }
        }

        for cmd in cmds {
            self.execute_command(cmd);
        }
    }

    fn render_dirty_surfaces(&mut self) {
        let th = self.current_theme();
        let dark = self.model.prefs.dark_theme;

        // 1. Login surface
        if self.dirty_login
            && let Some(ref mut surf) = self.login_surf
        {
            let (hm, _, dl) = self.model.formatted_clock();
            if let Some(mut canvas) = surf.scaled_canvas() {
                self.login_view.render(&mut canvas, &mut self.atlas, &th, dark, self.model.configured, self.model.tpm_verified, &hm, &dl);
                let _ = surf.push_a11y_tree(&self.login_view.a11y);
                let _ = surf.present(&[]);
                self.dirty_login = false;
            }
        }

        self.dirty_dock |= self.dock_view.advance(silica_rt::clock().now());
        self.ensure_dock_surface();
        // 2. Dock surface
        if self.dirty_dock
            && let Some(ref mut surf) = self.dock_surf
            && let Some(mut canvas) = surf.scaled_canvas()
        {
            self.dock_view.render(&mut canvas, &mut self.atlas, &th, &self.model, false);
            let pill = self.dock_view.layout.pill;
            let mat =
                [MaterialRegion { x: pill.x, y: pill.y, width: pill.w, height: pill.h, radius: DOCK_RADIUS, kind: MaterialKind::Dock }];
            surf.set_regions(&[], &[], if pill.is_empty() { &[] } else { &mat });
            let _ = surf.push_a11y_tree(&self.dock_view.a11y);
            let _ = surf.present(&[]);
            self.dirty_dock = false;
        }

        // 3. Popover surface
        if self.dirty_popup
            && let (Some(kind), Some(surf)) = (self.popup_kind.clone(), self.popup_surf.as_mut())
        {
            let tree = build_popover_view(&kind, &self.model);
            if let Some(mut canvas) = surf.scaled_canvas() {
                let damage = self.popup_rt.render(&mut canvas, &mut self.atlas, &th, false, "Popover", true, &tree);
                if !damage.is_empty() {
                    let _ = surf.push_a11y_tree(self.popup_rt.a11y());
                    let _ = surf.present(&[]);
                }
                self.dirty_popup = false;
            }
        }

        // 4. Overlay surface
        if self.dirty_overlay
            && self.overlay_kind != OverlayKind::None
            && let Some(surf) = self.overlay_surf.as_mut()
        {
            match self.overlay_kind {
                OverlayKind::Prism => {
                    let results = self.model.prism_results();
                    let tree = build_prism_view(&self.model, &results);
                    if let Some(mut canvas) = surf.scaled_canvas() {
                        let damage = self.overlay_rt.render(&mut canvas, &mut self.atlas, &th, false, "Command Prism", true, &tree);
                        if !damage.is_empty() {
                            let _ = surf.push_a11y_tree(self.overlay_rt.a11y());
                            let _ = surf.present(&[]);
                        }
                        self.dirty_overlay = false;
                    }
                }
                OverlayKind::Switcher => {
                    let tree = build_switcher_view(&self.model);
                    if let Some(mut canvas) = surf.scaled_canvas() {
                        let damage = self.overlay_rt.render(&mut canvas, &mut self.atlas, &th, false, "Switch Window", true, &tree);
                        if !damage.is_empty() {
                            let _ = surf.push_a11y_tree(self.overlay_rt.a11y());
                            let _ = surf.present(&[]);
                        }
                        self.dirty_overlay = false;
                    }
                }
                OverlayKind::None => {}
            }
        }

        // 5. Notification banner surface
        if self.dirty_banner
            && let (Some(nid), Some(surf)) = (self.banner_notif_id, self.banner_surf.as_mut())
            && let Some(notif) = self.model.notifications.iter().find(|n| n.id == nid).cloned()
        {
            let tree = build_banner_view(&notif);
            if let Some(mut canvas) = surf.scaled_canvas() {
                let damage = self.banner_rt.render(&mut canvas, &mut self.atlas, &th, false, "Notification", true, &tree);
                if !damage.is_empty() {
                    let _ = surf.push_a11y_tree(self.banner_rt.a11y());
                    let _ = surf.present(&[]);
                }
                self.dirty_banner = false;
            }
        }
    }

    /// Reconnect surfaces and watches cleanly if the compositor restarted.
    fn recover_if_lost(&mut self) {
        let comp_lost = self.compositor_needs_reconnect
            || self.dock_surf.as_ref().is_some_and(|s| s.lost().is_some())
            || self.login_surf.as_ref().is_some_and(|s| s.lost().is_some())
            || (!self.model.locked && self.dock_surf.is_none())
            || (self.model.locked && self.login_surf.is_none());
        if comp_lost {
            self.compositor_needs_reconnect = false;
            self.dock_surf = None;
            self.login_surf = None;
            self.popup_surf = None;
            self.popup_kind = None;
            self.overlay_surf = None;
            self.overlay_kind = OverlayKind::None;
            self.banner_surf = None;
            self.banner_notif_id = None;
            self.refresh_displays();
            self.register_compositor_watches();
            self.sync_lock_surfaces();
            self.picture = None;
            self.sync_picture();
            self.refresh_windows();
        }
    }

    fn next_wait(&self) -> Wait {
        let now_ns = silica_rt::clock().now();
        if self.dock_view.animating() {
            return Wait::Until(now_ns.saturating_add(16_666_667));
        }
        let secs_left = match self.model.wall_secs {
            Some(utc) => silica_ui::tz::resolve_local_time(utc as i64, &self.model.prefs.timezone).secs_until_next_minute().max(1),
            None => 60u64.saturating_sub(self.model.uptime_secs % 60).max(1),
        };
        Wait::Until(now_ns.saturating_add(secs_left.saturating_mul(1_000_000_000)))
    }
}

fn walk_home_dir(dir: &mut directory::Client<Channel, Handle>, prefix: &str, depth: usize, out: &mut Vec<HomeFileEntry>) {
    if depth > HOME_WALK_MAX_DEPTH || out.len() >= HOME_WALK_LIMIT {
        return;
    }
    let mut subdirs: Vec<(String, String)> = Vec::new();
    let mut cursor = 0u64;
    while let Ok(r) = dir.entries(cursor) {
        for ent in r.entries.iter() {
            if out.len() >= HOME_WALK_LIMIT {
                break;
            }
            if ent.name.starts_with('.') {
                continue;
            }
            let rel = if prefix.is_empty() { String::from(ent.name) } else { alloc::format!("{prefix}/{}", ent.name) };
            let is_dir = ent.kind == EntryKind::Directory;
            out.push(HomeFileEntry { name: String::from(ent.name), rel_path: rel.clone(), is_dir });
            if is_dir && depth < HOME_WALK_MAX_DEPTH {
                subdirs.push((String::from(ent.name), rel));
            }
        }
        if r.next == 0 || out.len() >= HOME_WALK_LIMIT {
            break;
        }
        cursor = r.next;
    }
    for (name, rel) in subdirs {
        if out.len() >= HOME_WALK_LIMIT {
            break;
        }
        if let Ok(sub) = dir.open_dir(&name, DIR_RO_RIGHTS) {
            let mut child = directory::Client::from(Channel::owned(sub.dir));
            walk_home_dir(&mut child, &rel, depth + 1, out);
        }
    }
}

fn guess_mime(name: &str) -> &'static str {
    let lower = name.rsplit('.').next().unwrap_or("");
    if lower.eq_ignore_ascii_case("txt")
        || lower.eq_ignore_ascii_case("md")
        || lower.eq_ignore_ascii_case("toml")
        || lower.eq_ignore_ascii_case("rs")
    {
        "text/plain"
    } else if lower.eq_ignore_ascii_case("png") {
        "image/png"
    } else if lower.eq_ignore_ascii_case("html") || lower.eq_ignore_ascii_case("htm") {
        "text/html"
    } else {
        "application/octet-stream"
    }
}

fn shell_main(_info: &'static ProcessInfo) -> i64 {
    let mut app = ShellAppState::new();
    app.refresh_clock();
    app.refresh_displays();
    app.register_compositor_watches();
    app.register_session_watches();
    app.refresh_session();
    app.refresh_windows();
    app.refresh_audio();
    app.refresh_net();
    app.refresh_notifications();
    app.sync_lock_surfaces();
    app.render_dirty_surfaces();

    loop {
        let wait = app.next_wait();
        let bits = match sys::recv(slots::EVENTS, wait) {
            Ok(msg) => msg.badge,
            Err(_) => 0,
        };
        if bits & silica_rt::END != 0 {
            return 0;
        }
        app.refresh_clock();

        if bits == 0 && !app.dock_view.animating() {
            // Minute boundary crossed — update displayed clock.
            app.dirty_dock = true;
            app.dirty_login = true;
            if app.popup_kind == Some(PopoverKind::Clock) {
                app.dirty_popup = true;
            }
        }
        if bits & SIG_WINDOWS_CHANGED != 0 {
            app.refresh_windows();
            app.refresh_session();
            if let Some(n) = ShellAppState::derive_event_note(SIG_WINDOWS_CHANGED) {
                let _ = app.comp.watch_windows(n);
            }
        }
        if bits & SIG_HOTKEY != 0 {
            app.drain_hotkeys();
        }
        if bits & SIG_PREFS_CHANGED != 0 {
            app.refresh_session();
            app.register_session_watches();
        }
        if bits & SIG_NOTIF_CHANGED != 0 {
            app.refresh_notifications();
            app.register_notif_watch();
        }
        if bits & (SIG_DOCK_EV | SIG_POPUP_EV | SIG_OVERLAY_EV | SIG_BANNER_EV | SIG_LOGIN_EV) != 0 {
            app.poll_surfaces();
        }

        app.recover_if_lost();
        app.render_dirty_surfaces();
    }
}
