//! Declarative retained-mode application runner ([`KitApp`], [`KitWindow`], [`run_kit_app`]).
//!
//! Bridges [`silica_ui::kit`] to [`Surface`] (`silica.ui.Surface` v7):
//! - Automatic two-pass layout, RTL mirroring, and HiDPI scaling from the compositor state slot.
//! - Live theme (`Light` / `Dark`) and system [`AccentColor`] synchronization.
//! - Automatic `Surface::set_regions` (drag, controls, and live optical glass `MaterialRegion`s).
//! - Exact per-node damaged-rectangle `Surface::present` (buffer-age-2 coherent).
//! - Automatic push-model `Surface::push_a11y_tree` and `UiEvent::A11yPerform` dispatch.
//! - Focus-gated clipboard Cut/Copy/Paste, cursor sync, and strictly zero idle wakeups.

use alloc::string::String;
use alloc::vec::Vec;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::{MaterialKind as WireMaterialKind, MaterialRegion, Rect as WireRect, Tile};
use silica_rt::sys::{self, Wait};
use silica_rt::{ProcessInfo, slots};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::Rect;
use silica_ui::kit::{KitRuntime, Node, WindowControl};
use silica_ui::tokens::{AccentColor, MaterialKind, Theme, ThemeKind};

use crate::Surface;
use crate::grants::Grants;
use crate::surface::{HeaderControl, SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec};
use crate::window::{MIN_SURFACE_HEIGHT, MIN_SURFACE_WIDTH, WindowConfig, WindowError};

/// Immutable view context passed to [`KitApp::view`].
pub struct ViewCtx<'a> {
    /// Active semantic theme resolved for `(theme_kind, accent)`.
    pub theme: &'a Theme,
    /// Active desktop appearance (`ThemeKind::LIGHT` or `ThemeKind::DARK`).
    pub theme_kind: ThemeKind,
    /// Active system accent palette selected by the user.
    pub accent: AccentColor,
    /// Current surface width in logical pixels.
    pub width: u32,
    /// Current surface height in logical pixels.
    pub height: u32,
    /// Current compositor HiDPI scale percent (`100` = 1x, `200` = 2x).
    pub scale_pct: u32,
    /// Whether this window currently holds keyboard focus.
    pub focused: bool,
    /// Current compositor window tile state.
    pub tile: Tile,
    /// Whether right-to-left layout mirroring is active.
    pub rtl: bool,
}

/// Mutable update context passed to [`KitApp::update`] and [`KitApp::on_signal`].
pub struct UpdateCtx<'a> {
    grants: &'a Grants,
    surface: &'a mut Surface,
    rtl: &'a mut bool,
    close_requested: bool,
    title_update: Option<String>,
}

impl<'a> UpdateCtx<'a> {
    /// Application's startup capability grants.
    pub const fn grants(&self) -> &Grants {
        self.grants
    }

    /// Current surface width in logical pixels.
    pub const fn width(&self) -> u32 {
        let s = self.surface.scale_pct();
        if s <= 100 { self.surface.width() } else { ((self.surface.width() as u64 * 100) / s as u64) as u32 }
    }

    /// Current surface height in logical pixels.
    pub const fn height(&self) -> u32 {
        let s = self.surface.scale_pct();
        if s <= 100 { self.surface.height() } else { ((self.surface.height() as u64 * 100) / s as u64) as u32 }
    }

    /// Current HiDPI scale percentage (`100` = 1x, `200` = 2x).
    pub const fn scale_pct(&self) -> u32 {
        self.surface.scale_pct()
    }

    /// Active desktop theme kind (`ThemeKind::LIGHT` or `ThemeKind::DARK`).
    pub const fn theme_kind(&self) -> ThemeKind {
        if self.surface.dark_theme() { ThemeKind::DARK } else { ThemeKind::LIGHT }
    }

    /// Active system accent color.
    pub const fn accent(&self) -> AccentColor {
        AccentColor::from_u8(self.surface.accent())
    }

    /// Whether the window currently holds keyboard focus.
    pub const fn focused(&self) -> bool {
        self.surface.focused()
    }

    /// Current compositor tile state.
    pub const fn tile(&self) -> Tile {
        self.surface.tile()
    }

    /// Request closing the window and exiting the event loop cleanly.
    pub fn request_close(&mut self) {
        self.close_requested = true;
    }

    /// Request a window tile transition (`Floating`, `Left`, `Right`, `Maximized`, `Fullscreen`).
    pub fn request_tile(&mut self, tile: Tile) {
        self.surface.request_action(tile, false);
    }

    /// Execute a standard [`WindowControl`] emitted by [`silica_ui::kit::title_bar`].
    pub fn handle_window_control(&mut self, ctrl: WindowControl) {
        let hc = match ctrl {
            WindowControl::Minimize => HeaderControl::Minimize,
            WindowControl::Split => HeaderControl::Split,
            WindowControl::Expand => HeaderControl::Expand,
            WindowControl::Close => HeaderControl::Close,
        };
        self.surface.activate(hc);
        if ctrl == WindowControl::Close {
            self.close_requested = true;
        }
    }

    /// Update the window title reported to the compositor and Dock.
    pub fn set_title(&mut self, title: impl Into<String>) {
        self.title_update = Some(title.into());
    }

    /// Enable or disable right-to-left layout mirroring.
    pub fn set_rtl(&mut self, rtl: bool) {
        *self.rtl = rtl;
    }

    /// Store UTF-8 text in the focus-gated desktop clipboard.
    pub fn clipboard_set(&mut self, text: &str) -> bool {
        self.surface.clipboard_set(text)
    }

    /// Read UTF-8 text from the focus-gated desktop clipboard.
    pub fn clipboard_get(&mut self) -> Option<String> {
        self.surface.clipboard_get()
    }
}

/// Declarative Silica Glass application trait driven by [`KitWindow`] and [`run_kit_app`].
pub trait KitApp {
    /// Application message type produced by widget interactions.
    type Msg: Clone;

    /// Build the declarative widget tree for the current application state.
    fn view(&self, ctx: &ViewCtx<'_>) -> Node<Self::Msg>;

    /// Apply one message emitted by user or accessibility interaction.
    fn update(&mut self, msg: Self::Msg, ctx: &mut UpdateCtx<'_>);

    /// Handle an application-defined notification bit on `slots::EVENTS` (`bits >= 1 << 32`).
    fn on_signal(&mut self, bits: u64, ctx: &mut UpdateCtx<'_>) {
        let _ = (bits, ctx);
    }

    /// Observe raw [`UiEvent`]s not consumed by the kit runtime (e.g. app-global shortcuts).
    fn on_event(&mut self, ev: UiEvent, ctx: &mut UpdateCtx<'_>) -> bool {
        let _ = (ev, ctx);
        false
    }
}

/// Managed declarative GUI window driving [`KitRuntime`] over [`Surface`].
pub struct KitWindow {
    config: WindowConfig,
    grants: Grants,
    surface: Surface,
    atlas: GlyphAtlas,
    runtime: KitRuntime,
    rtl: bool,
    should_exit: bool,
    event_tick: u64,
}

const fn to_wire_material(kind: MaterialKind) -> WireMaterialKind {
    match kind {
        MaterialKind::WindowSidebar => WireMaterialKind::WindowSidebar,
        MaterialKind::Toolbar => WireMaterialKind::Toolbar,
        MaterialKind::Panel => WireMaterialKind::Panel,
        MaterialKind::Popover => WireMaterialKind::Popover,
        MaterialKind::Dock => WireMaterialKind::Dock,
        MaterialKind::Hud => WireMaterialKind::Hud,
    }
}

#[inline]
const fn to_wire_rect(r: Rect) -> WireRect {
    WireRect { x: r.x, y: r.y, width: r.w, height: r.h }
}

impl KitWindow {
    /// Open a declarative [`KitWindow`] using the process's current capability [`Grants`].
    pub fn open(config: WindowConfig) -> Result<Self, WindowError> {
        Self::open_inner(config, Grants::current(), false)
    }

    /// Open a declarative [`KitWindow`] using `info` (`ProcessInfo::args[0]` seeds dark theme).
    pub fn open_with_info(config: WindowConfig, info: &ProcessInfo) -> Result<Self, WindowError> {
        let grants = Grants::from_process(info);
        let initial_dark = info.args[0] != 0;
        Self::open_inner(config, grants, initial_dark)
    }

    fn open_inner(config: WindowConfig, grants: Grants, initial_dark: bool) -> Result<Self, WindowError> {
        let compositor = grants.compositor_client().ok_or(WindowError::NoCompositorGrant)?;
        let spec = SurfaceSpec {
            title: config.title.clone(),
            role: config.role,
            min_width: MIN_SURFACE_WIDTH,
            min_height: MIN_SURFACE_HEIGHT,
            glass_height: 0,
        };
        let mut surface = Surface::new(compositor, spec, config.width, config.height);
        surface.set_initial_dark_theme(initial_dark);
        Ok(Self {
            config,
            grants,
            surface,
            atlas: GlyphAtlas::with_capacity(256),
            runtime: KitRuntime::new(),
            rtl: false,
            should_exit: false,
            event_tick: 0,
        })
    }

    /// Borrow the startup capability [`Grants`] held by this process.
    pub const fn grants(&self) -> &Grants {
        &self.grants
    }

    /// Run the zero-idle-wakeup declarative event loop until the window closes or
    /// `slots::EVENTS` receives `silica_rt::END`.
    pub fn run<A: KitApp>(mut self, app: &mut A) -> i64 {
        self.connect(app);

        while !self.should_exit {
            match sys::recv(slots::EVENTS, Wait::Forever) {
                Ok(msg) => self.handle_signals(msg.badge, app),
                Err(_) => return 1,
            }
        }
        0
    }

    fn connect<A: KitApp>(&mut self, app: &mut A) {
        if self.grants.compositor().is_some_and(Grants::is_alive) && self.surface.connect() {
            self.runtime.invalidate();
            self.render_and_present(app);
        }
    }

    fn current_theme(&self) -> (ThemeKind, AccentColor, Theme) {
        let kind = if self.surface.dark_theme() { ThemeKind::DARK } else { ThemeKind::LIGHT };
        let accent = AccentColor::from_u8(self.surface.accent());
        (kind, accent, Theme::with_accent(kind, accent))
    }

    fn build_tree<A: KitApp>(&self, app: &A) -> Node<A::Msg> {
        let (theme_kind, accent, th) = self.current_theme();
        let scale_pct = self.surface.scale_pct();
        let logical_w =
            if scale_pct <= 100 { self.surface.width() } else { ((self.surface.width() as u64 * 100) / scale_pct as u64) as u32 };
        let logical_h =
            if scale_pct <= 100 { self.surface.height() } else { ((self.surface.height() as u64 * 100) / scale_pct as u64) as u32 };
        let vctx = ViewCtx {
            theme: &th,
            theme_kind,
            accent,
            width: logical_w,
            height: logical_h,
            scale_pct,
            focused: self.surface.focused(),
            tile: self.surface.tile(),
            rtl: self.rtl,
        };
        app.view(&vctx)
    }

    fn render_and_present<A: KitApp>(&mut self, app: &A) {
        let tree = self.build_tree(app);
        let (_, _, th) = self.current_theme();
        let focused = self.surface.focused();
        let scale_pct = self.surface.scale_pct() as u16;
        let force_present = self.surface.behind();

        let damage = {
            let Some(mut canvas) = self.surface.scaled_canvas() else {
                return;
            };
            self.runtime.render(&mut canvas, &mut self.atlas, &th, self.rtl, &self.config.title, focused, &tree)
        };

        // Sync automatic drag / control / optical material regions to the compositor.
        let regions = self.runtime.regions();
        let drag: Vec<WireRect> = regions.drag.iter().map(|r| to_wire_rect(r.scale_to_phys(scale_pct))).collect();
        let controls: Vec<WireRect> = regions.controls.iter().map(|r| to_wire_rect(r.scale_to_phys(scale_pct))).collect();
        let material: Vec<MaterialRegion> = regions
            .material
            .iter()
            .map(|m| {
                let pr = m.rect.scale_to_phys(scale_pct);
                MaterialRegion { x: pr.x, y: pr.y, width: pr.w, height: pr.h, radius: m.radius, kind: to_wire_material(m.kind) }
            })
            .collect();
        self.surface.set_regions(&drag, &controls, &material);

        // Push automatic accessibility tree (Surface skips unchanged generations).
        let _ = self.surface.push_a11y_tree(self.runtime.a11y());

        if !damage.is_empty() || force_present {
            let wire_dmg: Vec<WireRect> = damage.iter().map(|r| to_wire_rect(r.scale_to_phys(scale_pct))).collect();
            self.surface.present(&wire_dmg);
        }
    }

    fn apply_update<A: KitApp>(&mut self, app: &mut A, f: impl FnOnce(&mut A, &mut UpdateCtx<'_>)) {
        let mut ctx =
            UpdateCtx { grants: &self.grants, surface: &mut self.surface, rtl: &mut self.rtl, close_requested: false, title_update: None };
        f(app, &mut ctx);
        let close = ctx.close_requested;
        let title = ctx.title_update;
        if let Some(t) = title {
            self.surface.set_title(&t);
            self.config.title = t;
        }
        if close {
            self.surface.activate(HeaderControl::Close);
            self.should_exit = true;
        }
    }

    fn drain_surface_events<A: KitApp>(&mut self, app: &mut A) {
        let mut pending = Vec::new();
        self.surface.poll_events(&mut pending);
        let mut dirty = self.surface.behind();
        let mut tree = self.build_tree(app);

        for ev in pending {
            if self.should_exit {
                break;
            }
            if ev == UiEvent::Close {
                self.surface.activate(HeaderControl::Close);
                self.should_exit = true;
                break;
            }
            if matches!(ev, UiEvent::Configure { .. }) {
                dirty = true;
                continue;
            }

            self.event_tick = self.event_tick.saturating_add(50_000_000);
            let now_ns = self.event_tick;
            let surface_ref = &mut self.surface;
            let outcome = self.runtime.handle_event(ev, &tree, now_ns, || surface_ref.clipboard_get());
            self.surface.set_cursor(outcome.cursor);
            if let Some(clip) = outcome.clipboard_set {
                self.surface.clipboard_set(&clip);
            }
            dirty |= outcome.redraw;

            if !outcome.messages.is_empty() {
                for msg in outcome.messages {
                    self.apply_update(app, |a, ctx| a.update(msg, ctx));
                    if self.should_exit {
                        break;
                    }
                }
                if !self.should_exit {
                    tree = self.build_tree(app);
                    dirty = true;
                }
            } else {
                let mut handled = false;
                self.apply_update(app, |a, ctx| {
                    handled = a.on_event(ev, ctx);
                });
                if handled && !self.should_exit {
                    tree = self.build_tree(app);
                    dirty = true;
                }
            }
        }

        if dirty && !self.should_exit {
            self.render_and_present(app);
        }
    }

    fn handle_signals<A: KitApp>(&mut self, bits: u64, app: &mut A) {
        if bits & silica_rt::END != 0 {
            self.should_exit = true;
            return;
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 {
            self.connect(app);
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.drain_surface_events(app);
        }
        let custom = bits & !(silica_rt::END | SIG_COMPOSITOR_RESTART | SIG_SURFACE_EVENTS);
        if custom != 0 && !self.should_exit {
            self.apply_update(app, |a, ctx| a.on_signal(custom, ctx));
            if !self.should_exit {
                self.render_and_present(app);
            }
        }
    }
}

/// Open a standard Silica Glass declarative GUI window and run `app` until closed
/// (strictly zero idle wakeups).
pub fn run_kit_app<A: KitApp>(title: &str, width: u32, height: u32, mut app: A) -> i64 {
    let config = WindowConfig::new(title, width, height);
    match KitWindow::open(config) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}

/// Open a configured Silica Glass declarative GUI window using `info` and run `app`.
pub fn run_kit_app_with_config<A: KitApp>(config: WindowConfig, info: &ProcessInfo, mut app: A) -> i64 {
    match KitWindow::open_with_info(config, info) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}
