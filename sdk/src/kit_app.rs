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

pub struct ViewCtx<'a> {
    pub theme: &'a Theme,
    pub theme_kind: ThemeKind,
    pub accent: AccentColor,
    pub width: u32,
    pub height: u32,
    pub scale_pct: u32,
    pub focused: bool,
    pub tile: Tile,
    pub rtl: bool,
}

pub struct UpdateCtx<'a> {
    grants: &'a Grants,
    surface: &'a mut Surface,
    rtl: &'a mut bool,
    close_requested: bool,
    title_update: Option<String>,
}

impl<'a> UpdateCtx<'a> {
    pub const fn grants(&self) -> &Grants {
        self.grants
    }

    pub const fn width(&self) -> u32 {
        let s = self.surface.scale_pct();
        if s <= 100 { self.surface.width() } else { ((self.surface.width() as u64 * 100) / s as u64) as u32 }
    }

    pub const fn height(&self) -> u32 {
        let s = self.surface.scale_pct();
        if s <= 100 { self.surface.height() } else { ((self.surface.height() as u64 * 100) / s as u64) as u32 }
    }

    pub const fn scale_pct(&self) -> u32 {
        self.surface.scale_pct()
    }

    pub const fn theme_kind(&self) -> ThemeKind {
        if self.surface.dark_theme() { ThemeKind::DARK } else { ThemeKind::LIGHT }
    }

    pub const fn accent(&self) -> AccentColor {
        AccentColor::from_u8(self.surface.accent())
    }

    pub const fn focused(&self) -> bool {
        self.surface.focused()
    }

    pub const fn tile(&self) -> Tile {
        self.surface.tile()
    }

    pub fn request_close(&mut self) {
        self.close_requested = true;
    }

    pub fn request_tile(&mut self, tile: Tile) {
        self.surface.request_action(tile, false);
    }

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

    pub fn set_title(&mut self, title: impl Into<String>) {
        self.title_update = Some(title.into());
    }

    pub fn set_rtl(&mut self, rtl: bool) {
        *self.rtl = rtl;
    }

    pub fn clipboard_set(&mut self, text: &str) -> bool {
        self.surface.clipboard_set(text)
    }

    pub fn clipboard_get(&mut self) -> Option<String> {
        self.surface.clipboard_get()
    }
}

pub trait KitApp {
    type Msg: Clone;

    fn view(&self, ctx: &ViewCtx<'_>) -> Node<Self::Msg>;

    fn update(&mut self, msg: Self::Msg, ctx: &mut UpdateCtx<'_>);

    fn on_signal(&mut self, bits: u64, ctx: &mut UpdateCtx<'_>) {
        let _ = (bits, ctx);
    }

    fn on_event(&mut self, ev: UiEvent, ctx: &mut UpdateCtx<'_>) -> bool {
        let _ = (ev, ctx);
        false
    }
}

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
    pub fn open(config: WindowConfig) -> Result<Self, WindowError> {
        Self::open_inner(config, Grants::current(), false)
    }

    pub fn open_with_info(config: WindowConfig, info: &ProcessInfo) -> Result<Self, WindowError> {
        let grants = Grants::from_process(info);
        let initial_dark = info.args[0] != 0;
        Self::open_inner(config, grants, initial_dark)
    }

    fn open_inner(config: WindowConfig, grants: Grants, initial_dark: bool) -> Result<Self, WindowError> {
        grants.grow_heap();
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

    pub const fn grants(&self) -> &Grants {
        &self.grants
    }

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

pub fn run_kit_app<A: KitApp>(title: &str, width: u32, height: u32, mut app: A) -> i64 {
    let config = WindowConfig::new(title, width, height);
    match KitWindow::open(config) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}

pub fn run_kit_app_with_config<A: KitApp>(config: WindowConfig, info: &ProcessInfo, mut app: A) -> i64 {
    match KitWindow::open_with_info(config, info) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}
