use alloc::string::String;
use alloc::vec::Vec;
use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::{Cursor, Tile};
use silica_rt::sys::{self, Wait};
use silica_rt::{ProcessInfo, slots};
use silica_ui::a11y::{A11yNode, A11yTree, ACTION_DISMISS, ACTION_FOCUS, Role, STATE_FOCUSED};
use silica_ui::chrome::{WindowHeaderA11yIds, WindowHeaderHits, WindowHeaderOpts, draw_window_header_v2, graft_header_a11y};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{Theme, ThemeKind, theme};

use crate::Surface;
use crate::grants::Grants;
pub use crate::header::{DEFAULT_HEADER_HEIGHT, HeaderAction, HeaderState};
pub use crate::surface::{HeaderControl, next_expand_tile, next_split_tile};
pub use crate::surface::{MAX_SURFACE_HEIGHT, MAX_SURFACE_WIDTH, surface_frame_bits, tile_from_configure_flags};
use crate::surface::{SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec};

pub const MIN_SURFACE_WIDTH: u32 = 240;
pub const MIN_SURFACE_HEIGHT: u32 = 160;
pub const TABBED_HEADER_HEIGHT: u32 = 68;
pub const WINDOW_CORNER_RADIUS: f32 = 12.0;

pub const fn clamp_surface_size(width: u32, height: u32) -> (u32, u32) {
    let w = if width < MIN_SURFACE_WIDTH {
        MIN_SURFACE_WIDTH
    } else if width > MAX_SURFACE_WIDTH {
        MAX_SURFACE_WIDTH
    } else {
        width
    };
    let h = if height < MIN_SURFACE_HEIGHT {
        MIN_SURFACE_HEIGHT
    } else if height > MAX_SURFACE_HEIGHT {
        MAX_SURFACE_HEIGHT
    } else {
        height
    };
    (w, h)
}

#[derive(Clone, Debug)]
pub struct WindowConfig {
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub header_height: u32,
    pub role: SurfaceRole,
    pub auto_chrome: bool,
    pub header_badge: Option<(String, bool)>,
}

impl WindowConfig {
    pub fn new(title: impl Into<String>, width: u32, height: u32) -> Self {
        let title = title.into();
        let (w, h) = clamp_surface_size(width, height);
        Self {
            title,
            width: w,
            height: h,
            header_height: DEFAULT_HEADER_HEIGHT,
            role: SurfaceRole::Normal,
            auto_chrome: true,
            header_badge: None,
        }
    }

    pub fn with_header_height(mut self, header_height: u32) -> Self {
        self.header_height = header_height;
        self
    }

    pub fn with_auto_chrome(mut self, auto_chrome: bool) -> Self {
        self.auto_chrome = auto_chrome;
        self
    }

    pub fn with_badge(mut self, label: impl Into<String>, is_ok: bool) -> Self {
        self.header_badge = Some((label.into(), is_ok));
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    NoCompositorGrant,
    EndpointAllocFailed,
}

pub struct RenderCtx<'a> {
    pub canvas: Canvas<'a>,
    pub atlas: &'a mut GlyphAtlas,
    pub a11y: &'a mut A11yTree,
    pub theme_kind: ThemeKind,
    pub theme: &'static Theme,
    pub width: u32,
    pub height: u32,
    pub header_height: u32,
    pub focused: bool,
    pub tile: Tile,
    pub window_a11y_id: u32,
    header_state: HeaderState,
    header_hits: &'a mut WindowHeaderHits,
}

impl<'a> RenderCtx<'a> {
    pub fn content_rect(&self) -> Rect {
        let hh = self.header_height.min(self.height);
        Rect::new(0, hh as i32, self.width, self.height.saturating_sub(hh))
    }

    pub const fn corner_radius(&self) -> f32 {
        if matches!(self.tile, Tile::Floating) { WINDOW_CORNER_RADIUS } else { 0.0 }
    }

    pub fn clear_window_surface(&mut self) {
        let full = Rect::new(0, 0, self.width, self.height);
        self.canvas.fill_rect(full, self.theme.surface_primary);
    }

    pub fn draw_header(&mut self, title: &str, badge: Option<(&str, bool)>) -> WindowHeaderHits {
        self.draw_header_with_tabs(title, badge, &[], 0, None)
    }

    pub fn draw_header_with_tabs(
        &mut self,
        title: &str,
        badge: Option<(&str, bool)>,
        tabs: &[&str],
        active_tab: usize,
        hovered_tab: Option<usize>,
    ) -> WindowHeaderHits {
        let hh = self.header_height.min(self.height);
        let hdr_rect = Rect::new(0, 0, self.width, hh);
        if hdr_rect.is_empty() {
            return WindowHeaderHits::default();
        }
        let maximized_or_tiled = !matches!(self.tile, Tile::Floating);

        for y in hdr_rect.y..hdr_rect.bottom() {
            let off = (y as usize) * (self.canvas.stride as usize) + (hdr_rect.x as usize);
            let w = hdr_rect.w as usize;
            if let Some(row) = self.canvas.pixels.get_mut(off..off + w) {
                row.fill(0);
            }
        }

        let mut hdr_a11y = A11yTree::new();
        let pressed_active = self.header_state.pressed.filter(|&p| self.header_state.hovered == Some(p));
        let opts = WindowHeaderOpts {
            title,
            badge,
            tabs,
            active_tab,
            hovered_tab,
            focused: self.focused,
            maximized_or_tiled,
            hovered_btn: HeaderState::to_ui_button(self.header_state.hovered),
            pressed_btn: HeaderState::to_ui_button(pressed_active),
        };
        let mut hits = draw_window_header_v2(&mut self.canvas, self.atlas, self.theme, hdr_rect, &opts, &mut hdr_a11y);

        graft_header_a11y(self.a11y, self.window_a11y_id, &hdr_a11y, &mut hits);

        *self.header_hits = hits.clone();
        hits
    }

    pub fn draw_window_border(&mut self) {}
}

pub struct EventCtx<'a> {
    grants: &'a Grants,
    header_hits: &'a WindowHeaderHits,
    surface: &'a mut Surface,
    redraw: bool,
    close_requested: bool,
    tile_request: Option<Tile>,
    badge_update: Option<Option<(String, bool)>>,
    title_update: Option<String>,
}

impl<'a> EventCtx<'a> {
    pub const fn width(&self) -> u32 {
        self.surface.width()
    }

    pub const fn height(&self) -> u32 {
        self.surface.height()
    }

    pub const fn theme_kind(&self) -> ThemeKind {
        theme_kind(self.surface.dark_theme())
    }

    pub fn theme(&self) -> &'static Theme {
        theme(self.theme_kind())
    }

    pub const fn focused(&self) -> bool {
        self.surface.focused()
    }

    pub const fn tile(&self) -> Tile {
        self.surface.tile()
    }

    pub const fn grants(&self) -> &Grants {
        self.grants
    }

    pub const fn header_hits(&self) -> &WindowHeaderHits {
        self.header_hits
    }

    pub fn request_redraw(&mut self) {
        self.redraw = true;
    }

    pub fn request_close(&mut self) {
        self.close_requested = true;
    }

    pub fn request_tile(&mut self, tile: Tile) {
        self.tile_request = Some(tile);
    }

    pub fn set_badge(&mut self, label: impl Into<String>, ok: bool) {
        self.badge_update = Some(Some((label.into(), ok)));
        self.redraw = true;
    }

    pub fn clear_badge(&mut self) {
        self.badge_update = Some(None);
        self.redraw = true;
    }

    pub fn set_title(&mut self, title: impl Into<String>) {
        self.title_update = Some(title.into());
        self.redraw = true;
    }

    pub fn set_cursor(&mut self, cursor: Cursor) {
        self.surface.set_cursor(cursor);
    }

    pub fn clipboard_set(&mut self, text: &str) -> bool {
        self.surface.clipboard_set(text)
    }

    pub fn clipboard_get(&mut self) -> Option<String> {
        self.surface.clipboard_get()
    }
}

pub trait App {
    fn render(&mut self, ctx: &mut RenderCtx<'_>);

    fn on_event(&mut self, ev: UiEvent, ctx: &mut EventCtx<'_>) -> bool {
        let _ = (ev, ctx);
        false
    }

    fn on_a11y_action(&mut self, node: u32, action: A11yAction, ctx: &mut EventCtx<'_>) -> bool {
        let _ = (node, action, ctx);
        false
    }

    fn on_signal(&mut self, bits: u64, ctx: &mut EventCtx<'_>) -> bool {
        let _ = (bits, ctx);
        false
    }

    fn build_a11y(&mut self, tree: &mut A11yTree, window_id: u32) {
        let _ = (tree, window_id);
    }
}

pub struct AppWindow {
    config: WindowConfig,
    grants: Grants,
    surface: Surface,
    atlas: GlyphAtlas,
    a11y: A11yTree,
    header_hits: WindowHeaderHits,
    header_state: HeaderState,
    should_exit: bool,
    window_a11y_id: u32,
}

const fn theme_kind(dark: bool) -> ThemeKind {
    if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz }
}

impl AppWindow {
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
            glass_height: config.header_height,
        };
        let mut surface = Surface::new(compositor, spec, config.width, config.height);
        surface.set_initial_dark_theme(initial_dark);
        Ok(Self {
            config,
            grants,
            surface,
            atlas: GlyphAtlas::with_capacity(256),
            a11y: A11yTree::new(),
            header_hits: WindowHeaderHits::default(),
            header_state: HeaderState::default(),
            should_exit: false,
            window_a11y_id: 0,
        })
    }

    pub const fn grants(&self) -> &Grants {
        &self.grants
    }

    pub const fn width(&self) -> u32 {
        self.surface.width()
    }

    pub const fn height(&self) -> u32 {
        self.surface.height()
    }

    pub const fn theme_kind(&self) -> ThemeKind {
        theme_kind(self.surface.dark_theme())
    }

    pub fn run<A: App>(mut self, app: &mut A) -> i64 {
        self.connect(app);

        while !self.should_exit {
            match sys::recv(slots::EVENTS, Wait::Forever) {
                Ok(msg) => self.handle_signals(msg.badge, app),
                Err(_) => return 1,
            }
        }
        0
    }

    fn connect<A: App>(&mut self, app: &mut A) {
        if self.grants.compositor().is_some_and(Grants::is_alive) && self.surface.connect() {
            self.render_and_present(app);
        }
    }

    fn render_and_present<A: App>(&mut self, app: &mut A) {
        let kind = self.theme_kind();
        let focused = self.surface.focused();
        let tile = self.surface.tile();
        let (w, h) = (self.surface.width(), self.surface.height());
        let Some(canvas) = self.surface.canvas() else {
            return;
        };

        self.a11y.clear();
        let full = Rect::new(0, 0, w, h);
        let window_a11y_id = self.a11y.push(
            A11yNode::new(0, Role::Window, self.config.title.clone(), if focused { "Focused" } else { "Inactive" }, full)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS | ACTION_DISMISS),
        );
        self.window_a11y_id = window_a11y_id;

        let mut ctx = RenderCtx {
            canvas,
            atlas: &mut self.atlas,
            a11y: &mut self.a11y,
            theme_kind: kind,
            theme: theme(kind),
            width: w,
            height: h,
            header_height: self.config.header_height,
            focused,
            tile,
            window_a11y_id,
            header_state: self.header_state,
            header_hits: &mut self.header_hits,
        };

        if self.config.auto_chrome {
            ctx.clear_window_surface();
            let badge = self.config.header_badge.as_ref().map(|(s, ok)| (s.as_str(), *ok));
            ctx.draw_header(&self.config.title, badge);
        }

        app.render(&mut ctx);

        if self.config.auto_chrome {
            ctx.draw_window_border();
        }

        app.build_a11y(&mut self.a11y, window_a11y_id);
        let _ = self.surface.push_a11y_tree(&self.a11y);

        self.surface.present(&[]);
    }

    fn apply_header_action(&mut self, action: HeaderAction) -> bool {
        let control = match action {
            HeaderAction::None => return false,
            HeaderAction::Redraw => return true,
            HeaderAction::Minimize => HeaderControl::Minimize,
            HeaderAction::Split => HeaderControl::Split,
            HeaderAction::Expand => HeaderControl::Expand,
            HeaderAction::Close => HeaderControl::Close,
        };
        self.surface.activate(control);
        if control == HeaderControl::Close {
            self.should_exit = true;
        }
        false
    }

    fn drain_surface_events<A: App>(&mut self, app: &mut A) {
        let mut pending = Vec::new();
        self.surface.poll_events(&mut pending);
        let mut dirty = self.surface.behind();

        for ev in pending {
            if self.should_exit {
                break;
            }
            if ev == UiEvent::Close {
                self.apply_header_action(HeaderAction::Close);
                break;
            }
            if let UiEvent::A11yPerform { node_id, action } = ev {
                let act = A11yAction::from_raw(action);
                let follow = self.handle_a11y_perform(node_id, act, app);
                dirty |= self.apply_header_action(follow);
                continue;
            }

            let hdr_act = self.header_state.handle_event(ev, &self.header_hits);
            if hdr_act != HeaderAction::None {
                dirty |= self.apply_header_action(hdr_act);
                if matches!(hdr_act, HeaderAction::Minimize | HeaderAction::Split | HeaderAction::Expand | HeaderAction::Close) {
                    continue;
                }
            }

            let (app_dirty, requests) = self.with_event_ctx(|ctx| app.on_event(ev, ctx));
            dirty |= app_dirty || requests.redraw;
            if self.apply_requests(requests) {
                break;
            }
        }

        if dirty && !self.should_exit {
            self.render_and_present(app);
        }
    }

    fn handle_a11y_perform<A: App>(&mut self, node_id: u32, action: A11yAction, app: &mut A) -> HeaderAction {
        if self.a11y.find(node_id).is_none() {
            return HeaderAction::None;
        }
        let (handled, requests) = match classify_a11y_action(node_id, action, &self.header_hits.a11y, self.window_a11y_id) {
            A11yDispatch::Header(act) => return act,
            A11yDispatch::Focus => {
                self.a11y.set_focus(Some(node_id));
                let (_, requests) = self.with_event_ctx(|ctx| app.on_a11y_action(node_id, A11yAction::Focus, ctx));
                (true, requests)
            }
            A11yDispatch::App => self.with_event_ctx(|ctx| app.on_a11y_action(node_id, action, ctx)),
        };
        if !handled || self.apply_requests(requests) { HeaderAction::None } else { HeaderAction::Redraw }
    }

    fn handle_signals<A: App>(&mut self, bits: u64, app: &mut A) {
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
            let (app_dirty, requests) = self.with_event_ctx(|ctx| app.on_signal(custom, ctx));
            let redraw = app_dirty || requests.redraw;
            if !self.apply_requests(requests) && redraw && !self.should_exit {
                self.render_and_present(app);
            }
        }
    }

    fn with_event_ctx<R>(&mut self, f: impl FnOnce(&mut EventCtx<'_>) -> R) -> (R, CtxRequests) {
        let mut ctx = EventCtx {
            grants: &self.grants,
            header_hits: &self.header_hits,
            surface: &mut self.surface,
            redraw: false,
            close_requested: false,
            tile_request: None,
            badge_update: None,
            title_update: None,
        };
        let r = f(&mut ctx);
        let requests = CtxRequests {
            redraw: ctx.redraw,
            close: ctx.close_requested,
            tile: ctx.tile_request,
            badge: ctx.badge_update,
            title: ctx.title_update,
        };
        (r, requests)
    }

    fn apply_requests(&mut self, requests: CtxRequests) -> bool {
        if let Some(badge) = requests.badge {
            self.config.header_badge = badge;
        }
        if let Some(title) = requests.title {
            self.surface.set_title(&title);
            self.config.title = title;
        }
        if let Some(tile) = requests.tile {
            self.surface.request_action(tile, false);
        }
        if requests.close {
            self.apply_header_action(HeaderAction::Close);
        }
        requests.close
    }
}

struct CtxRequests {
    redraw: bool,
    close: bool,
    tile: Option<Tile>,
    badge: Option<Option<(String, bool)>>,
    title: Option<String>,
}

pub fn run_app<A: App>(title: &str, width: u32, height: u32, mut app: A) -> i64 {
    let config = WindowConfig::new(title, width, height);
    match AppWindow::open(config) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}

pub fn run_app_with_config<A: App>(config: WindowConfig, info: &ProcessInfo, mut app: A) -> i64 {
    match AppWindow::open_with_info(config, info) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A11yDispatch {
    Header(HeaderAction),
    Focus,
    App,
}

fn classify_a11y_action(node_id: u32, action: A11yAction, controls: &WindowHeaderA11yIds, window_root: u32) -> A11yDispatch {
    let is = |id: u32| id != 0 && id == node_id;
    match action {
        A11yAction::Focus => A11yDispatch::Focus,
        A11yAction::Activate if is(controls.minimize) => A11yDispatch::Header(HeaderAction::Minimize),
        A11yAction::Activate if is(controls.split) => A11yDispatch::Header(HeaderAction::Split),
        A11yAction::Activate if is(controls.expand) => A11yDispatch::Header(HeaderAction::Expand),
        A11yAction::Activate if is(controls.close) => A11yDispatch::Header(HeaderAction::Close),
        A11yAction::Dismiss if is(window_root) => A11yDispatch::Header(HeaderAction::Close),
        _ => A11yDispatch::App,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn surface_clamping_and_frame_bits_cover_full_hd_bounds() {
        assert_eq!(clamp_surface_size(0, 0), (MIN_SURFACE_WIDTH, MIN_SURFACE_HEIGHT));
        assert_eq!(clamp_surface_size(640, 480), (640, 480));
        assert_eq!(clamp_surface_size(4096, 2160), (4096, 2160));
        assert_eq!(clamp_surface_size(9000, 9000), (MAX_SURFACE_WIDTH, MAX_SURFACE_HEIGHT));

        assert_eq!(surface_frame_bits(640, 480), Some(21));
        assert_eq!(surface_frame_bits(1920, 1200), Some(24));
        assert_eq!(surface_frame_bits(16, 16), Some(12));
    }

    #[test]
    fn configure_flags_and_tile_transitions() {
        assert_eq!(tile_from_configure_flags(0), Tile::Floating);
        assert_eq!(tile_from_configure_flags(2 << 2), Tile::Left);
        assert_eq!(tile_from_configure_flags(3 << 2), Tile::Right);
        assert_eq!(tile_from_configure_flags(4 << 2), Tile::Maximized);

        assert_eq!(next_split_tile(Tile::Floating), Tile::Left);
        assert_eq!(next_split_tile(Tile::Left), Tile::Right);
        assert_eq!(next_split_tile(Tile::Right), Tile::Floating);
        assert_eq!(next_expand_tile(Tile::Floating), Tile::Maximized);
        assert_eq!(next_expand_tile(Tile::Maximized), Tile::Floating);
    }

    #[test]
    fn header_controls_track_hover_press_and_click_actions() {
        let mut pixels = vec![0u32; 480 * 320];
        let mut atlas = GlyphAtlas::with_capacity(64);
        let mut a11y = A11yTree::new();
        let mut hits = WindowHeaderHits::default();
        let th = theme(ThemeKind::DaylightQuartz);
        {
            let mut ctx = RenderCtx {
                canvas: Canvas::new(&mut pixels, 480, 320, 480),
                atlas: &mut atlas,
                a11y: &mut a11y,
                theme_kind: ThemeKind::DaylightQuartz,
                theme: th,
                width: 480,
                height: 320,
                header_height: DEFAULT_HEADER_HEIGHT,
                focused: true,
                tile: Tile::Floating,
                window_a11y_id: 0,
                header_state: HeaderState::default(),
                header_hits: &mut hits,
            };
            ctx.clear_window_surface();
            ctx.draw_header("Demo App", Some(("sandbox", true)));
            ctx.draw_window_border();
            assert_eq!(ctx.content_rect(), Rect::new(0, 36, 480, 284));
        }
        assert!(!hits.close.is_empty());
        assert!(!hits.expand.is_empty());
        assert!(!hits.split.is_empty());
        assert_eq!(pixels[0], 0);

        let mut state = HeaderState::default();
        let cx = hits.close.x + 4;
        let cy = hits.close.y + 4;
        assert_eq!(state.handle_event(UiEvent::PointerMove { x: cx, y: cy, mods: 0 }, &hits), HeaderAction::Redraw);
        assert_eq!(state.hovered, Some(HeaderControl::Close));
        assert_eq!(
            state.handle_event(UiEvent::PointerButton { button: 1, pressed: true, x: cx, y: cy, mods: 0 }, &hits),
            HeaderAction::Redraw
        );
        assert_eq!(state.pressed, Some(HeaderControl::Close));
        assert_eq!(
            state.handle_event(UiEvent::PointerButton { button: 1, pressed: false, x: cx, y: cy, mods: 0 }, &hits),
            HeaderAction::Close
        );
    }

    struct HostileTree {
        tree: A11yTree,
        controls: WindowHeaderA11yIds,
        root: u32,
        panel: u32,
        fake_close: u32,
    }

    fn hostile_tree() -> HostileTree {
        let mut pixels = vec![0u32; 480 * 320];
        let mut atlas = GlyphAtlas::with_capacity(64);
        let mut a11y = A11yTree::new();
        let mut hits = WindowHeaderHits::default();
        let root = a11y.push(A11yNode::new(0, Role::Window, "Demo", "Focused", Rect::new(0, 0, 480, 320)));
        {
            let mut ctx = RenderCtx {
                canvas: Canvas::new(&mut pixels, 480, 320, 480),
                atlas: &mut atlas,
                a11y: &mut a11y,
                theme_kind: ThemeKind::DaylightQuartz,
                theme: theme(ThemeKind::DaylightQuartz),
                width: 480,
                height: 320,
                header_height: DEFAULT_HEADER_HEIGHT,
                focused: true,
                tile: Tile::Maximized,
                window_a11y_id: root,
                header_state: HeaderState::default(),
                header_hits: &mut hits,
            };
            ctx.draw_header("Demo", None);
        }
        let panel = a11y.push(A11yNode::new(root, Role::Panel, "Content", "", Rect::new(0, 36, 480, 284)));
        let fake_close = a11y.push(
            A11yNode::new(panel, Role::Button, "Close Window", "", Rect::new(10, 50, 80, 24))
                .with_actions(silica_ui::a11y::ACTION_ACTIVATE | ACTION_DISMISS),
        );
        HostileTree { tree: a11y, controls: hits.a11y, root, panel, fake_close }
    }

    #[test]
    fn app_node_named_like_a_window_control_does_not_drive_the_window() {
        let t = hostile_tree();
        assert_eq!(classify_a11y_action(t.fake_close, A11yAction::Activate, &t.controls, t.root), A11yDispatch::App);
        assert_eq!(classify_a11y_action(t.fake_close, A11yAction::Dismiss, &t.controls, t.root), A11yDispatch::App);
    }

    #[test]
    fn dismiss_on_a_child_node_is_the_apps_not_a_window_close() {
        let t = hostile_tree();
        assert_eq!(classify_a11y_action(t.panel, A11yAction::Dismiss, &t.controls, t.root), A11yDispatch::App);
        assert_eq!(classify_a11y_action(t.root, A11yAction::Dismiss, &t.controls, t.root), A11yDispatch::Header(HeaderAction::Close));
    }

    #[test]
    fn window_controls_are_found_by_id_in_the_window_tree() {
        let t = hostile_tree();
        let id_of = |name: &str| t.tree.nodes().iter().find(|n| n.name == name).map(|n| n.id).expect(name);
        assert_eq!(t.controls.minimize, id_of("Minimize Window"));
        assert_eq!(t.controls.split, id_of("Tile Window"));
        assert_eq!(t.controls.expand, id_of("Restore Window"));
        assert_eq!(t.controls.close, id_of("Close Window"));
        for (id, act) in [
            (t.controls.minimize, HeaderAction::Minimize),
            (t.controls.split, HeaderAction::Split),
            (t.controls.expand, HeaderAction::Expand),
            (t.controls.close, HeaderAction::Close),
        ] {
            assert_eq!(classify_a11y_action(id, A11yAction::Activate, &t.controls, t.root), A11yDispatch::Header(act));
        }
    }

    #[test]
    fn no_header_drawn_means_no_window_control_ids() {
        let none = WindowHeaderA11yIds::default();
        assert_eq!(classify_a11y_action(0, A11yAction::Activate, &none, 1), A11yDispatch::App);
        assert_eq!(classify_a11y_action(5, A11yAction::Activate, &none, 1), A11yDispatch::App);
    }
}
