//! Ergonomic capability-scoped GUI windowing, 12 px translucent Silica chrome,
//! zero-idle-wakeup event loop, release-before-grow resizing, and `silica.ui.A11y`
//! serving.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use silica_idl_rt::{Array, CallError, CapList, Header, Status, TransportError, encode_error_reply, refusal, status_reply};
use silica_protocols::paging::PART_BYTES;
use silica_protocols::ui::a11y::{self, Action as A11yAction, Error as A11yError};
use silica_protocols::ui::compositor::{self, SurfaceRole};
use silica_protocols::ui::events::{RECORD_SIZE, UiEvent};
use silica_protocols::ui::surface::{self, Cursor, Rect as WireRect, Tile};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, OwnedObject, ReadLentMemory, SharedMemory};
use silica_rt::ring;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, slots};
use silica_ui::a11y::{A11yNode, A11yTree, ACTION_DISMISS, ACTION_FOCUS, Role, STATE_FOCUSED};
use silica_ui::chrome::{WindowHeaderA11yIds, WindowHeaderButton, WindowHeaderHits, WindowHeaderOpts, draw_window_header_v2};
use silica_ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{Theme, ThemeKind, theme};

use crate::grants::Grants;

/// Minimum supported surface width in logical pixels.
pub const MIN_SURFACE_WIDTH: u32 = 240;
/// Minimum supported surface height in logical pixels.
pub const MIN_SURFACE_HEIGHT: u32 = 160;
/// Maximum supported surface width in logical pixels (fits within bounded Untyped RAM).
pub const MAX_SURFACE_WIDTH: u32 = 3840;
/// Maximum supported surface height in logical pixels.
pub const MAX_SURFACE_HEIGHT: u32 = 2160;
/// Default single-row frosted-glass window header height in pixels.
pub const DEFAULT_HEADER_HEIGHT: u32 = 36;
/// Standard two-row tabbed frosted-glass window header height in pixels.
pub const TABBED_HEADER_HEIGHT: u32 = 68;
/// Outer corner radius of Silica desktop windows in pixels.
pub const WINDOW_CORNER_RADIUS: f32 = 12.0;

/// Power-of-two capacity of the 4 KiB shared `UiEvent` ring (`64 + 128 * 16 = 2112 <= 4096`).
const UI_EVENT_RING_CAP: u32 = 128;
/// Notification bit on `slots::EVENTS` signalled by `sessiond` on compositor restart.
const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
/// Local notification bit on `slots::EVENTS` signalled by compositor when `UiEvent`s arrive.
const SIG_SURFACE_EVENTS: u64 = 1 << 16;

/// Clamp requested surface dimensions to the SDK's safe bounds (`240..=3840` by `160..=2160`).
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

/// Compute the smallest power-of-two `SharedMemory` exponent (`>= 12`) large enough
/// to hold a `width * height` `BGRA8888` framebuffer, or `None` on overflow.
pub fn surface_frame_bits(width: u32, height: u32) -> Option<u8> {
    let pixels = (width as usize).checked_mul(height as usize)?;
    let bytes = pixels.checked_mul(4)?;
    let pow2 = bytes.max(4096).checked_next_power_of_two()?;
    Some(pow2.trailing_zeros().max(12) as u8)
}

/// Decode a wire [`Tile`] value from `UiEvent::Configure::flags` bits `2..5`.
pub const fn tile_from_configure_flags(flags: u32) -> Tile {
    match (flags >> 2) & 0x7 {
        2 => Tile::Left,
        3 => Tile::Right,
        4 => Tile::Maximized,
        5 => Tile::Minimized,
        _ => Tile::Floating,
    }
}

/// Next tile state when clicking the header Split button (`Floating -> Left -> Right -> Floating`).
pub const fn next_split_tile(current: Tile) -> Tile {
    match current {
        Tile::Left => Tile::Right,
        Tile::Right => Tile::Floating,
        _ => Tile::Left,
    }
}

/// Next tile state when clicking the header Expand button (`Maximized <-> Floating`).
pub const fn next_expand_tile(current: Tile) -> Tile {
    match current {
        Tile::Maximized => Tile::Floating,
        _ => Tile::Maximized,
    }
}

/// One of the four top-right Silica window header buttons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderControl {
    /// Minimize the window to the Dock.
    Minimize,
    /// Cycle floating / left-half / right-half tiling.
    Split,
    /// Toggle maximized / floating state.
    Expand,
    /// Close the window and exit the application cleanly.
    Close,
}

/// High-level action produced by interacting with the window header chrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAction {
    /// Event was not consumed by header chrome.
    None,
    /// Visual hover or press state changed; repaint header.
    Redraw,
    /// User activated the Minimize window control.
    Minimize,
    /// User activated the Split window control.
    Split,
    /// User activated the Expand window control.
    Expand,
    /// User activated the Close window control.
    Close,
}

/// Tracks hover and press state of the four Silica window header controls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeaderState {
    /// Control currently under the pointer, if any.
    pub hovered: Option<HeaderControl>,
    /// Control currently pressed by the primary pointer button, if any.
    pub pressed: Option<HeaderControl>,
}

impl HeaderState {
    /// Hit-test `(x, y)` against `hits` to find which window control is targeted.
    pub fn hit_test(hits: &WindowHeaderHits, x: i32, y: i32) -> Option<HeaderControl> {
        if hits.close.contains(x, y) {
            Some(HeaderControl::Close)
        } else if hits.expand.contains(x, y) {
            Some(HeaderControl::Expand)
        } else if hits.split.contains(x, y) {
            Some(HeaderControl::Split)
        } else if hits.minimize.contains(x, y) {
            Some(HeaderControl::Minimize)
        } else {
            None
        }
    }

    fn to_ui_button(ctrl: Option<HeaderControl>) -> Option<WindowHeaderButton> {
        ctrl.map(|c| match c {
            HeaderControl::Minimize => WindowHeaderButton::Minimize,
            HeaderControl::Split => WindowHeaderButton::Split,
            HeaderControl::Expand => WindowHeaderButton::Expand,
            HeaderControl::Close => WindowHeaderButton::Close,
        })
    }

    /// Update hover/press state from a [`UiEvent`] and return any resulting [`HeaderAction`].
    pub fn handle_event(&mut self, ev: UiEvent, hits: &WindowHeaderHits) -> HeaderAction {
        match ev {
            UiEvent::PointerMove { x, y, .. } => {
                let next_hover = Self::hit_test(hits, x, y);
                if next_hover != self.hovered {
                    self.hovered = next_hover;
                    HeaderAction::Redraw
                } else {
                    HeaderAction::None
                }
            }
            UiEvent::PointerLeave => {
                if self.hovered.is_some() {
                    self.hovered = None;
                    HeaderAction::Redraw
                } else {
                    HeaderAction::None
                }
            }
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => {
                if let Some(ctrl) = Self::hit_test(hits, x, y) {
                    self.hovered = Some(ctrl);
                    self.pressed = Some(ctrl);
                    HeaderAction::Redraw
                } else {
                    HeaderAction::None
                }
            }
            UiEvent::PointerButton { button: 1, pressed: false, x, y, .. } => {
                let prev = self.pressed.take();
                self.hovered = Self::hit_test(hits, x, y);
                if let Some(ctrl) = prev {
                    if self.hovered == Some(ctrl) {
                        match ctrl {
                            HeaderControl::Minimize => HeaderAction::Minimize,
                            HeaderControl::Split => HeaderAction::Split,
                            HeaderControl::Expand => HeaderAction::Expand,
                            HeaderControl::Close => HeaderAction::Close,
                        }
                    } else {
                        HeaderAction::Redraw
                    }
                } else {
                    HeaderAction::None
                }
            }
            _ => HeaderAction::None,
        }
    }
}

/// Configuration for opening an [`AppWindow`].
#[derive(Clone, Debug)]
pub struct WindowConfig {
    /// Human-readable window title displayed in the header and Dock.
    pub title: String,
    /// Canonical lowercase application identifier (`silica-app.toml` `id`).
    pub app_id: String,
    /// Initial requested width in logical pixels (clamped to `240..=3840`).
    pub width: u32,
    /// Initial requested height in logical pixels (clamped to `160..=2160`).
    pub height: u32,
    /// Frosted-glass header height in pixels (default [`DEFAULT_HEADER_HEIGHT`] = `36`).
    pub header_height: u32,
    /// Compositor surface role (default [`SurfaceRole::Normal`]).
    pub role: SurfaceRole,
    /// When `true` (default), [`AppWindow`] automatically clears transparent
    /// 12 px rounded corners, paints the themed body and translucent header
    /// with interactive `[split] [expand] [x]` controls before calling
    /// [`App::render`]. Set `false` to call [`RenderCtx::draw_header`] manually
    /// (for example to supply custom badges or horizontal tabs).
    pub auto_chrome: bool,
    /// Optional status badge rendered beside the window title when `auto_chrome` is enabled.
    pub header_badge: Option<(String, bool)>,
}

impl WindowConfig {
    /// Create a standard [`SurfaceRole::Normal`] window configuration with
    /// automatic 12 px translucent Silica chrome.
    pub fn new(title: impl Into<String>, width: u32, height: u32) -> Self {
        let title = title.into();
        let app_id = silica_rt::option("app_id").map(String::from).unwrap_or_else(|| slugify(&title));
        let (w, h) = clamp_surface_size(width, height);
        Self {
            title,
            app_id,
            width: w,
            height: h,
            header_height: DEFAULT_HEADER_HEIGHT,
            role: SurfaceRole::Normal,
            auto_chrome: true,
            header_badge: None,
        }
    }

    /// Override the application identifier sent to the compositor.
    pub fn with_app_id(mut self, app_id: impl Into<String>) -> Self {
        self.app_id = app_id.into();
        self
    }

    /// Override the frosted-glass header strip height in pixels.
    pub fn with_header_height(mut self, header_height: u32) -> Self {
        self.header_height = header_height;
        self
    }

    /// Enable or disable automatic window header & rounded body drawing.
    pub fn with_auto_chrome(mut self, auto_chrome: bool) -> Self {
        self.auto_chrome = auto_chrome;
        self
    }

    /// Set an optional status pill badge `(label, is_ok)` shown in the automatic header.
    pub fn with_badge(mut self, label: impl Into<String>, is_ok: bool) -> Self {
        self.header_badge = Some((label.into(), is_ok));
        self
    }
}

/// Why opening an [`AppWindow`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    /// Application does not hold a live `ui` (`silica.ui.Compositor:surface`) grant.
    NoCompositorGrant,
    /// Kernel refused creating the local `silica.ui.A11y` endpoint (out of memory/slots).
    EndpointAllocFailed,
}

/// Frame rendering context passed to [`App::render`].
pub struct RenderCtx<'a> {
    /// Software `BGRA8888` canvas sized to `(width, height)`.
    pub canvas: Canvas<'a>,
    /// Shared TrueType glyph cache (`FontFamily::Sans` / `FontFamily::Mono`).
    pub atlas: &'a mut GlyphAtlas,
    /// Accessibility tree for the current frame (`silica.ui.A11y`).
    pub a11y: &'a mut A11yTree,
    /// Active desktop theme kind (`DaylightQuartz` or `DarkPrism`).
    pub theme_kind: ThemeKind,
    /// Active semantic color palette matching `theme_kind`.
    pub theme: &'static Theme,
    /// Current surface width in logical pixels.
    pub width: u32,
    /// Current surface height in logical pixels.
    pub height: u32,
    /// Frosted-glass header strip height in logical pixels.
    pub header_height: u32,
    /// Whether this window currently holds keyboard focus.
    pub focused: bool,
    /// Current compositor tile state.
    pub tile: Tile,
    /// Root `Role::Window` A11y node ID (if header/chrome created one).
    pub window_a11y_id: u32,
    header_state: HeaderState,
    header_hits: &'a mut WindowHeaderHits,
}

impl<'a> RenderCtx<'a> {
    /// Rectangle of the usable client content area directly below the header strip.
    pub fn content_rect(&self) -> Rect {
        let hh = self.header_height.min(self.height);
        Rect::new(0, hh as i32, self.width, self.height.saturating_sub(hh))
    }

    /// Corner radius of this window (`0.0` when maximized or tiled, `12.0` when floating).
    pub const fn corner_radius(&self) -> f32 {
        if matches!(self.tile, Tile::Floating) { WINDOW_CORNER_RADIUS } else { 0.0 }
    }

    /// Clear the surface to transparent and fill the window body
    /// with the active theme's `surface_primary` background.
    pub fn clear_window_surface(&mut self) {
        self.canvas.pixels.fill(0);
        let full = Rect::new(0, 0, self.width, self.height);
        let r = self.corner_radius();
        if r == 0.0 {
            self.canvas.fill_rect(full, self.theme.surface_primary);
        } else {
            fill_rounded_rect(&mut self.canvas, full, r, self.theme.surface_primary);
        }
    }

    /// Draw Silica's translucent rounded frosted-glass window header with
    /// interactive hover/press states for the `[min] [split] [expand] [x]` controls.
    ///
    /// Automatically stores the returned [`WindowHeaderHits`] so [`AppWindow`]
    /// handles pointer clicks and A11y actions on the window controls.
    pub fn draw_header(&mut self, title: &str, badge: Option<(&str, bool)>) -> WindowHeaderHits {
        self.draw_header_with_tabs(title, badge, &[], 0, None)
    }

    /// Draw Silica's frosted-glass window header with optional horizontal tabs
    /// and interactive hover/press feedback on the window controls.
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
        let r = self.corner_radius();
        let maximized_or_tiled = !matches!(self.tile, Tile::Floating);

        // Pre-tint the top region so the optical glass panel meets WCAG AA
        // contrast in both Daylight Quartz and Dark Prism.
        {
            let mut hdr_clip = self.canvas.with_clip(hdr_rect);
            if r == 0.0 {
                hdr_clip.fill_rect(hdr_rect, self.theme.canvas_bg_mid);
            } else {
                let extended_top = Rect::new(0, 0, self.width, hh.saturating_add(12));
                fill_rounded_rect(&mut hdr_clip, extended_top, r, self.theme.canvas_bg_mid);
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

        // Merge header A11y nodes under the window root node (or as roots if none yet).
        let parent_root = self.window_a11y_id;
        let mut id_map: Vec<(u32, u32)> = Vec::with_capacity(hdr_a11y.nodes().len());
        for node in hdr_a11y.nodes() {
            let mapped_parent = if node.parent == 0 {
                parent_root
            } else {
                id_map.iter().find(|&&(old, _)| old == node.parent).map_or(parent_root, |&(_, new)| new)
            };
            let new_id = self.a11y.push(
                A11yNode::new(mapped_parent, node.role, node.name.clone(), node.value.clone(), node.bounds)
                    .with_state(node.state_flags)
                    .with_actions(node.actions),
            );
            id_map.push((node.id, new_id));
        }
        // Control IDs now name nodes in the window's tree, not the header's scratch tree.
        let remap = |old: u32| id_map.iter().find(|&&(o, _)| o == old).map_or(0, |&(_, new)| new);
        hits.a11y = WindowHeaderA11yIds {
            minimize: remap(hits.a11y.minimize),
            split: remap(hits.a11y.split),
            expand: remap(hits.a11y.expand),
            close: remap(hits.a11y.close),
        };

        *self.header_hits = hits.clone();
        hits
    }

    /// Stroke the crisp 1 px outer hairline border around the entire floating window.
    pub fn draw_window_border(&mut self) {
        let r = self.corner_radius();
        if r == 0.0 {
            return;
        }
        let full = Rect::new(0, 0, self.width, self.height);
        let border = if self.focused { self.theme.accent_primary.with_alpha(150) } else { self.theme.divider_hairline };
        stroke_rounded_rect(&mut self.canvas, full, r, 1.0, border);
    }
}

/// Event context passed to [`App::on_event`] and [`App::on_a11y_action`].
pub struct EventCtx<'a> {
    width: u32,
    height: u32,
    theme_kind: ThemeKind,
    focused: bool,
    tile: Tile,
    grants: &'a Grants,
    header_hits: &'a WindowHeaderHits,
    surface_client: Option<&'a mut surface::Client<Channel, Handle>>,
    last_cursor: &'a mut Cursor,
    redraw: bool,
    close_requested: bool,
    tile_request: Option<Tile>,
    badge_update: Option<Option<(String, bool)>>,
    title_update: Option<String>,
}

impl<'a> EventCtx<'a> {
    /// Current surface width in logical pixels.
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Current surface height in logical pixels.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Active desktop theme kind (`DaylightQuartz` or `DarkPrism`).
    pub const fn theme_kind(&self) -> ThemeKind {
        self.theme_kind
    }

    /// Active semantic theme palette.
    pub fn theme(&self) -> &'static Theme {
        theme(self.theme_kind)
    }

    /// Whether the window currently has keyboard focus.
    pub const fn focused(&self) -> bool {
        self.focused
    }

    /// Current compositor tile state.
    pub const fn tile(&self) -> Tile {
        self.tile
    }

    /// Application's startup capability grants.
    pub const fn grants(&self) -> &Grants {
        self.grants
    }

    /// Last rendered window header hit rectangles (for tab hit-testing).
    pub const fn header_hits(&self) -> &WindowHeaderHits {
        self.header_hits
    }

    /// Schedule a repaint and damage commit after event processing completes.
    pub fn request_redraw(&mut self) {
        self.redraw = true;
    }

    /// Request closing the window and exiting the event loop cleanly.
    pub fn request_close(&mut self) {
        self.close_requested = true;
    }

    /// Request a window tile transition (`Floating`, `Left`, `Right`, `Maximized`).
    pub fn request_tile(&mut self, tile: Tile) {
        self.tile_request = Some(tile);
    }

    /// Dynamically update the status badge rendered in the window header when
    /// `auto_chrome` is enabled.
    pub fn set_badge(&mut self, label: impl Into<String>, ok: bool) {
        self.badge_update = Some(Some((label.into(), ok)));
        self.redraw = true;
    }

    /// Clear any status badge from the window header.
    pub fn clear_badge(&mut self) {
        self.badge_update = Some(None);
        self.redraw = true;
    }

    /// Dynamically update the window title shown in the header and Dock.
    pub fn set_title(&mut self, title: impl Into<String>) {
        self.title_update = Some(title.into());
        self.redraw = true;
    }

    /// Set the pointer cursor shape shown while the pointer is over or captured
    /// by this window (deduplicated against the last requested cursor).
    pub fn set_cursor(&mut self, cursor: Cursor) {
        if *self.last_cursor == cursor {
            return;
        }
        *self.last_cursor = cursor;
        if let Some(surf) = self.surface_client.as_mut() {
            let _ = surf.set_cursor(cursor);
        }
    }

    /// Write UTF-8 text to the focus-gated desktop clipboard.
    pub fn clipboard_set(&mut self, text: &str) -> bool {
        self.surface_client.as_mut().is_some_and(|s| s.clipboard_set(text).is_ok())
    }

    /// Read UTF-8 text from the focus-gated desktop clipboard.
    pub fn clipboard_get(&mut self) -> Option<String> {
        self.surface_client.as_mut().and_then(|s| s.clipboard_get().ok().map(|r| String::from(r.text)))
    }
}

/// Application trait driven by [`AppWindow::run`] and [`run_app`].
///
/// Implement [`App::render`] to paint your UI, [`App::on_event`] to react to
/// keyboard, pointer, focus, theme, or resize events, and optionally
/// [`App::build_a11y`] / [`App::on_a11y_action`] for full desktop accessibility.
pub trait App {
    /// Render the application frame into `ctx.canvas`.
    fn render(&mut self, ctx: &mut RenderCtx<'_>);

    /// Handle one [`UiEvent`]. Return `true` to trigger a repaint and damage commit.
    fn on_event(&mut self, ev: UiEvent, ctx: &mut EventCtx<'_>) -> bool {
        let _ = (ev, ctx);
        false
    }

    /// Handle an accessibility action (`silica.ui.A11y::perform`) for `node`.
    /// Return `true` if handled (triggering a repaint).
    fn on_a11y_action(&mut self, node: u32, action: A11yAction, ctx: &mut EventCtx<'_>) -> bool {
        let _ = (node, action, ctx);
        false
    }

    /// Handle an application-defined notification bit on `slots::EVENTS`
    /// (bits outside `silica_rt::END`, compositor restart `1 << 0`, and surface
    /// events `1 << 16`). Return `true` to trigger a repaint and damage commit.
    fn on_signal(&mut self, bits: u64, ctx: &mut EventCtx<'_>) -> bool {
        let _ = (bits, ctx);
        false
    }

    /// Populate application-specific nodes into `tree`, attaching top-level
    /// controls to `window_id` (`Role::Window`).
    ///
    /// Called immediately after [`App::render`]. Window chrome nodes added by
    /// [`RenderCtx::draw_header`] are already present in `tree`.
    fn build_a11y(&mut self, tree: &mut A11yTree, window_id: u32) {
        let _ = (tree, window_id);
    }
}

/// A surface's client-lent pixel buffers. Against a `silica.ui.Surface` v3
/// compositor there are two and the SDK always draws into the one not shown,
/// so a half-drawn frame never reaches the screen; against an older one,
/// a single buffer drawn in place.
struct PixelBuffers {
    bufs: [Option<ReadLentMemory>; 2],
    bits: u8,
    width: u32,
    height: u32,
    /// Index of the buffer the next frame is drawn into.
    drawing: usize,
    double: bool,
}

impl PixelBuffers {
    const fn new() -> Self {
        Self { bufs: [None, None], bits: 0, width: 0, height: 0, drawing: 0, double: false }
    }

    /// Lend buffers for a `width x height` surface. Larger buffers are
    /// allocated only after the old ones are given back (release before
    /// grow), so a resize fits the app's memory budget.
    fn attach(&mut self, surf: &mut surface::Client<Channel, Handle>, width: u32, height: u32) -> Result<(), CallError<surface::Error>> {
        let need = surface_frame_bits(width, height).ok_or(CallError::Error(surface::Error::InvalidSize))?;
        if need > self.bits || self.bufs[0].is_none() {
            self.bufs = [None, None];
            let _ = mem::trim();
            self.bits = need;
            self.bufs[0] = Some(ReadLentMemory::new(need).map_err(|_| CallError::Error(surface::Error::BadMemory))?);
        }
        let Some(front) = self.bufs[0].as_ref() else {
            return Err(CallError::Error(surface::Error::BadMemory));
        };
        surf.attach(front.lend().map_err(|_| CallError::Error(surface::Error::BadMemory))?, width, height, width)?;
        self.width = width;
        self.height = height;
        self.drawing = 0;
        self.double = false;

        if self.bufs[1].is_none() {
            self.bufs[1] = ReadLentMemory::new(self.bits).ok();
        }
        let lent_back = self.bufs[1].as_ref().and_then(|b| b.lend().ok());
        match lent_back.map(|cap| surf.attach_back(cap)) {
            Some(Ok(_)) => {
                self.double = true;
                self.drawing = 1;
            }
            Some(Err(CallError::Transport(TransportError::PeerGone))) => return Err(CallError::Transport(TransportError::PeerGone)),
            // An older compositor, or no memory for a second buffer: draw in place.
            _ => self.bufs[1] = None,
        }
        Ok(())
    }

    /// The buffer to draw the next frame into, as `width * height` words.
    fn drawing_words(&mut self) -> Option<&mut [u32]> {
        let px = (self.width as usize).checked_mul(self.height as usize)?;
        self.bufs[self.drawing].as_mut().and_then(|b| b.words_mut().get_mut(..px))
    }

    /// After a successful `commit(drawing)`: that buffer is shown, draw into the other.
    fn committed(&mut self) {
        if self.double {
            self.drawing ^= 1;
        }
    }
}

/// Active compositor surface and its client-owned pixel + event frames.
struct SurfaceConn {
    surface: surface::Client<Channel, Handle>,
    pixels: PixelBuffers,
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

/// Managed Silica desktop application window.
///
/// Handles:
/// - `silica.ui.Surface` creation & compositor restart reconnection (`slots::EVENTS` bit 0)
/// - Client-owned `SharedMemory` framebuffer with release-before-grow resize (up to `3840x2160`)
/// - 12 px translucent Silica frosted-glass window chrome and hover/press controls
/// - Zero-idle-wakeup `UiEvent` ring consumption via `Listener::recv_listening(..., Wait::Forever)`
/// - Full `silica.ui.A11y` tree pagination & action dispatch on the same single-threaded loop
/// - Live theme synchronization (`DaylightQuartz` / `DarkPrism`)
pub struct AppWindow {
    config: WindowConfig,
    grants: Grants,
    compositor: compositor::Client<Channel, Handle>,
    a11y_endpoint: OwnedObject,
    surface: Option<SurfaceConn>,
    atlas: GlyphAtlas,
    a11y: A11yTree,
    header_hits: WindowHeaderHits,
    header_state: HeaderState,
    width: u32,
    height: u32,
    focused: bool,
    dark_theme: bool,
    tile: Tile,
    last_cursor: Cursor,
    should_exit: bool,
    /// Root `Role::Window` node of the last rendered accessibility tree.
    window_a11y_id: u32,
}

impl AppWindow {
    /// Open a managed desktop window using the process's current capability [`Grants`].
    pub fn open(config: WindowConfig) -> Result<Self, WindowError> {
        // The first `Configure` from `attach_events` carries the theme before anything renders.
        Self::open_inner(config, Grants::current(), false)
    }

    /// Open a managed desktop window using `info` (`ProcessInfo::args[0]` carries
    /// the initial dark-theme flag passed by `sessiond`).
    pub fn open_with_info(config: WindowConfig, info: &ProcessInfo) -> Result<Self, WindowError> {
        let grants = Grants::from_process(info);
        let initial_dark = info.args[0] != 0;
        Self::open_inner(config, grants, initial_dark)
    }

    fn open_inner(config: WindowConfig, grants: Grants, initial_dark: bool) -> Result<Self, WindowError> {
        let compositor = grants.compositor_client().ok_or(WindowError::NoCompositorGrant)?;
        let a11y_endpoint = OwnedObject::new(ObjectType::Endpoint, 0).map_err(|_| WindowError::EndpointAllocFailed)?;
        let (w, h) = clamp_surface_size(config.width, config.height);
        Ok(Self {
            config,
            grants,
            compositor,
            a11y_endpoint,
            surface: None,
            atlas: GlyphAtlas::with_capacity(256),
            a11y: A11yTree::new(),
            header_hits: WindowHeaderHits::default(),
            header_state: HeaderState::default(),
            width: w,
            height: h,
            focused: true,
            dark_theme: initial_dark,
            tile: Tile::Floating,
            last_cursor: Cursor::Default,
            should_exit: false,
            window_a11y_id: 0,
        })
    }

    /// Borrow the typed capability grants held by this application.
    pub const fn grants(&self) -> &Grants {
        &self.grants
    }

    /// Current surface width in logical pixels.
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Current surface height in logical pixels.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Current active theme kind.
    pub const fn theme_kind(&self) -> ThemeKind {
        if self.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz }
    }

    /// Run the zero-idle-wakeup event loop until the window is closed or `slots::EVENTS`
    /// receives `silica_rt::END`. Returns the process exit code (`0` on clean exit).
    pub fn run<A: App>(mut self, app: &mut A) -> i64 {
        let _ = self.ensure_surface(app);
        let a11y_cap = self.a11y_endpoint.cap();
        let mut listener = Box::new(Listener::new(a11y_cap));

        while !self.should_exit {
            match listener.recv_listening(slots::EVENTS, Wait::Forever) {
                Ok(msg) => {
                    if let Some(bits) = msg.signals() {
                        self.handle_signals(bits, app);
                        continue;
                    }
                    let mut follow_up = HeaderAction::None;
                    listener.answer(&msg, |req, caps, reply, reply_caps| {
                        let (len, act) = self.answer_a11y(req, caps, reply, reply_caps, app);
                        follow_up = act;
                        len
                    });
                    if self.apply_header_action(follow_up) && !self.should_exit {
                        self.render_and_commit(app);
                    }
                }
                Err(_) => return 1,
            }
        }

        // Release compositor surface cleanly before returning.
        self.surface = None;
        0
    }

    fn ensure_surface<A: App>(&mut self, app: &mut A) -> bool {
        if self.surface.is_some() {
            return true;
        }
        let Some(comp_cap) = self.grants.compositor() else {
            return false;
        };
        if !Grants::is_alive(comp_cap) {
            return false;
        }

        let (w, h) = clamp_surface_size(self.width, self.height);
        let Ok(created) = self.compositor.create_surface(&self.config.title, &self.config.app_id, self.config.role, w, h) else {
            return false;
        };
        let mut surf = surface::Client::<Channel, Handle>::from(Channel::owned(created.surface));

        let Ok(event_ring_mem) = SharedMemory::new(12) else {
            return false;
        };
        let mut pixels = PixelBuffers::new();
        if pixels.attach(&mut surf, w, h).is_err() {
            return false;
        }

        let hh = self.config.header_height.min(h);
        if hh > 0 {
            let glass = [WireRect { x: 0, y: 0, width: w, height: hh }];
            let _ = surf.set_glass_regions(Array::new(&glass));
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

        // Register revocable `silica.ui.A11y` endpoint with the compositor.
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

        self.surface = Some(SurfaceConn { surface: surf, pixels, _event_ring_mem: event_ring_mem, events_consumer, a11y_gate });

        let (target_w, target_h) = if cfg.width >= MIN_SURFACE_WIDTH && cfg.height >= MIN_SURFACE_HEIGHT {
            clamp_surface_size(cfg.width, cfg.height)
        } else {
            (w, h)
        };
        if target_w != w || target_h != h {
            self.resize_surface(target_w, target_h, app);
        } else {
            self.width = w;
            self.height = h;
        }

        self.render_and_commit(app);
        true
    }

    fn reconnect_surface<A: App>(&mut self, app: &mut A) {
        self.surface = None;
        let _ = mem::trim();
        let _ = self.ensure_surface(app);
    }

    /// Release-before-grow surface resize (up to `3840x2160`) so large window
    /// resizes fit cleanly inside the app's bounded Untyped memory budget.
    fn resize_surface<A: App>(&mut self, req_w: u32, req_h: u32, app: &mut A) {
        let (w, h) = clamp_surface_size(req_w, req_h);
        let mut peer_gone = false;
        let mut resized = false;
        if let Some(conn) = self.surface.as_mut() {
            match conn.pixels.attach(&mut conn.surface, w, h) {
                Ok(()) => {
                    let hh = self.config.header_height.min(h);
                    if hh > 0 {
                        let glass = [WireRect { x: 0, y: 0, width: w, height: hh }];
                        if matches!(conn.surface.set_glass_regions(Array::new(&glass)), Err(CallError::Transport(TransportError::PeerGone)))
                        {
                            peer_gone = true;
                        } else {
                            resized = true;
                        }
                    } else {
                        resized = true;
                    }
                }
                Err(CallError::Transport(TransportError::PeerGone)) => peer_gone = true,
                Err(_) => {}
            }
        }

        if peer_gone {
            self.reconnect_surface(app);
            return;
        }
        if resized {
            self.width = w;
            self.height = h;
        }
    }

    fn render_and_commit<A: App>(&mut self, app: &mut A) {
        let kind = self.theme_kind();
        let Some(conn) = self.surface.as_mut() else {
            return;
        };
        let w = conn.pixels.width;
        let h = conn.pixels.height;
        let drawing = conn.pixels.drawing;
        let Some(words) = conn.pixels.drawing_words() else {
            return;
        };

        self.a11y.clear();
        let th = theme(kind);
        let full = Rect::new(0, 0, w, h);
        let window_a11y_id = self.a11y.push(
            A11yNode::new(0, Role::Window, self.config.title.clone(), if self.focused { "Focused" } else { "Inactive" }, full)
                .with_state(if self.focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS | ACTION_DISMISS),
        );
        self.window_a11y_id = window_a11y_id;

        let mut ctx = RenderCtx {
            // Drawn in place: the compositor is showing the other buffer.
            canvas: Canvas::new(words, w, h, w),
            atlas: &mut self.atlas,
            a11y: &mut self.a11y,
            theme_kind: kind,
            theme: th,
            width: w,
            height: h,
            header_height: self.config.header_height,
            focused: self.focused,
            tile: self.tile,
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

        let damage = [WireRect { x: 0, y: 0, width: w, height: h }];
        match conn.surface.commit(Array::new(&damage), None, drawing as u32) {
            Ok(_) => conn.pixels.committed(),
            Err(CallError::Transport(TransportError::PeerGone)) => {
                self.reconnect_surface(app);
            }
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.surface = None;
            }
            Err(_) => {}
        }
    }

    fn apply_header_action(&mut self, action: HeaderAction) -> bool {
        match action {
            HeaderAction::None => false,
            HeaderAction::Redraw => true,
            HeaderAction::Minimize => {
                self.send_window_action(Tile::Minimized, false);
                false
            }
            HeaderAction::Split => {
                let next = next_split_tile(self.tile);
                self.send_window_action(next, false);
                false
            }
            HeaderAction::Expand => {
                let next = next_expand_tile(self.tile);
                self.send_window_action(next, false);
                false
            }
            HeaderAction::Close => {
                self.send_window_action(Tile::Floating, true);
                self.should_exit = true;
                false
            }
        }
    }

    fn apply_title_update(&mut self, title: String) {
        if self.config.title != title {
            self.config.title = title;
            if let Some(conn) = self.surface.as_mut() {
                let _ = conn.surface.set_title(&self.config.title, &self.config.app_id);
            }
        }
    }

    fn send_window_action(&mut self, tile: Tile, close: bool) {
        if let Some(conn) = self.surface.as_mut()
            && conn.surface.request_action(tile, close).is_ok()
            && !close
        {
            self.tile = tile;
        }
    }

    fn drain_surface_events<A: App>(&mut self, app: &mut A) {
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
                    let tile = tile_from_configure_flags(flags);
                    if focused != self.focused {
                        self.focused = focused;
                        dirty = true;
                    }
                    if dark != self.dark_theme {
                        self.dark_theme = dark;
                        dirty = true;
                    }
                    self.tile = tile;
                    if width >= MIN_SURFACE_WIDTH && height >= MIN_SURFACE_HEIGHT && (width != self.width || height != self.height) {
                        self.resize_surface(width, height, app);
                        dirty = true;
                    }
                }
                UiEvent::Focus { focused } => {
                    if self.focused != focused {
                        self.focused = focused;
                        dirty = true;
                    }
                }
                UiEvent::Theme { dark } => {
                    if self.dark_theme != dark {
                        self.dark_theme = dark;
                        dirty = true;
                    }
                }
                UiEvent::Close => {
                    self.apply_header_action(HeaderAction::Close);
                    break;
                }
                _ => {}
            }

            // First check built-in header controls (`minimize` / `split` / `expand` / `close`).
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
            self.render_and_commit(app);
        }
    }

    fn answer_a11y<A: App>(
        &mut self,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
        app: &mut A,
    ) -> (usize, HeaderAction) {
        let ordinal = match Header::decode(request) {
            Ok(h) if !h.reply => h.ordinal,
            _ => return (status_reply(reply, reply_caps, 0, a11y::VERSION, Status::MalformedRequest), HeaderAction::None),
        };
        match ordinal {
            1 => {
                let req = match a11y::SnapshotRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return (status_reply(reply, reply_caps, 1, a11y::VERSION, refusal(e)), HeaderAction::None),
                };
                let (page, total, generation) = self.a11y.snapshot_page(req.start_index, PART_BYTES);
                let wire_nodes: Vec<a11y::Node<'_>> = page.iter().map(|n| n.to_wire()).collect();
                let rep = a11y::SnapshotReply { nodes: Array::new(&wire_nodes), total, generation };
                let len = match rep.encode_message(reply, reply_caps) {
                    Ok(n) => n,
                    Err(_) => status_reply(reply, reply_caps, 1, a11y::VERSION, Status::ReplyTooLarge),
                };
                (len, HeaderAction::None)
            }
            2 => {
                let req = match a11y::PerformRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return (status_reply(reply, reply_caps, 2, a11y::VERSION, refusal(e)), HeaderAction::None),
                };
                let node_id = req.node_id;
                let mut follow_up = HeaderAction::None;
                let res: Result<a11y::PerformReply, A11yError> = if self.a11y.find(node_id).is_none() {
                    Err(A11yError::UnknownNode)
                } else {
                    match classify_a11y_action(node_id, req.action, &self.header_hits.a11y, self.window_a11y_id) {
                        A11yDispatch::Header(act) => {
                            follow_up = act;
                            Ok(a11y::PerformReply {})
                        }
                        A11yDispatch::Focus => {
                            self.a11y.set_focus(Some(node_id));
                            let (_, requests) = self.with_event_ctx(|ctx| app.on_a11y_action(node_id, A11yAction::Focus, ctx));
                            follow_up = if self.apply_requests(requests) { HeaderAction::None } else { HeaderAction::Redraw };
                            Ok(a11y::PerformReply {})
                        }
                        A11yDispatch::App => {
                            let action = req.action;
                            let (handled, requests) = self.with_event_ctx(|ctx| app.on_a11y_action(node_id, action, ctx));
                            if handled {
                                follow_up = if self.apply_requests(requests) { HeaderAction::None } else { HeaderAction::Redraw };
                                Ok(a11y::PerformReply {})
                            } else {
                                Err(A11yError::UnsupportedAction)
                            }
                        }
                    }
                };
                let len = match res {
                    Ok(rep) => rep.encode_message(reply, reply_caps),
                    Err(err) => encode_error_reply(reply, reply_caps, 2, a11y::VERSION, &err),
                }
                .unwrap_or_else(|_| status_reply(reply, reply_caps, 2, a11y::VERSION, Status::ReplyTooLarge));
                (len, follow_up)
            }
            _ => (status_reply(reply, reply_caps, ordinal, a11y::VERSION, Status::UnknownMethod), HeaderAction::None),
        }
    }

    fn handle_signals<A: App>(&mut self, bits: u64, app: &mut A) {
        if bits & silica_rt::END != 0 {
            self.should_exit = true;
            return;
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 {
            self.reconnect_surface(app);
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.drain_surface_events(app);
        }
        let custom = bits & !(silica_rt::END | SIG_COMPOSITOR_RESTART | SIG_SURFACE_EVENTS);
        if custom != 0 && !self.should_exit {
            let (app_dirty, requests) = self.with_event_ctx(|ctx| app.on_signal(custom, ctx));
            let redraw = app_dirty || requests.redraw;
            if !self.apply_requests(requests) && redraw && !self.should_exit {
                self.render_and_commit(app);
            }
        }
    }

    /// Run `f` with an [`EventCtx`] over the current window state and return
    /// its result together with the requests the application made.
    fn with_event_ctx<R>(&mut self, f: impl FnOnce(&mut EventCtx<'_>) -> R) -> (R, CtxRequests) {
        let mut ctx = EventCtx {
            width: self.width,
            height: self.height,
            theme_kind: self.theme_kind(),
            focused: self.focused,
            tile: self.tile,
            grants: &self.grants,
            header_hits: &self.header_hits,
            surface_client: self.surface.as_mut().map(|c| &mut c.surface),
            last_cursor: &mut self.last_cursor,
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

    /// Carry out what the application asked for through an [`EventCtx`].
    /// Returns `true` when it asked to close (the loop is ending).
    fn apply_requests(&mut self, requests: CtxRequests) -> bool {
        if let Some(badge) = requests.badge {
            self.config.header_badge = badge;
        }
        if let Some(title) = requests.title {
            self.apply_title_update(title);
        }
        if let Some(tile) = requests.tile {
            self.send_window_action(tile, false);
        }
        if requests.close {
            self.apply_header_action(HeaderAction::Close);
        }
        requests.close
    }
}

/// What an application asked for during one [`EventCtx`] callback.
struct CtxRequests {
    redraw: bool,
    close: bool,
    tile: Option<Tile>,
    badge: Option<Option<(String, bool)>>,
    title: Option<String>,
}

/// Open a standard Silica GUI window with title `title` and initial size
/// `(width, height)` and run `app` until closed (strictly zero idle wakeups).
///
/// Returns `0` on clean exit, or `1` if the application lacks a `ui` grant or
/// cannot allocate its local A11y endpoint.
pub fn run_app<A: App>(title: &str, width: u32, height: u32, mut app: A) -> i64 {
    let config = WindowConfig::new(title, width, height);
    match AppWindow::open(config) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}

/// Open a configured Silica GUI window using `info` and run `app` until closed.
pub fn run_app_with_config<A: App>(config: WindowConfig, info: &ProcessInfo, mut app: A) -> i64 {
    match AppWindow::open_with_info(config, info) {
        Ok(win) => win.run(&mut app),
        Err(_) => 1,
    }
}

/// What a `silica.ui.A11y::perform` request resolves to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A11yDispatch {
    /// A window control: handled by the SDK.
    Header(HeaderAction),
    /// Keyboard focus moves to the node; the app is told.
    Focus,
    /// Anything else belongs to the application.
    App,
}

/// Decide who handles `action` on node `node_id`.
///
/// Window controls are recognised by the node IDs the SDK recorded when it
/// drew them (`controls`), and a window close by `Dismiss` only on the window
/// root (`window_root`). Names are labels the application chooses, so they
/// never select a window action.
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

fn slugify(title: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for b in title.bytes() {
        let c = b.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c as char);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() { String::from("app") } else { out }
}

const fn call_rights() -> Rights {
    Rights(Rights::WRITE.0 | Rights::GRANT.0)
}

fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn surface_clamping_and_frame_bits_cover_full_hd_bounds() {
        assert_eq!(clamp_surface_size(0, 0), (MIN_SURFACE_WIDTH, MIN_SURFACE_HEIGHT));
        assert_eq!(clamp_surface_size(640, 480), (640, 480));
        assert_eq!(clamp_surface_size(4096, 2160), (MAX_SURFACE_WIDTH, MAX_SURFACE_HEIGHT));

        // 640 * 480 * 4 = 1,228,800 -> next_power_of_two = 2^21 (2 MiB)
        assert_eq!(surface_frame_bits(640, 480), Some(21));
        // 1920 * 1200 * 4 = 9,216,000 -> next_power_of_two = 2^24 (16 MiB)
        assert_eq!(surface_frame_bits(1920, 1200), Some(24));
        // Tiny surface floors at 4 KiB page (2^12)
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
        // Corner pixel (0, 0) stays fully transparent for 12 px rounded compositing.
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

    /// A window root, the SDK header, and an app subtree containing a hostile
    /// button that impersonates the window's close control.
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

    #[test]
    fn slugify_generates_valid_app_ids() {
        assert_eq!(slugify("Silica Notepad!"), "silica-notepad");
        assert_eq!(slugify("   "), "app");
        assert_eq!(slugify("My_App 2.0"), "my-app-2-0");
    }
}
