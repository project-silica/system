//! Pure `#![no_std]` Silica OS desktop compositor engine.
//!
//! Manages multi-output virtual desktop geometry, per-rect damage accumulation
//! and coalescing, z-ordered layered windows (`Normal`, `Dialog`, `Overlay`,
//! `Login`) with 8-edge resizing, drag hysteresis, minimize/restore, and tiling,
//! true pointer capture & `PointerLeave` semantics, multi-shape cursors,
//! focus-gated system clipboard, interactive Dock popovers (`Audio`, `Clock`,
//! `Network`, scrollable `Capability Shield`), Command Prism, cached
//! mineral-caustic wallpaper, reusable `BlurScratch`, and cached root
//! `silica.ui.A11y` tree construction and dispatch.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_input::BTN_LEFT;
use silica_protocols::ui::MAX_SURFACE_DIM;
use silica_protocols::ui::compositor::{SurfaceRole, Theme as WireTheme};
use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, UiEvent};
use silica_protocols::ui::surface::{Cursor, Error as SurfaceError, Tile};
use silica_ui::a11y::{
    A11yError, A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DISMISS, ACTION_FOCUS, Action as A11yAction, Role, STATE_FOCUSED, STATE_LIVE,
    STATE_SELECTED,
};
use silica_ui::blur::{BlurScratch, GLASS_BLUR_RADIUS, backdrop_halo};
use silica_ui::chrome::{
    AudioPopoverHits, CapGrantView, ClockPopoverHits, DockAppView, DockHover, DockLayout, DockState, MAX_DOCK_EXTRA_APPS,
    NetworkPopoverHits, PopoverHits, PrismHits, PrismItem, WINDOW_HEADER_H as CHROME_WINDOW_HEADER_H, draw_audio_popover,
    draw_cap_popover_scrollable, draw_clock_popover, draw_command_prism_hits, draw_dock, draw_network_popover, layout_dock,
    render_wallpaper,
};
use silica_ui::draw::{Icon, draw_icon, draw_shadow, fill_rounded_rect, sd_rounded_box, stroke_rounded_rect};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect, blend_pixel_linear};
use silica_ui::tokens::{Color, ThemeKind, theme};
use silica_ui::widgets::{ButtonState, ScrollbarEvent, ScrollbarState, SliderEvent, SliderState};

/// Maximum concurrent client surfaces accepted by the compositor.
pub const MAX_SURFACES: usize = 16;
/// Maximum simultaneous display outputs tracked by the compositor.
pub const MAX_OUTPUTS: usize = 4;
/// Maximum accumulated damage rectangles before collapsing to a bounding union.
pub const MAX_DAMAGE_RECTS: usize = 32;
/// Coalescing threshold: when more than 8 disjoint rects accumulate, merge into one bounding rect.
const DAMAGE_COLLAPSE_THRESHOLD: usize = 8;
/// Maximum glass backdrop regions accepted per surface.
pub const MAX_GLASS_REGIONS: usize = 16;
/// Maximum dynamic `pkgstore` applications displayed in Command Prism and the Dock.
pub const MAX_INSTALLED_APPS: usize = 32;

/// Owned descriptor for one installed `pkgstore` GUI application sent by `sessiond`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedInstalledApp {
    pub app_id: String,
    pub name: String,
    pub version: String,
}
/// Number of 16-byte `UiEvent` records per 4 KiB client event ring (`64 + 128 * 16 = 2112 <= 4096`).
pub const EVENT_RING_CAPACITY: u32 = 128;
/// Vertical pixels reserved at the bottom of the primary output for the Telemetry Rail.
pub const DOCK_RESERVE_H: u32 = 80;
/// Top window header strip height (in pixels) matching `silica_ui::chrome::WINDOW_HEADER_H`.
pub const WINDOW_HEADER_H: i32 = CHROME_WINDOW_HEADER_H as i32;
/// Minimum floating window width during interactive resize.
pub const MIN_WIN_W: u32 = 280;
/// Minimum floating window height during interactive resize.
pub const MIN_WIN_H: u32 = 200;
/// Configures remembered per window, so an acknowledgement that lags a few
/// behind still names a size (`ack_configure` refuses older ones).
pub const CONFIGURE_HISTORY: usize = 8;
/// Maximum UTF-8 byte length stored in the focus-gated system clipboard.
pub const MAX_CLIPBOARD_BYTES: usize = 4096;
/// Outer corner radius (in pixels) applied to floating windows.
const WINDOW_CORNER_RADIUS: u32 = 12;
/// Extra damage margin around floating windows to cover elevation drop shadows cleanly.
const WINDOW_SHADOW_PAD: i32 = 28;
/// Extra vertical band above the Telemetry Rail reserved for floating hover tooltip pills.
const DOCK_TOOLTIP_PAD: u32 = 42;
/// Magnetic edge alignment threshold (in pixels) when gliding a window near screen borders.
const EDGE_MAGNET_PX: i32 = 8;
/// Double-click interval (in nanoseconds) on a window header to toggle Maximize/Restore.
const HEADER_DBLCLICK_NS: u64 = 350_000_000;
/// Maximum spatial pointer drift (in pixels) between clicks of a header double-click.
const HEADER_DBLCLICK_DIST_PX: i32 = 6;
/// Drag hysteresis threshold (in pixels) for floating windows before movement begins.
const DRAG_HYSTERESIS_PX: i32 = 4;
/// Drag hysteresis threshold (in pixels) for tiled/maximized windows before unsnapping.
const TILED_DRAG_HYSTERESIS_PX: i32 = 6;
/// Duration of critically damped chrome/snap animations (140 ms).
pub const ANIMATION_DURATION_NS: u64 = 140_000_000;
/// Nominal 60 Hz frame pacing interval while an animation is in flight (~16.67 ms).
pub const FRAME_INTERVAL_NS: u64 = 16_666_667;
/// Maximum queued shell actions preserved in FIFO order before dropping overflow.
const MAX_PENDING_SHELL_ACTIONS: usize = 32;
/// Scroll wheel step (in pixels) inside the Capability Shield popover list.
const CAP_SCROLL_STEP_PX: u32 = 46;

pub mod buffers;

/// USB HID keyboard usage codes (Page 7) used by compositor shortcuts and text input.
pub mod hid {
    pub const KEY_A: u16 = 0x04;
    pub const KEY_L: u16 = 0x0F;
    pub const KEY_S: u16 = 0x16;
    pub const KEY_Z: u16 = 0x1D;
    pub const KEY_1: u16 = 0x1E;
    pub const KEY_2: u16 = 0x1F;
    pub const KEY_3: u16 = 0x20;
    pub const KEY_4: u16 = 0x21;
    pub const KEY_5: u16 = 0x22;
    pub const KEY_0: u16 = 0x27;
    pub const KEY_ENTER: u16 = 0x28;
    pub const KEY_ESC: u16 = 0x29;
    pub const KEY_BACKSPACE: u16 = 0x2A;
    pub const KEY_TAB: u16 = 0x2B;
    pub const KEY_SPACE: u16 = 0x2C;
    pub const KEY_SLASH: u16 = 0x38;
    pub const KEY_CAPS_LOCK: u16 = 0x39;
    pub const KEY_RIGHT: u16 = 0x4F;
    pub const KEY_LEFT: u16 = 0x50;
    pub const KEY_DOWN: u16 = 0x51;
    pub const KEY_UP: u16 = 0x52;
    pub const KEY_KP_ENTER: u16 = 0x58;
    pub const KEY_LCTRL: u16 = 0xE0;
    pub const KEY_LSHIFT: u16 = 0xE1;
    pub const KEY_LALT: u16 = 0xE2;
    pub const KEY_LSUPER: u16 = 0xE3;
    pub const KEY_RCTRL: u16 = 0xE4;
    pub const KEY_RSHIFT: u16 = 0xE5;
    pub const KEY_RALT: u16 = 0xE6;
    pub const KEY_RSUPER: u16 = 0xE7;
}

/// Convert protocol wire [`WireTheme`] to [`ThemeKind`].
#[inline]
pub const fn wire_to_theme(t: WireTheme) -> ThemeKind {
    match t {
        WireTheme::DarkPrism => ThemeKind::DarkPrism,
        _ => ThemeKind::DaylightQuartz,
    }
}

/// Convert [`ThemeKind`] to protocol wire [`WireTheme`].
#[inline]
pub const fn theme_to_wire(t: ThemeKind) -> WireTheme {
    match t {
        ThemeKind::DaylightQuartz => WireTheme::DaylightQuartz,
        ThemeKind::DarkPrism => WireTheme::DarkPrism,
    }
}

/// Encode `UiEvent::Configure` flags from window state.
#[inline]
pub const fn encode_configure_flags(focused: bool, dark: bool, tile: Tile) -> u32 {
    silica_protocols::ui::events::configure_flags(focused, dark, tile.raw())
}

#[inline]
const fn button_bit(button: u16) -> u8 {
    if button >= 1 && button <= 8 { 1u8 << ((button - 1) as u8) } else { 0x80 }
}

#[inline]
const fn role_layer(role: SurfaceRole) -> u8 {
    match role {
        SurfaceRole::Dialog => 1,
        SurfaceRole::Overlay => 2,
        SurfaceRole::Login => 3,
        _ => 0,
    }
}

/// Bounded damage rectangle accumulator with clamping and overlap/adjacency coalescing.
#[derive(Clone, Debug, Default)]
pub struct DamageTracker {
    bounds: Rect,
    rects: Vec<Rect>,
}

impl DamageTracker {
    /// Create a clean damage tracker clamped to `[0, width) x [0, height)`.
    pub fn new(width: u32, height: u32) -> Self {
        Self { bounds: Rect::new(0, 0, width, height), rects: Vec::new() }
    }

    /// Update the clamping bounds and mark the new bounds dirty.
    pub fn resize(&mut self, width: u32, height: u32) {
        self.bounds = Rect::new(0, 0, width, height);
        self.rects.clear();
        self.mark_full();
    }

    /// Output clamping bounds.
    #[inline]
    pub const fn bounds(&self) -> Rect {
        self.bounds
    }

    /// Mark the entire output dirty.
    pub fn mark_full(&mut self) {
        self.rects.clear();
        if !self.bounds.is_empty() {
            self.rects.push(self.bounds);
        }
    }

    /// Accumulate a dirty rectangle, clamped to output bounds and coalesced with any
    /// overlapping or adjacent rectangles. Collapses to a single bounding union if more
    /// than 8 disjoint rectangles accumulate.
    pub fn add(&mut self, rect: Rect) {
        let mut r = rect.intersect(self.bounds);
        if r.is_empty() {
            return;
        }
        loop {
            let mut merged = false;
            let mut i = 0;
            while i < self.rects.len() {
                if rects_touch_or_overlap(r, self.rects[i]) {
                    r = r.union(self.rects.swap_remove(i));
                    merged = true;
                } else {
                    i += 1;
                }
            }
            if !merged {
                break;
            }
        }
        self.rects.push(r);
        if self.rects.len() > DAMAGE_COLLAPSE_THRESHOLD || self.rects.len() >= MAX_DAMAGE_RECTS {
            let union = self.union_rect();
            self.rects.clear();
            if !union.is_empty() {
                self.rects.push(union);
            }
        }
    }

    /// Active accumulated dirty rectangles.
    #[inline]
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    /// Whether any region is currently dirty.
    #[inline]
    pub fn is_dirty(&self) -> bool {
        !self.rects.is_empty()
    }

    /// Clear all accumulated dirty rectangles.
    #[inline]
    pub fn clear(&mut self) {
        self.rects.clear();
    }

    /// Compute the bounding union of all dirty rectangles without clearing.
    pub fn union_rect(&self) -> Rect {
        let mut u = Rect::EMPTY;
        for &r in &self.rects {
            u = u.union(r);
        }
        u
    }

    /// Take all accumulated coalesced dirty rectangles and clear the tracker.
    pub fn take_rects(&mut self) -> Vec<Rect> {
        core::mem::take(&mut self.rects)
    }

    /// Return the bounding union of all dirty rectangles and clear the tracker.
    pub fn take_union(&mut self) -> Option<Rect> {
        if self.rects.is_empty() {
            return None;
        }
        let u = self.union_rect();
        self.rects.clear();
        (!u.is_empty()).then_some(u)
    }
}

#[inline]
const fn rects_touch_or_overlap(a: Rect, b: Rect) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a.x <= b.right() && b.x <= a.right() && a.y <= b.bottom() && b.y <= a.bottom()
}

/// Geometry and timing metadata for one display output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputGeometry {
    pub id: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
    pub primary: bool,
    /// Output HiDPI scale factor in percent (`100` = 1.0x, `150` = 1.5x, `200` = 2.0x; `0` auto-derives from resolution).
    pub scale_pct: u32,
}

/// Default HiDPI scale percentage from display mode resolution (`100`, `150`, or `200`).
#[inline]
pub const fn default_output_scale_pct(width: u32, height: u32) -> u32 {
    if width >= 3200 || height >= 1800 {
        200
    } else if width >= 2560 || height >= 1440 {
        150
    } else {
        100
    }
}

impl OutputGeometry {
    /// Bounding rectangle in virtual desktop coordinates.
    #[inline]
    pub const fn desktop_rect(self) -> Rect {
        Rect::new(self.x, self.y, self.width, self.height)
    }

    /// Effective clamped HiDPI scale percentage (`100..=400`).
    #[inline]
    pub const fn effective_scale_pct(self) -> u32 {
        let s = if self.scale_pct == 0 { default_output_scale_pct(self.width, self.height) } else { self.scale_pct };
        if s < 100 {
            100
        } else if s > 400 {
            400
        } else {
            s
        }
    }
}

/// Owned live telemetry values shown in the bottom Telemetry Rail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedTelemetry {
    pub clock_hm: String,
    pub date_short: String,
    pub net_label: String,
    pub net_up: bool,
    pub audio_pct: u32,
    pub audio_muted: bool,
    pub active_grants: u32,
}

impl Default for OwnedTelemetry {
    fn default() -> Self {
        Self {
            clock_hm: String::from("00:00"),
            date_short: String::from("JAN 1"),
            net_label: String::from("Offline"),
            net_up: false,
            audio_pct: 65,
            audio_muted: false,
            active_grants: 0,
        }
    }
}

impl OwnedTelemetry {
    /// Split `date_short` (e.g. `"DEC 9"`) into `(month, day)` for the stacked Clock Chip.
    pub fn date_parts(&self) -> (&str, &str) {
        let mut parts = self.date_short.split_ascii_whitespace();
        let mo = parts.next().unwrap_or("JAN");
        let day = parts.next().unwrap_or("1");
        (mo, day)
    }
}

/// Owned active capability grant displayed in the Capability Shield popover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedGrant {
    pub grant_id: u64,
    pub app_name: String,
    pub scope_label: String,
    pub revocable: bool,
}

/// Active interactive popover anchored to the bottom Telemetry Rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivePopover {
    Audio,
    Clock,
    Network,
    CapShield,
}

/// Which edge or corner of a floating window is being hovered or resized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResizeEdge {
    N,
    S,
    E,
    W,
    NE,
    NW,
    SE,
    SW,
}

impl ResizeEdge {
    /// Matching directional resize cursor shape for this edge or corner.
    #[inline]
    pub const fn cursor(self) -> Cursor {
        match self {
            Self::E | Self::W => Cursor::ResizeEw,
            Self::N | Self::S => Cursor::ResizeNs,
            Self::NW | Self::SE => Cursor::ResizeNwse,
            Self::NE | Self::SW => Cursor::ResizeNesw,
        }
    }
}

/// Why [`AppIdentities::grant`] named no application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// Not an application identifier ([`silica_protocols::ui::valid_app_id`]).
    BadAppId,
    /// A new identity would not fit the kept page.
    Full,
}

/// The applications `silica.ui.Compositor::app_grant` has named, by index:
/// a capability minted for an application carries its index in its badge,
/// so the table must outlive the compositor for those capabilities to keep
/// meaning the same application across its restarts. It lives in the
/// compositor's kept page, the holder's own memory (Move 3), and holds as
/// many identities as fit there ([`AppIdentities::min_capacity`] of the
/// longest kind: over a hundred in 4 KiB, far more than `sessiond` names,
/// one per installed application). An index never names another
/// application while the page lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppIdentities {
    ids: Vec<String>,
    page_bytes: usize,
}

impl AppIdentities {
    const MAGIC: &'static [u8] = b"AID1";
    /// Bytes before the entries: the magic, then the count as a `u16`.
    const HEADER: usize = Self::MAGIC.len() + core::mem::size_of::<u16>();

    /// No identities yet, to be kept in a page of `page_bytes`.
    pub fn empty(page_bytes: usize) -> Self {
        Self { ids: Vec::new(), page_bytes }
    }

    /// Identities of the longest kind that fit a page of `page_bytes`: each
    /// is a length byte and at most `MAX_APP_ID_LEN` bytes.
    pub fn min_capacity(page_bytes: usize) -> usize {
        page_bytes.saturating_sub(Self::HEADER) / (1 + silica_protocols::ui::MAX_APP_ID_LEN)
    }

    /// The table in a kept page: empty for a page never written (a first
    /// start), and only the entries before anything that is not one.
    pub fn decode(page: &[u8]) -> Self {
        let mut out = Self::empty(page.len());
        let (Some(magic), Some(count)) = (page.get(..Self::MAGIC.len()), page.get(Self::MAGIC.len()..Self::HEADER)) else {
            return out;
        };
        if magic != Self::MAGIC {
            return out;
        }
        let count = u16::from_le_bytes(count.try_into().unwrap_or_default());
        let mut at = Self::HEADER;
        for _ in 0..count {
            let Some(&len) = page.get(at) else { break };
            let Some(bytes) = page.get(at + 1..at + 1 + usize::from(len)) else { break };
            let Ok(id) = core::str::from_utf8(bytes) else { break };
            if !silica_protocols::ui::valid_app_id(id) || out.ids.iter().any(|e| e == id) {
                break;
            }
            out.ids.push(String::from(id));
            at += 1 + usize::from(len);
        }
        out
    }

    /// The bytes that keep this table (no more than its page holds).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(Self::MAGIC);
        out.extend_from_slice(&(self.ids.len() as u16).to_le_bytes());
        for id in &self.ids {
            out.push(id.len() as u8);
            out.extend_from_slice(id.as_bytes());
        }
        out
    }

    fn encoded_len(&self) -> usize {
        Self::HEADER + self.ids.iter().map(|id| 1 + id.len()).sum::<usize>()
    }

    /// The application index `i` names.
    pub fn name(&self, i: usize) -> Option<&str> {
        self.ids.get(i).map(String::as_str)
    }

    /// The index naming `app_id`: the one it already has, or a new one.
    /// `Ok((index, true))` when the table changed and must be kept again.
    pub fn grant(&mut self, app_id: &str) -> Result<(usize, bool), GrantError> {
        if !silica_protocols::ui::valid_app_id(app_id) {
            return Err(GrantError::BadAppId);
        }
        if let Some(i) = self.ids.iter().position(|e| e == app_id) {
            return Ok((i, false));
        }
        if self.encoded_len() + 1 + app_id.len() > self.page_bytes {
            return Err(GrantError::Full);
        }
        self.ids.push(String::from(app_id));
        Ok((self.ids.len() - 1, true))
    }
}

/// A window's latest state as the compositor configured it: what its
/// `Configure` ring record carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Configure {
    pub serial: u64,
    pub width: u32,
    pub height: u32,
    pub scale_pct: u32,
    pub focused: bool,
    pub dark_theme: bool,
    pub tile: Tile,
    pub closed: bool,
}
/// Compositor-managed state for one client window surface.
#[derive(Clone, Debug)]
pub struct WindowState {
    pub id: u32,
    pub title: String,
    pub app_id: String,
    pub role: SurfaceRole,
    pub tile: Tile,
    pub restore_tile: Tile,
    pub rect: Rect,
    pub restore_rect: Rect,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub glass_regions: Vec<Rect>,
    pub requested_cursor: Cursor,
    pub focused: bool,
    pub visible: bool,
    pub configure_serial: u64,
    pub acked_configure_serial: u64,
    /// Size of each configure sent, by serial (`serial % CONFIGURE_HISTORY`).
    configured: [(u64, u32, u32); CONFIGURE_HISTORY],
    /// Size of the configure last acknowledged: the one `attach` must use.
    pub acked_size: Option<(u32, u32)>,
    /// Smallest size the client lays out in (`create_surface` min; `0` none).
    pub min_size: (u32, u32),
    /// Serial the frame shown was drawn for (`present`; `0` before the first).
    pub drawn_for: u64,
    /// Whether the frame last presented has been composited onto its output.
    pub composited: bool,
    pub scale_pct: u32,
    pub pending_close: bool,
}

/// Chrome hit rectangles along a window's top 36 px header strip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowChromeRects {
    pub header: Rect,
    pub minimize: Rect,
    pub split: Rect,
    pub expand: Rect,
    pub close: Rect,
}

impl WindowState {
    /// The size the compositor configures this window to: its layout rect,
    /// bounded by what a surface may lend.
    pub fn configured_size(&self) -> (u32, u32) {
        (self.rect.w.clamp(1, MAX_SURFACE_DIM), self.rect.h.clamp(1, MAX_SURFACE_DIM))
    }

    /// The part of the layout rect the attached buffer draws: what is shown,
    /// and the only part that takes input. Before a buffer is attached the
    /// whole rect (nothing is shown or hit until then: `visible` is false).
    pub fn drawn_rect(&self) -> Rect {
        let w = if self.width > 0 { self.width.min(self.rect.w) } else { self.rect.w };
        let h = if self.height > 0 { self.height.min(self.rect.h) } else { self.rect.h };
        Rect::new(self.rect.x, self.rect.y, w, h)
    }

    /// Start a new configure for the current layout: the next serial, with
    /// its size remembered for `ack_configure`.
    /// Ring records carry 32-bit serials, so the serial stops at `u32::MAX`
    /// (after which the latest size is the one remembered for it).
    fn reconfigure(&mut self) {
        self.configure_serial = self.configure_serial.saturating_add(1).min(u64::from(u32::MAX));
        self.record_configure();
    }

    /// Remember the size of the configure with the current serial.
    fn record_configure(&mut self) {
        let (w, h) = self.configured_size();
        self.configured[(self.configure_serial % CONFIGURE_HISTORY as u64) as usize] = (self.configure_serial, w, h);
    }

    /// The size configure `serial` carried, while it is still remembered.
    fn configured_size_of(&self, serial: u64) -> Option<(u32, u32)> {
        let (s, w, h) = self.configured[(serial % CONFIGURE_HISTORY as u64) as usize];
        (s == serial && serial != 0).then_some((w, h))
    }

    /// Smallest floating size within `work`: the client's minimum, never
    /// below the compositor's, never beyond the work area.
    fn min_size_in(&self, work: Rect) -> (u32, u32) {
        let w = self.min_size.0.max(MIN_WIN_W).min(work.w.max(1));
        let h = self.min_size.1.max(MIN_WIN_H).min(work.h.max(1));
        (w, h)
    }

    /// Compute top-header drag and 4 button rectangles matching `silica_ui::chrome::draw_window_header_v2`.
    pub fn chrome_rects(&self) -> WindowChromeRects {
        let drawn = self.drawn_rect();
        let (vis_w, vis_h) = (drawn.w, drawn.h);
        let header_h = (WINDOW_HEADER_H as u32).min(vis_h);
        let header = Rect::new(self.rect.x, self.rect.y, vis_w, header_h);
        let ctrl_size: u32 = 24;
        let ctrl_gap: i32 = 4;
        let ctrl_y = self.rect.y + ((header_h as i32 - ctrl_size as i32) / 2);
        let close_x = header.right() - 10 - (ctrl_size as i32);
        let expand_x = close_x - ctrl_gap - (ctrl_size as i32);
        let split_x = expand_x - ctrl_gap - (ctrl_size as i32);
        let min_x = split_x - ctrl_gap - (ctrl_size as i32);
        WindowChromeRects {
            header,
            minimize: Rect::new(min_x, ctrl_y, ctrl_size, ctrl_size),
            split: Rect::new(split_x, ctrl_y, ctrl_size, ctrl_size),
            expand: Rect::new(expand_x, ctrl_y, ctrl_size, ctrl_size),
            close: Rect::new(close_x, ctrl_y, ctrl_size, ctrl_size),
        }
    }

    /// This window's latest state, as its `Configure` ring record carries it.
    pub fn configure(&self, dark_theme: bool) -> Configure {
        let (width, height) = self.configured_size();
        Configure {
            serial: self.configure_serial,
            width,
            height,
            scale_pct: self.scale_pct,
            focused: self.focused,
            dark_theme,
            tile: self.tile,
            closed: self.pending_close,
        }
    }

    /// Whether what is shown reflects this window's latest state: its last
    /// `present` was drawn for the latest configure and has been composited.
    /// A window not yet presented is not settled (the screen lacks it); a
    /// minimized one is (it is not on screen).
    pub fn is_settled(&self) -> bool {
        self.tile == Tile::Minimized || (self.drawn_for == self.configure_serial && self.composited)
    }

    /// Build a [`UiEvent::Configure`] record matching this window's latest configure serial and scale.
    fn configure_event(&self, dark_theme: bool) -> UiEvent {
        let (width, height) = self.configured_size();
        UiEvent::Configure {
            width,
            height,
            flags: encode_configure_flags(self.focused, dark_theme, self.tile),
            serial: self.configure_serial as u32,
            scale_pct: self.scale_pct.clamp(100, 400) as u16,
        }
    }
}

/// Shell action triggered by compositor chrome or global keyboard shortcuts,
/// returned to `sessiond` via `poll_shell_action`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellAction {
    pub launch_app: Option<String>,
    pub revoke_grant_id: Option<u64>,
    pub lock_requested: bool,
    pub toggle_theme: bool,
}

impl ShellAction {
    /// Whether no shell action is pending.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.launch_app.is_none() && self.revoke_grant_id.is_none() && !self.lock_requested && !self.toggle_theme
    }

    /// Merge `other` into `self` ONLY when non-conflicting (returns `false` if either
    /// `launch_app` or `revoke_grant_id` would be overwritten so callers queue instead).
    pub fn try_merge(&mut self, other: &ShellAction) -> bool {
        if self.launch_app.is_some() && other.launch_app.is_some() {
            return false;
        }
        if self.revoke_grant_id.is_some() && other.revoke_grant_id.is_some() {
            return false;
        }
        if self.launch_app.is_none() && other.launch_app.is_some() {
            self.launch_app = other.launch_app.clone();
        }
        if self.revoke_grant_id.is_none() && other.revoke_grant_id.is_some() {
            self.revoke_grant_id = other.revoke_grant_id;
        }
        self.lock_requested |= other.lock_requested;
        self.toggle_theme |= other.toggle_theme;
        true
    }

    /// Merge `other` into `self` (latest launch/revoke wins when both are present).
    pub fn merge(&mut self, other: ShellAction) {
        if other.launch_app.is_some() {
            self.launch_app = other.launch_app;
        }
        if other.revoke_grant_id.is_some() {
            self.revoke_grant_id = other.revoke_grant_id;
        }
        self.lock_requested |= other.lock_requested;
        self.toggle_theme |= other.toggle_theme;
    }
}

/// Compositor performance and idle-wakeup counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompositorStats {
    pub frames_rendered: u64,
    pub idle_wakeups: u64,
    pub last_frame_us: u64,
    pub damage_pixels: u64,
}

/// Resolved Command Prism action (built-in catalog or dynamic installed `pkgstore` app).
#[derive(Clone, Debug, PartialEq, Eq)]
enum ResolvedPrismAction {
    Launch(String),
    OpenShield,
    ToggleTheme,
    LockSession,
}

#[derive(Clone, Debug)]
struct ResolvedPrismEntry {
    category: &'static str,
    title: String,
    subtitle: String,
    icon: Icon,
    action: ResolvedPrismAction,
}

/// Internal Command Prism catalog action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrismAction {
    Launch(&'static str),
    OpenShield,
    ToggleTheme,
    LockSession,
}

#[derive(Clone, Copy, Debug)]
struct PrismEntry {
    category: &'static str,
    title: &'static str,
    subtitle: &'static str,
    icon: Icon,
    action: PrismAction,
}

const PRISM_CATALOG: [PrismEntry; 6] = [
    PrismEntry {
        category: "Applications",
        title: "Terminal",
        subtitle: "Capability-scoped local shell",
        icon: Icon::Terminal,
        action: PrismAction::Launch("terminal"),
    },
    PrismEntry {
        category: "Applications",
        title: "Files",
        subtitle: "Encrypted volume browser",
        icon: Icon::Files,
        action: PrismAction::Launch("files"),
    },
    PrismEntry {
        category: "Applications",
        title: "Settings",
        subtitle: "Displays, audio, theme & updates",
        icon: Icon::Settings,
        action: PrismAction::Launch("settings"),
    },
    PrismEntry {
        category: "Capabilities",
        title: "Open Capability Shield",
        subtitle: "Inspect & revoke active grants",
        icon: Icon::Shield,
        action: PrismAction::OpenShield,
    },
    PrismEntry {
        category: "System",
        title: "Switch Theme",
        subtitle: "Toggle Daylight Quartz / Dark Prism",
        icon: Icon::Sun,
        action: PrismAction::ToggleTheme,
    },
    PrismEntry {
        category: "System",
        title: "Lock Session",
        subtitle: "Lock desktop behind Login screen",
        icon: Icon::Lock,
        action: PrismAction::LockSession,
    },
];

/// USB HID keyboard modifier state and US-ASCII translation.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyboardState {
    left_ctrl: bool,
    right_ctrl: bool,
    left_shift: bool,
    right_shift: bool,
    left_alt: bool,
    right_alt: bool,
    left_super: bool,
    right_super: bool,
    caps_lock: bool,
    super_tap_candidate: bool,
    /// Pending dead-key accent waiting for its base character (`'`, `` ` ``, `^`, `~`, `"`).
    pending_dead: Option<u8>,
}

/// Initial hold delay before compositor key repeat starts (400 ms).
pub const KEY_REPEAT_DELAY_NS: u64 = 400_000_000;
/// Interval between repeated key events once repeating (40 ms = 25 Hz).
pub const KEY_REPEAT_INTERVAL_NS: u64 = 40_000_000;

/// Active held non-modifier key awaiting compositor repeat (`None` when idle -> 0 idle wakeups).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeldKey {
    usage: u16,
    window_id: u32,
    next_repeat_ns: u64,
}

const fn is_modifier_usage(usage: u16) -> bool {
    matches!(
        usage,
        hid::KEY_LCTRL
            | hid::KEY_RCTRL
            | hid::KEY_LSHIFT
            | hid::KEY_RSHIFT
            | hid::KEY_LALT
            | hid::KEY_RALT
            | hid::KEY_LSUPER
            | hid::KEY_RSUPER
            | hid::KEY_CAPS_LOCK
    )
}

/// Combine a pending dead accent with a base ASCII character into a composed Unicode scalar.
const fn compose_dead_char(dead: u8, base: char) -> Option<char> {
    match (dead, base) {
        (b'\'', 'a') => Some('á'),
        (b'\'', 'e') => Some('é'),
        (b'\'', 'i') => Some('í'),
        (b'\'', 'o') => Some('ó'),
        (b'\'', 'u') => Some('ú'),
        (b'\'', 'c') => Some('ç'),
        (b'\'', 'A') => Some('Á'),
        (b'\'', 'E') => Some('É'),
        (b'\'', 'I') => Some('Í'),
        (b'\'', 'O') => Some('Ó'),
        (b'\'', 'U') => Some('Ú'),
        (b'\'', 'C') => Some('Ç'),
        (b'`', 'a') => Some('à'),
        (b'`', 'e') => Some('è'),
        (b'`', 'i') => Some('ì'),
        (b'`', 'o') => Some('ò'),
        (b'`', 'u') => Some('ù'),
        (b'^', 'a') => Some('â'),
        (b'^', 'e') => Some('ê'),
        (b'^', 'i') => Some('î'),
        (b'^', 'o') => Some('ô'),
        (b'^', 'u') => Some('û'),
        (b'~', 'a') => Some('ã'),
        (b'~', 'n') => Some('ñ'),
        (b'~', 'o') => Some('õ'),
        (b'~', 'N') => Some('Ñ'),
        (b'"', 'a') => Some('ä'),
        (b'"', 'e') => Some('ë'),
        (b'"', 'i') => Some('ï'),
        (b'"', 'o') => Some('ö'),
        (b'"', 'u') => Some('ü'),
        (b'"', 'U') => Some('Ü'),
        _ => None,
    }
}

impl KeyboardState {
    /// Current modifier bitmask (`MOD_SHIFT | MOD_CTRL | MOD_ALT | MOD_SUPER`).
    #[inline]
    pub const fn mods(&self) -> u8 {
        let mut m = 0u8;
        if self.left_shift || self.right_shift {
            m |= MOD_SHIFT;
        }
        if self.left_ctrl || self.right_ctrl {
            m |= MOD_CTRL;
        }
        if self.left_alt || self.right_alt {
            m |= MOD_ALT;
        }
        if self.left_super || self.right_super {
            m |= MOD_SUPER;
        }
        m
    }

    /// Update modifier state for `(usage, down)`. Returns `true` when a standalone `Super`
    /// key tap just completed on release.
    fn update_modifiers(&mut self, usage: u16, down: bool) -> bool {
        match usage {
            hid::KEY_LCTRL => {
                self.left_ctrl = down;
                if down {
                    self.super_tap_candidate = false;
                }
            }
            hid::KEY_RCTRL => {
                self.right_ctrl = down;
                if down {
                    self.super_tap_candidate = false;
                }
            }
            hid::KEY_LSHIFT => {
                self.left_shift = down;
                if down {
                    self.super_tap_candidate = false;
                }
            }
            hid::KEY_RSHIFT => {
                self.right_shift = down;
                if down {
                    self.super_tap_candidate = false;
                }
            }
            hid::KEY_LALT => {
                self.left_alt = down;
                if down {
                    self.super_tap_candidate = false;
                }
            }
            hid::KEY_RALT => {
                self.right_alt = down;
                if down {
                    self.super_tap_candidate = false;
                }
            }
            hid::KEY_LSUPER => {
                if down && self.mods() == 0 {
                    self.super_tap_candidate = true;
                } else if !down {
                    self.left_super = false;
                    let tapped = self.super_tap_candidate && !self.right_super;
                    self.super_tap_candidate = false;
                    return tapped;
                }
                self.left_super = down;
            }
            hid::KEY_RSUPER => {
                if down && self.mods() == 0 {
                    self.super_tap_candidate = true;
                } else if !down {
                    self.right_super = false;
                    let tapped = self.super_tap_candidate && !self.left_super;
                    self.super_tap_candidate = false;
                    return tapped;
                }
                self.right_super = down;
            }
            hid::KEY_CAPS_LOCK if down => {
                self.caps_lock = !self.caps_lock;
                self.super_tap_candidate = false;
            }
            _ => {
                if down {
                    self.super_tap_candidate = false;
                }
            }
        }
        false
    }

    /// Translate USB HID usage to an ASCII character respecting Shift and Caps Lock.
    pub const fn translate_char(&self, usage: u16) -> Option<char> {
        let shift = self.left_shift || self.right_shift;
        match usage {
            hid::KEY_A..=hid::KEY_Z => {
                let base = b'a' + (usage - hid::KEY_A) as u8;
                let ch = if shift != self.caps_lock { base - 32 } else { base };
                Some(ch as char)
            }
            hid::KEY_1..=hid::KEY_0 => {
                const DIGITS: &[u8; 10] = b"1234567890";
                const SHIFTED: &[u8; 10] = b"!@#$%^&*()";
                let i = (usage - hid::KEY_1) as usize;
                Some((if shift { SHIFTED[i] } else { DIGITS[i] }) as char)
            }
            hid::KEY_SPACE => Some(' '),
            0x2D => Some(if shift { '_' } else { '-' }),
            0x2E => Some(if shift { '+' } else { '=' }),
            0x2F => Some(if shift { '{' } else { '[' }),
            0x30 => Some(if shift { '}' } else { ']' }),
            0x31 => Some(if shift { '|' } else { '\\' }),
            0x33 => Some(if shift { ':' } else { ';' }),
            0x34 => Some(if shift { '"' } else { '\'' }),
            0x35 => Some(if shift { '~' } else { '`' }),
            0x36 => Some(if shift { '<' } else { ',' }),
            0x37 => Some(if shift { '>' } else { '.' }),
            hid::KEY_SLASH => Some(if shift { '?' } else { '/' }),
            _ => None,
        }
    }
}

/// Which top-right window header control is currently hovered or pressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowCtrl {
    Minimize,
    Split,
    Expand,
    Close,
}

/// Active window drag operation including hysteresis, edge-snap preview, and drag-to-unsnap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DragState {
    window_id: u32,
    offset_x: i32,
    offset_y: i32,
    start_px: i32,
    start_py: i32,
    started_tiled: bool,
    moved: bool,
    snap_preview: Option<Tile>,
}

/// Active 8-edge/corner floating window resize operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResizeState {
    window_id: u32,
    edge: ResizeEdge,
    start_px: i32,
    start_py: i32,
    orig_rect: Rect,
}

/// Active Alt+Tab / Super+Tab MRU window switcher session.
#[derive(Clone, Debug)]
struct TabCycleState {
    order: Vec<u32>,
    index: usize,
    mod_mask: u8,
}

/// Active critically damped cubic-out animation state (`None` when settled -> 0 idle wakeups).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AnimationState {
    start_ns: u64,
    end_ns: u64,
    next_frame_ns: u64,
    progress_milli: u32,
}

/// Target binding for a compositor-owned A11y node so `perform_a11y_action` dispatches semantically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A11yTarget {
    DockApp(usize),
    DockExtraApp(usize),
    DockClock,
    DockNetwork,
    DockAudio,
    DockShield,
    RevokeGrant(u64),
    AudioMute,
    AudioSettings,
    ClockTheme,
    NetworkSettings,
    PrismDialog,
    PrismItem(usize),
    Popover,
    Window(u32),
}

/// Pure `#![no_std]` compositor core holding windows, chrome, cached wallpaper,
/// damage trackers, input state, pointer capture, clipboard, popovers, and root A11y tree.
pub struct CompositorCore {
    outputs: Vec<OutputGeometry>,
    damage: Vec<DamageTracker>,
    theme: ThemeKind,
    locked: bool,
    wallpaper: Vec<u32>,
    wallpaper_w: u32,
    wallpaper_h: u32,
    wallpaper_theme: Option<ThemeKind>,
    wallpaper_builds: u64,
    windows: Vec<WindowState>,
    next_surface_id: u32,
    next_cascade: i32,
    // Command Prism state
    prism_open: bool,
    prism_query: String,
    prism_selected: usize,
    last_prism_hits: PrismHits,
    hovered_prism_esc: bool,
    pressed_prism_esc: bool,
    pressed_prism_row: Option<usize>,
    // Interactive Dock Popovers (mutually exclusive with each other and Command Prism)
    active_popover: Option<ActivePopover>,
    last_popover_rect: Rect,
    // Capability Shield popover state
    hovered_revoke: Option<usize>,
    pressed_revoke: Option<u64>,
    cap_scrollbar: ScrollbarState,
    last_popover_hits: PopoverHits,
    // Audio popover state
    audio_slider: SliderState,
    audio_mute_btn: ButtonState,
    audio_settings_btn: ButtonState,
    last_audio_hits: AudioPopoverHits,
    pending_audio_volume: Option<u32>,
    pending_mute_action: u32,
    // Clock popover state
    clock_theme_btn: ButtonState,
    last_clock_hits: ClockPopoverHits,
    uptime_secs: u64,
    // Network popover state
    net_settings_btn: ButtonState,
    last_net_hits: NetworkPopoverHits,
    // Dock & Window chrome interaction state
    hovered_dock: Option<DockHover>,
    pressed_dock: Option<DockHover>,
    hovered_win_ctrl: Option<(u32, WindowCtrl)>,
    pressed_win_ctrl: Option<(u32, WindowCtrl)>,
    hovered_resize_edge: Option<(u32, ResizeEdge)>,
    last_header_click: Option<(u32, u64, i32, i32)>,
    // Pointer capture & hover tracking
    captured_surface: Option<u32>,
    captured_buttons: u8,
    dismiss_swallow_buttons: u8,
    hovered_surface: Option<u32>,
    active_cursor: Cursor,
    // Telemetry, grants, & dynamically discovered pkgstore apps
    telemetry: OwnedTelemetry,
    grants: Vec<OwnedGrant>,
    installed_apps: Vec<OwnedInstalledApp>,
    // Pointer, drag, resize, keyboard, focus-gated clipboard
    cursor_x: i32,
    cursor_y: i32,
    cursor_visible: bool,
    dragging: Option<DragState>,
    resizing: Option<ResizeState>,
    tab_cycle: Option<TabCycleState>,
    keyboard: KeyboardState,
    held_key: Option<HeldKey>,
    clipboard: String,
    // Optional explicit animation state (0 idle wakeups when settled)
    animation: Option<AnimationState>,
    stats: CompositorStats,
    atlas: GlyphAtlas,
    blur_scratch: BlurScratch,
    /// What a repaint puts back around its damage after recomposing out to
    /// the glass halo (see `compose_output_rects`): at most one output.
    ring_scratch: Vec<u32>,
    // Cached A11y tree (rebuilt only on structural state changes)
    a11y: A11yTree,
    a11y_scratch: A11yTree,
    a11y_dirty: bool,
    a11y_targets: Vec<(u32, A11yTarget)>,
    window_a11y_ids: Vec<(u32, u32)>,
    // FIFO shell actions & client UI events
    pending_shell_actions: Vec<ShellAction>,
    outgoing_events: Vec<(u32, UiEvent)>,
    row_scratch: Vec<u32>,
}

impl Default for CompositorCore {
    fn default() -> Self {
        Self::new()
    }
}

impl CompositorCore {
    /// Construct a new compositor core with default `DaylightQuartz` theme and no outputs yet.
    pub fn new() -> Self {
        Self {
            outputs: Vec::new(),
            damage: Vec::new(),
            theme: ThemeKind::DaylightQuartz,
            locked: false,
            wallpaper: Vec::new(),
            wallpaper_w: 0,
            wallpaper_h: 0,
            wallpaper_theme: None,
            wallpaper_builds: 0,
            windows: Vec::new(),
            next_surface_id: 1,
            next_cascade: 0,
            prism_open: false,
            prism_query: String::new(),
            prism_selected: 0,
            last_prism_hits: PrismHits::default(),
            hovered_prism_esc: false,
            pressed_prism_esc: false,
            pressed_prism_row: None,
            active_popover: None,
            last_popover_rect: Rect::EMPTY,
            hovered_revoke: None,
            pressed_revoke: None,
            cap_scrollbar: ScrollbarState::new(0, 0),
            last_popover_hits: PopoverHits::default(),
            audio_slider: SliderState::new(0, 100, 65),
            audio_mute_btn: ButtonState::new(),
            audio_settings_btn: ButtonState::new(),
            last_audio_hits: AudioPopoverHits::default(),
            pending_audio_volume: None,
            pending_mute_action: 0,
            clock_theme_btn: ButtonState::new(),
            last_clock_hits: ClockPopoverHits::default(),
            uptime_secs: 0,
            net_settings_btn: ButtonState::new(),
            last_net_hits: NetworkPopoverHits::default(),
            hovered_dock: None,
            pressed_dock: None,
            hovered_win_ctrl: None,
            pressed_win_ctrl: None,
            hovered_resize_edge: None,
            last_header_click: None,
            captured_surface: None,
            captured_buttons: 0,
            dismiss_swallow_buttons: 0,
            hovered_surface: None,
            active_cursor: Cursor::Default,
            telemetry: OwnedTelemetry::default(),
            grants: Vec::new(),
            installed_apps: Vec::new(),
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: false,
            dragging: None,
            resizing: None,
            tab_cycle: None,
            keyboard: KeyboardState::default(),
            held_key: None,
            clipboard: String::new(),
            animation: None,
            stats: CompositorStats::default(),
            atlas: GlyphAtlas::new(),
            blur_scratch: BlurScratch::new(),
            ring_scratch: Vec::new(),
            a11y: A11yTree::new(),
            a11y_scratch: A11yTree::new(),
            a11y_dirty: true,
            a11y_targets: Vec::new(),
            window_a11y_ids: Vec::new(),
            pending_shell_actions: Vec::new(),
            outgoing_events: Vec::new(),
            row_scratch: Vec::new(),
        }
    }

    /// Replace active display outputs (clamped to [`MAX_OUTPUTS`]) and mark all outputs dirty.
    pub fn set_outputs(&mut self, mut outputs: Vec<OutputGeometry>) {
        if outputs.len() > MAX_OUTPUTS {
            outputs.truncate(MAX_OUTPUTS);
        }
        if !outputs.is_empty() && !outputs.iter().any(|o| o.primary) {
            outputs[0].primary = true;
        }
        for o in &mut outputs {
            o.scale_pct = o.effective_scale_pct();
        }
        self.damage.clear();
        for o in &outputs {
            let mut dt = DamageTracker::new(o.width, o.height);
            dt.mark_full();
            self.damage.push(dt);
        }
        self.outputs = outputs;
        self.a11y_dirty = true;
        if let Some(p) = self.primary_output() {
            if !self.cursor_visible {
                self.cursor_x = p.x + (p.width as i32) / 2;
                self.cursor_y = p.y + (p.height as i32) / 2;
            } else {
                let (dx, dy) = self.clamp_to_desktop(self.cursor_x, self.cursor_y);
                self.cursor_x = dx;
                self.cursor_y = dy;
            }
        }
        self.sync_window_scales();
    }

    /// Update the HiDPI scale percentage (`100..=400`) for output `output_id` and
    /// configure every window currently on that output with the new scale and serial.
    pub fn set_output_scale(&mut self, output_id: u32, scale_pct: u32) -> bool {
        let clamped = scale_pct.clamp(100, 400);
        let Some(out) = self.outputs.iter_mut().find(|o| o.id == output_id) else {
            return false;
        };
        if out.scale_pct == clamped {
            return true;
        }
        out.scale_pct = clamped;
        self.sync_window_scales();
        for dt in &mut self.damage {
            dt.mark_full();
        }
        true
    }

    /// Effective HiDPI scale percentage for the output containing `rect`'s center.
    fn scale_for_rect(&self, rect: Rect) -> u32 {
        let cx = rect.x + (rect.w as i32) / 2;
        let cy = rect.y + (rect.h as i32) / 2;
        self.outputs
            .iter()
            .find(|o| o.desktop_rect().contains(cx, cy))
            .or_else(|| self.outputs.iter().find(|o| o.primary))
            .or_else(|| self.outputs.first())
            .map_or(100, |o| o.effective_scale_pct())
    }

    /// Re-evaluate every window's output scale and push `UiEvent::Configure` when changed.
    fn sync_window_scales(&mut self) {
        let dark = self.theme.is_dark();
        let mut updates = Vec::new();
        for i in 0..self.windows.len() {
            let scale = self.scale_for_rect(self.windows[i].rect);
            if self.windows[i].scale_pct != scale {
                self.windows[i].scale_pct = scale;
                self.windows[i].reconfigure();
                updates.push((self.windows[i].id, self.windows[i].configure_event(dark)));
            }
        }
        for (wid, ev) in updates {
            self.push_surface_event(wid, ev);
        }
    }

    /// Active display outputs.
    #[inline]
    pub fn outputs(&self) -> &[OutputGeometry] {
        &self.outputs
    }

    /// Primary output (first with `primary == true`, else index 0).
    pub fn primary_output(&self) -> Option<OutputGeometry> {
        self.outputs.iter().copied().find(|o| o.primary).or_else(|| self.outputs.first().copied())
    }

    /// Bounding rectangle of the virtual desktop across all outputs.
    pub fn desktop_bounds(&self) -> Rect {
        let mut r = Rect::EMPTY;
        for o in &self.outputs {
            r = r.union(o.desktop_rect());
        }
        r
    }

    /// Usable tiling work area for a specific output (reserves bottom dock band on primary only).
    fn work_area_for_output(o: OutputGeometry) -> Rect {
        if o.primary {
            Rect::new(o.x, o.y, o.width, o.height.saturating_sub(DOCK_RESERVE_H).max(120.min(o.height.max(1))))
        } else {
            o.desktop_rect()
        }
    }

    /// Usable tiling work area on the primary output (excludes the bottom Telemetry Rail reserve).
    pub fn work_area(&self) -> Rect {
        match self.primary_output() {
            Some(p) => Self::work_area_for_output(p),
            None => Rect::new(0, 0, 1280, 720u32.saturating_sub(DOCK_RESERVE_H)),
        }
    }

    /// Usable work area for the output containing `(px, py)` (falling back to primary output).
    pub fn work_area_for_point(&self, px: i32, py: i32) -> Rect {
        if let Some(o) = self.outputs.iter().copied().find(|o| o.desktop_rect().contains(px, py)) {
            Self::work_area_for_output(o)
        } else {
            self.work_area()
        }
    }

    /// Usable work area for the output containing the center of `rect`.
    pub fn work_area_for_rect(&self, rect: Rect) -> Rect {
        let cx = rect.x.saturating_add((rect.w / 2) as i32);
        let cy = rect.y.saturating_add((rect.h / 2) as i32);
        self.work_area_for_point(cx, cy)
    }

    fn output_rect_at(&self, px: i32, py: i32) -> Rect {
        if let Some(o) = self.outputs.iter().copied().find(|o| o.desktop_rect().contains(px, py)) {
            o.desktop_rect()
        } else {
            self.desktop_bounds()
        }
    }

    /// Current visual theme (`DaylightQuartz` or `DarkPrism`).
    #[inline]
    pub const fn theme_kind(&self) -> ThemeKind {
        self.theme
    }

    /// Switch the live visual theme, invalidate the cached wallpaper, mark all outputs dirty,
    /// and send every open surface a new `Configure` carrying it.
    pub fn set_theme(&mut self, kind: ThemeKind) {
        if self.theme == kind {
            return;
        }
        self.theme = kind;
        self.wallpaper_theme = None;
        self.a11y_dirty = true;
        self.mark_all_outputs_dirty();
        let dark = kind.is_dark();
        for i in 0..self.windows.len() {
            self.windows[i].reconfigure();
            let (wid, ev) = (self.windows[i].id, self.windows[i].configure_event(dark));
            self.push_surface_event(wid, ev);
        }
    }

    /// Toggle between `DaylightQuartz` and `DarkPrism`.
    pub fn toggle_theme(&mut self) {
        self.set_theme(self.theme.toggled());
    }

    /// Update monotonic uptime seconds displayed in the Clock popover.
    #[inline]
    pub fn set_uptime_secs(&mut self, secs: u64) {
        if secs != self.uptime_secs {
            self.uptime_secs = secs;
            if self.active_popover == Some(ActivePopover::Clock) {
                self.damage_active_popover();
            }
        }
    }

    /// Whether the session is currently locked (hides all non-Login user windows).
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Set lock state; locking dismisses overlays/drag/resize/capture, hides user windows,
    /// and focuses Login surface.
    pub fn set_locked(&mut self, locked: bool) {
        if self.locked == locked {
            return;
        }
        self.locked = locked;
        self.held_key = None;
        self.keyboard.pending_dead = None;
        self.dragging = None;
        self.resizing = None;
        self.tab_cycle = None;
        self.captured_surface = None;
        self.captured_buttons = 0;
        self.dismiss_swallow_buttons = 0;
        self.set_hovered_surface(None);
        self.hovered_dock = None;
        self.pressed_dock = None;
        self.hovered_win_ctrl = None;
        self.pressed_win_ctrl = None;
        self.hovered_resize_edge = None;
        self.last_header_click = None;
        self.a11y_dirty = true;
        if locked {
            self.prism_open = false;
            self.prism_query.clear();
            self.prism_selected = 0;
            self.pressed_prism_esc = false;
            self.pressed_prism_row = None;
            self.active_popover = None;
            self.hovered_revoke = None;
            self.pressed_revoke = None;
            self.audio_slider.dragging = false;
            self.cap_scrollbar.dragging = false;
            let login_id = self.windows.iter().rev().find(|w| w.visible && w.role == SurfaceRole::Login).map(|w| w.id);
            self.apply_focus(login_id);
        } else {
            let top_id =
                self.windows.iter().rev().find(|w| w.visible && w.tile != Tile::Minimized && w.role != SurfaceRole::Login).map(|w| w.id);
            self.apply_focus(top_id);
        }
        self.mark_all_outputs_dirty();
    }

    /// Replace the dynamic list of installed `pkgstore` GUI applications shown
    /// in Command Prism and the bottom Telemetry Rail Dock (bounded to
    /// [`MAX_INSTALLED_APPS`], ignoring empty, reserved, or duplicate IDs).
    pub fn set_installed_apps(&mut self, apps: Vec<OwnedInstalledApp>) {
        let mut clean: Vec<OwnedInstalledApp> = Vec::new();
        for app in apps {
            if clean.len() >= MAX_INSTALLED_APPS {
                break;
            }
            let id = app.app_id.trim();
            let name = app.name.trim();
            if id.is_empty()
                || id.len() > 32
                || name.is_empty()
                || dock_slot_for_app(id).is_some()
                || !id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                continue;
            }
            if clean.iter().any(|existing| existing.app_id.eq_ignore_ascii_case(id)) {
                continue;
            }
            let clean_name: String = name.chars().filter(|&c| (0x20..=0x7E).contains(&(c as u32))).take(48).collect();
            if clean_name.is_empty() {
                continue;
            }
            let clean_ver: String = app.version.trim().chars().filter(|c| c.is_ascii_graphic()).take(16).collect();
            clean.push(OwnedInstalledApp { app_id: String::from(id), name: clean_name, version: clean_ver });
        }
        if self.installed_apps == clean {
            return;
        }
        let old_dock = self.dock_damage_rect();
        self.installed_apps = clean;
        self.a11y_dirty = true;
        if let Some(r) = old_dock {
            self.mark_desktop_damage(r);
        }
        if let Some(r) = self.dock_damage_rect() {
            self.mark_desktop_damage(r);
        }
        if self.prism_open {
            let dmg = self.prism_damage_rect();
            self.mark_desktop_damage(dmg);
        }
    }

    /// Currently registered dynamic `pkgstore` GUI applications.
    pub fn installed_apps(&self) -> &[OwnedInstalledApp] {
        &self.installed_apps
    }

    /// Update bottom Telemetry Rail values and Capability Shield grant entries.
    pub fn set_telemetry(&mut self, telemetry: OwnedTelemetry, grants: Vec<OwnedGrant>) {
        self.telemetry = telemetry;
        self.grants = grants;
        if !self.audio_slider.dragging {
            self.audio_slider.set_value(self.telemetry.audio_pct.min(100));
        }
        self.a11y_dirty = true;
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        if self.active_popover.is_some() {
            self.damage_active_popover();
        }
    }

    /// Read current live telemetry.
    #[inline]
    pub fn telemetry(&self) -> &OwnedTelemetry {
        &self.telemetry
    }

    /// Read active grants displayed in the Capability Shield popover.
    #[inline]
    pub fn grants(&self) -> &[OwnedGrant] {
        &self.grants
    }

    /// Read current z-ordered windows (back-to-front, layered by [`SurfaceRole`]).
    #[inline]
    pub fn windows(&self) -> &[WindowState] {
        &self.windows
    }

    /// Look up a window by ID.
    pub fn window(&self, id: u32) -> Option<&WindowState> {
        self.windows.iter().find(|w| w.id == id)
    }

    /// Currently focused window ID, if any.
    pub fn focused_window_id(&self) -> Option<u32> {
        self.windows.iter().find(|w| w.focused).map(|w| w.id)
    }

    /// Whether the Command Prism overlay is open.
    #[inline]
    pub const fn is_prism_open(&self) -> bool {
        self.prism_open
    }

    /// Current Command Prism search query string.
    #[inline]
    pub fn prism_query(&self) -> &str {
        &self.prism_query
    }

    /// Currently open Dock popover, if any.
    #[inline]
    pub const fn active_popover(&self) -> Option<ActivePopover> {
        self.active_popover
    }

    /// Whether the Capability Shield popover is open.
    #[inline]
    pub const fn is_cap_popover_open(&self) -> bool {
        matches!(self.active_popover, Some(ActivePopover::CapShield))
    }

    /// Current pointer coordinates in virtual desktop space and visibility flag.
    #[inline]
    pub const fn cursor(&self) -> (i32, i32, bool) {
        (self.cursor_x, self.cursor_y, self.cursor_visible)
    }

    /// Effective pointer cursor shape considering resize edges, drags, chrome hover,
    /// captured surface, and hovered client surface.
    pub fn effective_cursor(&self) -> Cursor {
        if let Some(rs) = self.resizing {
            return rs.edge.cursor();
        }
        if let Some(drag) = self.dragging
            && drag.moved
        {
            return Cursor::Grabbing;
        }
        if self.audio_slider.dragging || self.cap_scrollbar.dragging {
            return Cursor::Grabbing;
        }
        if let Some((_, edge)) = self.hovered_resize_edge {
            return edge.cursor();
        }
        if !self.locked {
            if self.prism_open {
                let over_row = self.last_prism_hits.rows.iter().any(|r| r.contains(self.cursor_x, self.cursor_y));
                if self.hovered_prism_esc || over_row {
                    return Cursor::Pointer;
                }
                return Cursor::Default;
            }
            if let Some(pop) = self.active_popover {
                let over_btn = match pop {
                    ActivePopover::Audio => self.audio_mute_btn.hovered || self.audio_settings_btn.hovered || self.audio_slider.hovered,
                    ActivePopover::Clock => self.clock_theme_btn.hovered,
                    ActivePopover::Network => self.net_settings_btn.hovered,
                    ActivePopover::CapShield => self.hovered_revoke.is_some() || self.cap_scrollbar.hovered,
                };
                return if over_btn { Cursor::Pointer } else { Cursor::Default };
            }
            if self.hovered_dock.is_some() || self.pressed_dock.is_some() {
                return Cursor::Pointer;
            }
            if self.hovered_win_ctrl.is_some() || self.pressed_win_ctrl.is_some() {
                return Cursor::Pointer;
            }
        }
        if let Some(wid) = self.captured_surface
            && let Some(w) = self.window(wid)
        {
            return w.requested_cursor;
        }
        if let Some(wid) = self.hovered_surface
            && let Some(w) = self.window(wid)
        {
            return w.requested_cursor;
        }
        Cursor::Default
    }

    /// Update the pointer cursor shape requested by client surface `id`.
    pub fn set_surface_cursor(&mut self, id: u32, cursor: Cursor, hw_cursor: bool) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        if win.requested_cursor == cursor {
            return true;
        }
        let old_rect = cursor_damage_rect(self.cursor_x, self.cursor_y, self.active_cursor);
        win.requested_cursor = cursor;
        self.sync_cursor_shape(hw_cursor, old_rect, false);
        true
    }

    /// Focus-gated clipboard write (`Surface::clipboard_set @10`): ONLY succeeds while
    /// `surface_id` holds input focus (`Error::Denied` otherwise). Text over
    /// [`MAX_CLIPBOARD_BYTES`] is refused whole (`Error::InvalidSize`), never cut.
    pub fn clipboard_set(&mut self, surface_id: u32, text: &str) -> Result<(), SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err(SurfaceError::InvalidSize);
        }
        self.clipboard.clear();
        self.clipboard.push_str(text);
        Ok(())
    }

    /// Focus-gated clipboard read (`Surface::clipboard_get @11`): ONLY succeeds while
    /// `surface_id` holds input focus (`Error::Denied` otherwise).
    pub fn clipboard_get(&self, surface_id: u32) -> Result<&str, SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        Ok(&self.clipboard)
    }

    /// Poll pending audio control changes from the Audio popover (`volume_pct` `0..=100` or
    /// `0xFFFF_FFFF` when unchanged; `mute_action`: `0` unchanged, `1` unmute, `2` mute).
    pub fn take_audio_action(&mut self) -> (u32, u32) {
        let vol = self.pending_audio_volume.take().unwrap_or(0xFFFF_FFFF);
        let mute = core::mem::replace(&mut self.pending_mute_action, 0);
        (vol, mute)
    }

    /// Whether an audio popover change is waiting to be polled by `sessiond`.
    #[inline]
    pub const fn has_pending_audio_action(&self) -> bool {
        self.pending_audio_volume.is_some() || self.pending_mute_action != 0
    }

    /// Current compositor stats.
    #[inline]
    pub const fn stats(&self) -> CompositorStats {
        self.stats
    }

    /// Record frame composition duration in microseconds.
    #[inline]
    pub fn record_frame_us(&mut self, us: u64) {
        self.stats.last_frame_us = us;
    }

    /// Record an idle wakeup (should remain `0` when settled).
    #[inline]
    pub fn record_idle_wakeup(&mut self) {
        self.stats.idle_wakeups = self.stats.idle_wakeups.saturating_add(1);
    }

    /// Number of times the static wallpaper buffer was built (only on resize or theme switch).
    #[inline]
    pub const fn wallpaper_builds(&self) -> u64 {
        self.wallpaper_builds
    }

    /// Next animation timer deadline (`None` when settled -> strictly `0` idle wakeups).
    #[inline]
    pub fn animation_deadline(&self) -> Option<u64> {
        self.animation.map(|a| a.next_frame_ns)
    }

    /// Earliest active compositor timer deadline across animations and held-key repeat.
    /// Strictly `None` when idle -> `0` idle wakeups.
    #[inline]
    pub fn next_deadline(&self) -> Option<u64> {
        match (self.animation.map(|a| a.next_frame_ns), self.held_key.map(|k| k.next_repeat_ns)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Emit repeated key events if a held key's repeat deadline has arrived at `now_ns`.
    pub fn tick_key_repeat(&mut self, now_ns: u64) -> bool {
        let Some(mut held) = self.held_key else {
            return false;
        };
        if now_ns < held.next_repeat_ns {
            return false;
        }
        let valid_target = self.windows.iter().any(|w| {
            w.id == held.window_id && w.focused && w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login)
        });
        if !valid_target {
            self.held_key = None;
            return false;
        }
        let mods = self.keyboard.mods();
        let ch = if (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == 0 {
            self.keyboard.translate_char(held.usage).map_or(0, |c| c as u32)
        } else {
            0
        };
        self.push_surface_event(held.window_id, UiEvent::Key { usage: held.usage, pressed: true, repeat: true, mods, ch });
        held.next_repeat_ns = now_ns.saturating_add(KEY_REPEAT_INTERVAL_NS);
        self.held_key = Some(held);
        true
    }

    /// Current eased animation progress in `[0.0, 1.0]` (`1.0` when settled).
    pub fn animation_progress(&self) -> f32 {
        match self.animation {
            Some(a) => (a.progress_milli as f32) / 1000.0,
            None => 1.0,
        }
    }

    /// Start an explicit 140 ms critically damped cubic-out animation at `now_ns`.
    pub fn start_animation(&mut self, now_ns: u64) {
        let end_ns = now_ns.saturating_add(ANIMATION_DURATION_NS);
        let next_frame_ns = now_ns.saturating_add(FRAME_INTERVAL_NS).min(end_ns);
        self.animation = Some(AnimationState { start_ns: now_ns, end_ns, next_frame_ns, progress_milli: 0 });
    }

    /// Advance active animation at monotonic `now_ns`. Returns `true` if a frame should render.
    /// Clears the animation (so `animation_deadline() == None`) once `now_ns >= end_ns`.
    pub fn tick_animation(&mut self, now_ns: u64) -> bool {
        let Some(mut anim) = self.animation else {
            return false;
        };
        if now_ns >= anim.end_ns {
            self.animation = None;
            return true;
        }
        let elapsed = now_ns.saturating_sub(anim.start_ns) as f32;
        let dur = anim.end_ns.saturating_sub(anim.start_ns).max(1) as f32;
        let t = (elapsed / dur).clamp(0.0, 1.0);
        let inv = 1.0 - t;
        let eased = 1.0 - inv * inv * inv;
        anim.progress_milli = (eased * 1000.0 + 0.5) as u32;
        anim.next_frame_ns = now_ns.saturating_add(FRAME_INTERVAL_NS).min(anim.end_ns);
        self.animation = Some(anim);
        true
    }

    /// Read the most recently built root accessibility tree.
    #[inline]
    pub fn a11y_tree(&self) -> &A11yTree {
        &self.a11y
    }

    /// Map from `surface_id` to its `Role::Window` node ID in [`Self::a11y_tree`].
    #[inline]
    pub fn window_a11y_ids(&self) -> &[(u32, u32)] {
        &self.window_a11y_ids
    }

    /// Whether any output currently has pending damage.
    pub fn any_dirty(&self) -> bool {
        self.damage.iter().any(DamageTracker::is_dirty)
    }

    /// Whether a specific output has pending damage.
    pub fn output_dirty(&self, output_idx: usize) -> bool {
        self.damage.get(output_idx).is_some_and(DamageTracker::is_dirty)
    }

    /// Mark all outputs completely dirty.
    pub fn mark_all_outputs_dirty(&mut self) {
        for dt in &mut self.damage {
            dt.mark_full();
        }
    }

    /// Mark a rectangle in virtual desktop coordinates dirty across every intersecting output.
    pub fn mark_desktop_damage(&mut self, desktop_rect: Rect) {
        if desktop_rect.is_empty() {
            return;
        }
        for (i, out) in self.outputs.iter().enumerate() {
            let local = Rect::new(desktop_rect.x - out.x, desktop_rect.y - out.y, desktop_rect.w, desktop_rect.h);
            if let Some(dt) = self.damage.get_mut(i) {
                dt.add(local);
            }
        }
    }

    /// Queue a [`ShellAction`] in FIFO order without overwriting earlier launches or revocations.
    fn queue_shell_action(&mut self, act: ShellAction) {
        if act.is_empty() {
            return;
        }
        if let Some(last) = self.pending_shell_actions.last_mut()
            && last.try_merge(&act)
        {
            return;
        }
        if self.pending_shell_actions.len() < MAX_PENDING_SHELL_ACTIONS {
            self.pending_shell_actions.push(act);
        }
    }

    /// Take and remove the next pending [`ShellAction`] in FIFO order (for `poll_shell_action`).
    pub fn take_shell_action(&mut self) -> ShellAction {
        if self.pending_shell_actions.is_empty() { ShellAction::default() } else { self.pending_shell_actions.remove(0) }
    }

    /// Whether a non-empty [`ShellAction`] or audio popover action is currently queued.
    #[inline]
    pub fn has_pending_shell_action(&self) -> bool {
        !self.pending_shell_actions.is_empty() || self.has_pending_audio_action()
    }

    /// Push a [`UiEvent`] to `sid`, coalescing consecutive `PointerMove` or `Configure` records
    /// for the same surface so bursts never flood the client's 128-slot ring.
    fn push_surface_event(&mut self, sid: u32, ev: UiEvent) {
        match ev {
            UiEvent::PointerMove { .. } => {
                if let Some((last_sid, last_ev)) = self.outgoing_events.iter_mut().rev().find(|(id, _)| *id == sid)
                    && *last_sid == sid
                    && matches!(last_ev, UiEvent::PointerMove { .. })
                {
                    *last_ev = ev;
                    return;
                }
            }
            UiEvent::Configure { .. } => {
                if let Some((last_sid, last_ev)) = self.outgoing_events.iter_mut().rev().find(|(id, _)| *id == sid)
                    && *last_sid == sid
                    && matches!(last_ev, UiEvent::Configure { .. })
                {
                    *last_ev = ev;
                    return;
                }
            }
            _ => {}
        }
        self.outgoing_events.push((sid, ev));
    }

    /// Drain queued per-surface [`UiEvent`]s to deliver over client event rings.
    pub fn drain_surface_events(&mut self) -> Vec<(u32, UiEvent)> {
        core::mem::take(&mut self.outgoing_events)
    }

    /// Insert `win` at the top of its [`SurfaceRole`] z-layer (keeping `Dialog` and `Overlay`
    /// strictly above `Normal`, and `Login` topmost).
    fn insert_window_in_layer(&mut self, win: WindowState) {
        let layer = role_layer(win.role);
        let pos = self.windows.iter().position(|w| role_layer(w.role) > layer).unwrap_or(self.windows.len());
        self.windows.insert(pos, win);
    }

    /// Allocate and register a new window surface; returns its assigned `surface_id`.
    /// Does NOT steal keyboard focus until the surface's first `commit`.
    pub fn create_surface(&mut self, title: &str, app_id: &str, role: SurfaceRole, width: u32, height: u32) -> Option<u32> {
        self.create_surface_with_min(title, app_id, role, width, height, (0, 0))
    }

    /// [`Self::create_surface`] for a client that lays out no smaller than `min`
    /// (`create_surface` `min_width`, `min_height`; `0` for none): a floating
    /// window starts, and is resized, no smaller (within the work area).
    pub fn create_surface_with_min(
        &mut self,
        title: &str,
        app_id: &str,
        role: SurfaceRole,
        width: u32,
        height: u32,
        min: (u32, u32),
    ) -> Option<u32> {
        if self.windows.len() >= MAX_SURFACES {
            return None;
        }
        let id = self.next_surface_id;
        self.next_surface_id = self.next_surface_id.wrapping_add(1).max(1);

        let work = self.work_area();
        let (rect, tile) = match role {
            SurfaceRole::Login => {
                let full = self.primary_output().map_or(work, OutputGeometry::desktop_rect);
                (full, Tile::Maximized)
            }
            _ => {
                let min_w = min.0.clamp(MIN_WIN_W, MAX_SURFACE_DIM).min(work.w.max(1));
                let min_h = min.1.clamp(MIN_WIN_H, MAX_SURFACE_DIM).min(work.h.max(1));
                let w = width.clamp(min_w, work.w.max(min_w));
                let h = height.clamp(min_h, work.h.max(min_h));
                let step = (self.next_cascade % 6) * 28;
                self.next_cascade = self.next_cascade.wrapping_add(1);
                let x = work.x + 48 + step;
                let y = work.y + 40 + step;
                let clamped_x = x.min(work.right() - (w as i32)).max(work.x);
                let clamped_y = y.min(work.bottom() - (h as i32)).max(work.y);
                (Rect::new(clamped_x, clamped_y, w, h), Tile::Floating)
            }
        };

        let scale_pct = self.scale_for_rect(rect);
        let mut win = WindowState {
            id,
            title: String::from(title),
            app_id: String::from(app_id),
            role,
            tile,
            restore_tile: tile,
            rect,
            restore_rect: rect,
            width: 0,
            height: 0,
            stride: 0,
            glass_regions: Vec::new(),
            requested_cursor: Cursor::Default,
            focused: false,
            visible: false,
            configure_serial: 1,
            acked_configure_serial: 0,
            configured: [(0, 0, 0); CONFIGURE_HISTORY],
            acked_size: None,
            min_size: (min.0.min(MAX_SURFACE_DIM), min.1.min(MAX_SURFACE_DIM)),
            drawn_for: 0,
            composited: false,
            scale_pct,
            pending_close: false,
        };
        win.record_configure();
        // Its client learns its first state the way it learns every later
        // one: a `Configure` in its ring, there before `create_window` returns.
        let first = win.configure_event(self.theme.is_dark());
        self.insert_window_in_layer(win);
        self.push_surface_event(id, first);
        self.tab_cycle = None;
        self.a11y_dirty = true;
        Some(id)
    }

    /// Damage rectangle for a window including its architectural drop shadow (floating only).
    fn window_damage_rect(win: &WindowState) -> Rect {
        if win.role != SurfaceRole::Login && win.tile == Tile::Floating { win.rect.inset(-WINDOW_SHADOW_PAD) } else { win.rect }
    }

    /// Damage rectangle covering the bottom Telemetry Rail plus any floating hover tooltip pill.
    fn dock_damage_rect(&self) -> Option<Rect> {
        let p = self.primary_output()?;
        let total_h = (DOCK_RESERVE_H + DOCK_TOOLTIP_PAD).min(p.height);
        Some(Rect::new(p.x, p.y + (p.height as i32) - (total_h as i32), p.width, total_h))
    }

    /// Damage rectangle covering the Command Prism card + ambient elevation shadow.
    fn prism_damage_rect(&self) -> Rect {
        let mut r = if !self.last_prism_hits.card.is_empty() { self.last_prism_hits.card.inset(-24) } else { Rect::EMPTY };
        if let Some(p) = self.primary_output() {
            let card_w = 560u32.min(p.width.saturating_sub(32));
            let max_h = 460u32.min(p.height.saturating_sub(96));
            let card_x = p.x + ((p.width as i32) - (card_w as i32)) / 2;
            let card_y = p.y + ((p.height as i32) / 5).min(((p.height as i32) - (max_h as i32) - 80).max(16));
            let est = Rect::new(card_x, card_y, card_w, max_h).inset(-24);
            r = r.union(est);
        }
        r
    }

    /// Output-local areas where this frame draws glass on `out`: window glass
    /// regions (with the corner the glass is extended under), the snap
    /// preview, and the shell's Dock strip, popover and Command Prism.
    /// In compositing order, bottom first: the glass helpers rely on it.
    fn glass_areas(&self, out: &OutputGeometry, snap: Option<(u32, Rect)>, dock_local: Rect) -> Vec<Rect> {
        let mut areas = Vec::new();
        for win in &self.windows {
            if !win.visible || win.tile == Tile::Minimized || (self.locked && win.role != SurfaceRole::Login) {
                continue;
            }
            if let Some((_, r)) = snap.filter(|(id, _)| *id == win.id) {
                areas.push(r);
            }
            let local = Rect::new(win.rect.x.saturating_sub(out.x), win.rect.y.saturating_sub(out.y), win.rect.w, win.rect.h);
            for gr in &win.glass_regions {
                let g =
                    Rect::new(local.x.saturating_add(gr.x), local.y.saturating_add(gr.y), gr.w, gr.h.saturating_add(WINDOW_CORNER_RADIUS));
                let g = g.intersect(local);
                if !g.is_empty() {
                    areas.push(g);
                }
            }
        }
        if !dock_local.is_empty() {
            areas.push(dock_local);
        }
        let to_local = |r: Rect| Rect::new(r.x.saturating_sub(out.x), r.y.saturating_sub(out.y), r.w, r.h);
        if out.primary && !self.locked {
            if self.active_popover.is_some() {
                areas.push(to_local(self.active_popover_rect()));
            }
            if self.prism_open {
                areas.push(to_local(self.prism_damage_rect()));
            }
        }
        areas.retain(|r| !r.is_empty());
        areas
    }

    /// Damage the active (or just-closed) popover.
    fn damage_active_popover(&mut self) {
        let r = self.active_popover_rect();
        self.mark_desktop_damage(r);
    }

    /// Rectangle covering the active (or just-closed) popover + ambient elevation shadow.
    fn active_popover_rect(&self) -> Rect {
        let mut r = if !self.last_popover_rect.is_empty() { self.last_popover_rect.inset(-24) } else { Rect::EMPTY };
        if let Some(p) = self.primary_output()
            && let Some(pop) = self.active_popover
        {
            let (w, h) = match pop {
                ActivePopover::CapShield => (344u32.min(p.width.saturating_sub(32)), 330u32.min(p.height)),
                ActivePopover::Audio => (276u32.min(p.width.saturating_sub(32)), 136),
                ActivePopover::Clock => (248u32.min(p.width.saturating_sub(32)), 152),
                ActivePopover::Network => (256u32.min(p.width.saturating_sub(32)), 128),
            };
            if let Some(dl) = self.primary_dock_layout() {
                let anchor_x = match pop {
                    ActivePopover::CapShield => dl.shield.x,
                    ActivePopover::Audio => dl.audio.x + (dl.audio.w as i32) / 2,
                    ActivePopover::Clock => dl.clock.x + (dl.clock.w as i32) / 2,
                    ActivePopover::Network => dl.network.x + (dl.network.w as i32) / 2,
                };
                let max_x = p.x + (p.width as i32) - (w as i32) - 16;
                let pop_x = if pop == ActivePopover::CapShield {
                    (anchor_x - (w as i32) + 32).clamp(p.x + 16, max_x.max(p.x + 16))
                } else {
                    (anchor_x - (w as i32) / 2).clamp(p.x + 16, max_x.max(p.x + 16))
                };
                let pop_y = (dl.dock.y - 8 - (h as i32)).max(p.y + 16);
                r = r.union(Rect::new(pop_x, pop_y, w, h).inset(-24));
            }
        }
        r
    }

    /// Target tile geometry for an active edge-snap preview on the output containing `(px, py)`.
    fn snap_preview_rect_at(&self, tile: Tile, px: i32, py: i32) -> Rect {
        let work = self.work_area_for_point(px, py);
        let target = match tile {
            Tile::Left => Rect::new(work.x, work.y, work.w / 2, work.h),
            Tile::Right => {
                let half = work.w / 2;
                Rect::new(work.x + (half as i32), work.y, work.w - half, work.h)
            }
            Tile::Maximized => work,
            _ => Rect::EMPTY,
        };
        target.inset(8)
    }

    /// Hit-test which Telemetry Rail item (if any) contains `(px, py)`.
    fn dock_item_at(&self, px: i32, py: i32) -> Option<DockHover> {
        let dl = self.primary_dock_layout()?;
        if !dl.dock.contains(px, py) {
            return None;
        }
        for (i, r) in dl.apps.iter().enumerate() {
            if r.contains(px, py) {
                return Some(DockHover::App(i));
            }
        }
        for (i, rect) in dl.extra_apps.iter().enumerate().take(dl.extra_count) {
            if !rect.is_empty() && rect.contains(px, py) {
                return Some(DockHover::ExtraApp(i));
            }
        }
        if dl.clock.contains(px, py) {
            return Some(DockHover::Clock);
        }
        if dl.network.contains(px, py) {
            return Some(DockHover::Network);
        }
        if dl.audio.contains(px, py) {
            return Some(DockHover::Audio);
        }
        if dl.shield.contains(px, py) {
            return Some(DockHover::Shield);
        }
        None
    }

    /// Hit-test which window header control (if any) contains `(px, py)` on the topmost window.
    fn win_ctrl_at(&self, px: i32, py: i32) -> Option<(u32, WindowCtrl)> {
        if self.locked || self.prism_open || self.active_popover.is_some() {
            return None;
        }
        if self.primary_dock_layout().is_some_and(|dl| dl.dock.contains(px, py)) {
            return None;
        }
        let win = self.window_at(px, py)?;
        if win.role == SurfaceRole::Login {
            return None;
        }
        let chrome = win.chrome_rects();
        if !chrome.header.contains(px, py) {
            return None;
        }
        if chrome.close.contains(px, py) {
            Some((win.id, WindowCtrl::Close))
        } else if chrome.expand.contains(px, py) {
            Some((win.id, WindowCtrl::Expand))
        } else if chrome.split.contains(px, py) {
            Some((win.id, WindowCtrl::Split))
        } else if chrome.minimize.contains(px, py) {
            Some((win.id, WindowCtrl::Minimize))
        } else {
            None
        }
    }

    /// Hit-test a 6 px resize band around floating windows (2 px outside / 4 px inside edges,
    /// 10 px at corners; excluding top-right titlebar buttons and occluded windows).
    fn resize_edge_at(&self, px: i32, py: i32) -> Option<(u32, ResizeEdge)> {
        if self.locked || self.prism_open || self.active_popover.is_some() {
            return None;
        }
        if self.primary_dock_layout().is_some_and(|dl| dl.dock.contains(px, py)) {
            return None;
        }
        for win in self.windows.iter().rev() {
            if !win.visible || win.tile == Tile::Minimized || win.width == 0 || win.height == 0 {
                continue;
            }
            // Only what the buffer draws has edges (or blocks the windows behind).
            let r = win.drawn_rect();
            if win.role == SurfaceRole::Login || win.tile != Tile::Floating {
                // An opaque non-floating window in front blocks resize bands behind it.
                if r.contains(px, py) {
                    return None;
                }
                continue;
            }
            let outer = r.inset(-2);
            if !outer.contains(px, py) {
                continue;
            }
            // Exclude top-right titlebar control buttons.
            let chrome = win.chrome_rects();
            if chrome.minimize.contains(px, py)
                || chrome.split.contains(px, py)
                || chrome.expand.contains(px, py)
                || chrome.close.contains(px, py)
            {
                return None;
            }
            let inner = r.inset(4);
            if inner.contains(px, py) {
                // Inside window interior — stop search so occluded windows don't leak through.
                return None;
            }
            let near_l = px < r.x + 4;
            let near_r = px >= r.right() - 4;
            let near_t = py < r.y + 4;
            let near_b = py >= r.bottom() - 4;
            let corner_l = px < r.x + 10;
            let corner_r = px >= r.right() - 10;
            let corner_t = py < r.y + 10;
            let corner_b = py >= r.bottom() - 10;

            let edge = if (near_t && corner_l) || (near_l && corner_t) {
                ResizeEdge::NW
            } else if (near_t && corner_r) || (near_r && corner_t) {
                ResizeEdge::NE
            } else if (near_b && corner_l) || (near_l && corner_b) {
                ResizeEdge::SW
            } else if (near_b && corner_r) || (near_r && corner_b) {
                ResizeEdge::SE
            } else if near_t {
                ResizeEdge::N
            } else if near_b {
                ResizeEdge::S
            } else if near_l {
                ResizeEdge::W
            } else if near_r {
                ResizeEdge::E
            } else {
                return None;
            };
            return Some((win.id, edge));
        }
        None
    }

    /// Update hovered client surface, emitting `UiEvent::PointerLeave` to `old_wid` whenever
    /// hover moves off it while it is not pointer-captured.
    fn set_hovered_surface(&mut self, next: Option<u32>) {
        if self.hovered_surface != next {
            if let Some(old_wid) = self.hovered_surface
                && self.captured_surface != Some(old_wid)
                && self.windows.iter().any(|w| w.id == old_wid)
            {
                self.push_surface_event(old_wid, UiEvent::PointerLeave);
            }
            self.hovered_surface = next;
        }
    }

    /// Sync cached `active_cursor` with `effective_cursor()` and queue SW cursor damage when needed.
    fn sync_cursor_shape(&mut self, hw_cursor: bool, old_cursor_rect: Rect, pos_changed: bool) {
        let next = self.effective_cursor();
        let shape_changed = next != self.active_cursor;
        self.active_cursor = next;
        if !hw_cursor && self.cursor_visible && (pos_changed || shape_changed) {
            self.mark_desktop_damage(old_cursor_rect);
            let new_rect = cursor_damage_rect(self.cursor_x, self.cursor_y, self.active_cursor);
            self.mark_desktop_damage(new_rect);
        }
    }

    /// Remove a closed or revoked surface and damage its former screen rectangle.
    pub fn remove_surface(&mut self, id: u32) -> bool {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        let removed = self.windows.remove(pos);
        if self.dragging.is_some_and(|d| d.window_id == id) {
            if let Some(tile) = self.dragging.and_then(|d| d.snap_preview) {
                let pr = self.snap_preview_rect_at(tile, self.cursor_x, self.cursor_y);
                self.mark_desktop_damage(pr.inset(-6));
            }
            self.dragging = None;
        }
        if self.resizing.is_some_and(|r| r.window_id == id) {
            self.resizing = None;
        }
        if self.captured_surface == Some(id) {
            self.captured_surface = None;
            self.captured_buttons = 0;
        }
        if self.hovered_surface == Some(id) {
            self.hovered_surface = None;
        }
        if self.held_key.is_some_and(|k| k.window_id == id) {
            self.held_key = None;
        }
        if self.hovered_win_ctrl.is_some_and(|(wid, _)| wid == id) {
            self.hovered_win_ctrl = None;
        }
        if self.pressed_win_ctrl.is_some_and(|(wid, _)| wid == id) {
            self.pressed_win_ctrl = None;
        }
        if self.hovered_resize_edge.is_some_and(|(wid, _)| wid == id) {
            self.hovered_resize_edge = None;
        }
        if self.last_header_click.is_some_and(|(wid, _, _, _)| wid == id) {
            self.last_header_click = None;
        }
        self.tab_cycle = None;
        self.a11y_dirty = true;
        if removed.tile != Tile::Minimized {
            self.mark_desktop_damage(Self::window_damage_rect(&removed));
        }
        if removed.focused {
            let next_focus = self
                .windows
                .iter()
                .rev()
                .find(|w| w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login))
                .map(|w| w.id);
            self.apply_focus(next_focus);
        }
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        true
    }

    /// Record newly attached pixel buffer geometry on surface `id`, if
    /// [`Self::check_attach`] accepts the size; the old geometry stays otherwise.
    pub fn attach_surface(&mut self, id: u32, width: u32, height: u32, stride: u32) -> Result<(), SurfaceError> {
        self.check_attach(id, width, height)?;
        let win = self.windows.iter_mut().find(|w| w.id == id).ok_or(SurfaceError::Closed)?;
        let resized = (win.width, win.height) != (width, height);
        win.width = width;
        win.height = height;
        win.stride = stride;
        if resized && win.visible {
            // What the window draws (shown, hit by input, and described to
            // assistive technology) changed with its buffer.
            let dmg = Self::window_damage_rect(win);
            self.a11y_dirty = true;
            self.mark_desktop_damage(dmg);
        }
        Ok(())
    }

    /// Surface `id` has no buffer to show any more (the client let it go, as
    /// it does to lend a larger one): the window stays where it is, with its
    /// place in the Dock and its acknowledged size, but nothing of it is
    /// drawn or takes input until its next attach.
    pub fn detach_surface(&mut self, id: u32) {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else { return };
        if win.width == 0 && win.height == 0 {
            return;
        }
        let dmg = Self::window_damage_rect(win);
        (win.width, win.height, win.stride) = (0, 0, 0);
        if win.visible {
            self.a11y_dirty = true;
            self.mark_desktop_damage(dmg);
        }
        if self.hovered_surface == Some(id) {
            self.set_hovered_surface(None);
        }
        if self.captured_surface == Some(id) {
            self.captured_surface = None;
            self.captured_buttons = 0;
        }
    }

    /// Show what surface `id` presented: drawn for configure `drawn_for`,
    /// with damaged surface-local rectangles `damage_rects`.
    ///
    /// Trust-boundary contract: `drawn_for` must be a configure serial sent to
    /// this surface (non-zero, at most the latest) and never below the serial
    /// of a previous `present`; else `Err(SurfaceError::Outside)` and nothing
    /// changes. `Err(SurfaceError::Closed)` for unknown surfaces.
    pub fn present_surface(&mut self, id: u32, damage_rects: &[Rect], drawn_for: u64) -> Result<(), SurfaceError> {
        let win = self.windows.iter_mut().find(|w| w.id == id).ok_or(SurfaceError::Closed)?;
        if drawn_for == 0 || drawn_for > win.configure_serial || drawn_for < win.drawn_for {
            return Err(SurfaceError::Outside);
        }
        win.drawn_for = drawn_for;
        win.composited = false;
        self.show_surface(id, damage_rects);
        Ok(())
    }

    /// How much of the desktop is still changing: the windows on screen whose
    /// shown frame does not yet reflect their latest state
    /// ([`WindowState::is_settled`]), plus one while an animation runs.
    pub fn unsettled(&self) -> u32 {
        self.windows.iter().filter(|w| !w.is_settled()).count() as u32 + u32::from(self.animation.is_some())
    }

    /// Record that every presented frame has been composited onto its output.
    pub fn mark_composited(&mut self) {
        for w in &mut self.windows {
            w.composited = true;
        }
    }

    /// Show damaged surface-local rectangles of what surface `id` lends and
    /// make the surface visible (focusing on first show).
    pub fn show_surface(&mut self, id: u32, damage_rects: &[Rect]) -> bool {
        let Some(idx) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        let was_visible = self.windows[idx].visible;
        let role = self.windows[idx].role;
        let is_minimized = self.windows[idx].tile == Tile::Minimized;
        self.windows[idx].visible = true;
        let rect = self.windows[idx].rect;
        let dmg_full = Self::window_damage_rect(&self.windows[idx]);

        if !was_visible {
            self.a11y_dirty = true;
            let should_focus = if self.locked { role == SurfaceRole::Login } else { !is_minimized };
            if should_focus {
                let win = self.windows.remove(idx);
                self.insert_window_in_layer(win);
                self.apply_focus(Some(id));
            }
            if !is_minimized {
                self.mark_desktop_damage(dmg_full);
            }
            if let Some(dock_rect) = self.dock_damage_rect() {
                self.mark_desktop_damage(dock_rect);
            }
        } else if !is_minimized {
            if damage_rects.is_empty() {
                self.mark_desktop_damage(dmg_full);
            } else {
                for &r in damage_rects {
                    let world = Rect::new(rect.x.saturating_add(r.x), rect.y.saturating_add(r.y), r.w, r.h).intersect(rect);
                    self.mark_desktop_damage(world);
                }
            }
        }
        true
    }

    /// Update a surface's title. Its app identity is fixed when it is
    /// created, from the capability it was created through.
    pub fn set_surface_title(&mut self, id: u32, title: &str) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        win.title.clear();
        win.title.push_str(title);
        let rect = win.rect;
        let minimized = win.tile == Tile::Minimized;
        self.a11y_dirty = true;
        if !minimized {
            self.mark_desktop_damage(rect);
        }
        // The Dock shows minimized windows by title: a change can move
        // every entry in it.
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        true
    }

    /// Update bounded optical glass backdrop regions for surface `id`.
    pub fn set_surface_glass_regions(&mut self, id: u32, regions: &[Rect]) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        win.glass_regions.clear();
        for &r in regions.iter().take(MAX_GLASS_REGIONS) {
            if !r.is_empty() {
                win.glass_regions.push(r);
            }
        }
        let rect = win.rect;
        let minimized = win.tile == Tile::Minimized;
        if !minimized {
            self.mark_desktop_damage(rect);
        }
        true
    }

    /// Return the current [`Configure`] state for surface `id`.
    pub fn configure_for(&self, id: u32) -> Option<Configure> {
        let dark = self.theme.is_dark();
        self.windows.iter().find(|w| w.id == id).map(|w| w.configure(dark))
    }

    /// Acknowledge a configure serial: its size is the one the next `attach`
    /// must use.
    ///
    /// Trust-boundary contract: `serial` must be a non-zero configure serial already
    /// sent for surface `id`, still remembered (one of the last
    /// [`CONFIGURE_HISTORY`]), and never below a previously acknowledged serial.
    /// Returns `Err(SurfaceError::Closed)` for unknown surfaces and
    /// `Err(SurfaceError::Outside)` for any other serial.
    pub fn ack_configure(&mut self, id: u32, serial: u64) -> Result<(), SurfaceError> {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return Err(SurfaceError::Closed);
        };
        if serial == 0 || serial > win.configure_serial || serial < win.acked_configure_serial {
            return Err(SurfaceError::Outside);
        }
        let size = win.configured_size_of(serial).ok_or(SurfaceError::Outside)?;
        win.acked_configure_serial = serial;
        win.acked_size = Some(size);
        Ok(())
    }

    /// Whether surface `id` may lend a `width x height` buffer: only at the
    /// size of its last acknowledged configure. `InvalidSize` otherwise,
    /// `Closed` if unknown.
    pub fn check_attach(&self, id: u32, width: u32, height: u32) -> Result<(), SurfaceError> {
        let win = self.windows.iter().find(|w| w.id == id).ok_or(SurfaceError::Closed)?;
        let size = (width, height);
        if win.acked_size == Some(size) { Ok(()) } else { Err(SurfaceError::InvalidSize) }
    }

    /// Apply a client-initiated tile transition or close request.
    pub fn request_surface_action(&mut self, id: u32, tile: Tile, close: bool, now_ns: u64) -> bool {
        if close {
            return self.remove_surface(id);
        }
        self.tile_window(id, tile, now_ns)
    }

    /// Focus and raise window `id` to the top of its role layer (restoring it if minimized).
    pub fn focus_window(&mut self, id: u32) -> bool {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        if self.locked && self.windows[pos].role != SurfaceRole::Login {
            return false;
        }
        let was_minimized = self.windows[pos].tile == Tile::Minimized;
        if was_minimized {
            let restore_tile = match self.windows[pos].restore_tile {
                Tile::Minimized => Tile::Floating,
                other => other,
            };
            self.tile_window(id, restore_tile, 0);
        }
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        let win = self.windows.remove(pos);
        let dmg = Self::window_damage_rect(&win);
        self.insert_window_in_layer(win);
        self.apply_focus(Some(id));
        self.a11y_dirty = true;
        self.mark_desktop_damage(dmg);
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        true
    }

    /// Apply focus flag changes and send each window whose focus changed a
    /// new `Configure` carrying it.
    fn apply_focus(&mut self, target: Option<u32>) {
        let mut to_emit = Vec::new();
        for w in &mut self.windows {
            let want = target == Some(w.id);
            if w.focused != want {
                w.focused = want;
                to_emit.push((w.id, want));
            }
        }
        for (wid, focused) in to_emit {
            if !focused && self.held_key.is_some_and(|k| k.window_id == wid) {
                self.held_key = None;
                self.keyboard.pending_dead = None;
            }
            let dark = self.theme.is_dark();
            let ev = self.windows.iter_mut().find(|w| w.id == wid).map(|w| {
                w.reconfigure();
                let shown = w.visible && w.tile != Tile::Minimized;
                (w.configure_event(dark), shown.then(|| Self::window_damage_rect(w)))
            });
            if let Some((ev, dmg)) = ev {
                self.push_surface_event(wid, ev);
                // The compositor draws focus too (the shadow outside the window).
                if let Some(dmg) = dmg {
                    self.mark_desktop_damage(dmg);
                }
            }
            self.a11y_dirty = true;
        }
    }

    /// Tile, minimize, or restore window `id`, respecting the work area of the output containing
    /// the window's center.
    pub fn tile_window(&mut self, id: u32, tile: Tile, _now_ns: u64) -> bool {
        let Some(idx) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        let old_dmg = Self::window_damage_rect(&self.windows[idx]);
        let old_rect = self.windows[idx].rect;
        let old_tile = self.windows[idx].tile;
        let work = self.work_area_for_rect(old_rect);

        if tile == Tile::Minimized {
            if old_tile == Tile::Minimized {
                return true;
            }
            if old_tile == Tile::Floating {
                self.windows[idx].restore_rect = old_rect;
            }
            self.windows[idx].restore_tile = old_tile;
            self.windows[idx].tile = Tile::Minimized;
            self.windows[idx].reconfigure();
            let was_focused = self.windows[idx].focused;
            let wid = self.windows[idx].id;
            let mut ev = self.windows[idx].configure_event(self.theme.is_dark());
            if let UiEvent::Configure { ref mut flags, .. } = ev {
                *flags = encode_configure_flags(false, self.theme.is_dark(), Tile::Minimized);
            }
            self.push_surface_event(wid, ev);

            if self.captured_surface == Some(wid) {
                self.captured_surface = None;
                self.captured_buttons = 0;
            }
            if self.hovered_surface == Some(wid) {
                self.set_hovered_surface(None);
            }
            if self.dragging.is_some_and(|d| d.window_id == wid) {
                self.dragging = None;
            }
            if self.resizing.is_some_and(|r| r.window_id == wid) {
                self.resizing = None;
            }
            self.tab_cycle = None;
            self.a11y_dirty = true;
            self.mark_desktop_damage(old_dmg);
            if was_focused {
                let next_focus = self
                    .windows
                    .iter()
                    .rev()
                    .find(|w| w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login))
                    .map(|w| w.id);
                self.apply_focus(next_focus);
            }
            if let Some(dock_rect) = self.dock_damage_rect() {
                self.mark_desktop_damage(dock_rect);
            }
            return true;
        }

        if old_tile == Tile::Floating && tile != Tile::Floating {
            self.windows[idx].restore_rect = old_rect;
        }

        let new_rect = match tile {
            Tile::Left => Rect::new(work.x, work.y, work.w / 2, work.h),
            Tile::Right => {
                let half = work.w / 2;
                Rect::new(work.x + (half as i32), work.y, work.w - half, work.h)
            }
            Tile::Maximized => work,
            _ => {
                let (min_w, min_h) = self.windows[idx].min_size_in(work);
                let mut r = self.windows[idx].restore_rect;
                r.w = r.w.clamp(min_w, work.w.max(min_w));
                r.h = r.h.clamp(min_h, work.h.max(min_h));
                r.x = r.x.clamp(work.x, (work.right() - (r.w as i32)).max(work.x));
                r.y = r.y.clamp(work.y, (work.bottom() - (r.h as i32)).max(work.y));
                r
            }
        };

        let new_scale = self.scale_for_rect(new_rect);
        let dark = self.theme.is_dark();
        let win = &mut self.windows[idx];
        win.tile = tile;
        win.restore_tile = tile;
        win.rect = new_rect;
        win.scale_pct = new_scale;
        win.reconfigure();
        let wid = win.id;
        let ev = win.configure_event(dark);
        let new_dmg = Self::window_damage_rect(win);
        self.push_surface_event(wid, ev);
        self.a11y_dirty = true;
        if old_tile != Tile::Minimized {
            self.mark_desktop_damage(old_dmg);
        }
        self.mark_desktop_damage(new_dmg);
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        true
    }

    /// Cycle focus in MRU order across all visible, non-minimized, non-login windows
    /// (`Alt+Tab` / `Super+Tab`, and `Shift` for reverse).
    fn cycle_focus_mru(&mut self, reverse: bool, mod_mask: u8) {
        if let Some(ref mut tc) = self.tab_cycle {
            if tc.order.len() < 2 {
                self.tab_cycle = None;
                return;
            }
            tc.index = if reverse { (tc.index + tc.order.len() - 1) % tc.order.len() } else { (tc.index + 1) % tc.order.len() };
            let target_id = tc.order[tc.index];
            self.focus_window(target_id);
            return;
        }
        // Snapshot eligible windows in MRU order (front-to-back = reverse of `self.windows`).
        let order: Vec<u32> = self
            .windows
            .iter()
            .rev()
            .filter(|w| w.visible && w.tile != Tile::Minimized && w.role != SurfaceRole::Login)
            .map(|w| w.id)
            .collect();
        if order.len() < 2 {
            if let Some(&only) = order.first() {
                self.focus_window(only);
            }
            return;
        }
        let index = if reverse { order.len() - 1 } else { 1 };
        let target_id = order[index];
        self.tab_cycle = Some(TabCycleState { order, index, mod_mask });
        self.focus_window(target_id);
    }

    /// Focus (and restore if minimized) an existing window matching `app_id`, or queue launch.
    fn focus_or_launch_app(&mut self, app_id: &str) -> ShellAction {
        if let Some(id) =
            self.windows.iter().rev().find(|w| w.role != SurfaceRole::Login && w.app_id.eq_ignore_ascii_case(app_id)).map(|w| w.id)
        {
            self.focus_window(id);
            ShellAction::default()
        } else {
            let act = ShellAction { launch_app: Some(String::from(app_id)), ..Default::default() };
            self.queue_shell_action(act.clone());
            act
        }
    }

    /// Dock app icon click semantics:
    /// - Focused visible window -> minimize it.
    /// - Minimized or unfocused window -> restore & focus it.
    /// - Not running -> launch it.
    fn dock_toggle_or_launch_app(&mut self, app_id: &str, now_ns: u64) -> ShellAction {
        if let Some((wid, is_minimized, is_focused)) = self
            .windows
            .iter()
            .rev()
            .find(|w| w.role != SurfaceRole::Login && w.app_id.eq_ignore_ascii_case(app_id))
            .map(|w| (w.id, w.tile == Tile::Minimized, w.focused))
        {
            if !is_minimized && is_focused {
                self.tile_window(wid, Tile::Minimized, now_ns);
            } else {
                self.focus_window(wid);
            }
            ShellAction::default()
        } else {
            let act = ShellAction { launch_app: Some(String::from(app_id)), ..Default::default() };
            self.queue_shell_action(act.clone());
            act
        }
    }

    /// Launch a specific Settings sub-tab (`"settings:audio"` / `"settings:network"`), focusing an
    /// existing Settings window if open and always emitting the launch spec to `sessiond`.
    fn launch_settings_sub(&mut self, spec: &str) -> ShellAction {
        if let Some(id) =
            self.windows.iter().rev().find(|w| w.role != SurfaceRole::Login && w.app_id.eq_ignore_ascii_case("settings")).map(|w| w.id)
        {
            self.focus_window(id);
        }
        let act = ShellAction { launch_app: Some(String::from(spec)), ..Default::default() };
        self.queue_shell_action(act.clone());
        act
    }

    /// Return filtered Command Prism entries (built-in catalog + installed `pkgstore` apps)
    /// matching `self.prism_query`, ranking title matches ahead of subtitle/category matches.
    fn filtered_prism_entries(&self) -> Vec<ResolvedPrismEntry> {
        let mut all = Vec::with_capacity(PRISM_CATALOG.len() + self.installed_apps.len());
        for &e in &PRISM_CATALOG {
            let action = match e.action {
                PrismAction::Launch(id) => ResolvedPrismAction::Launch(String::from(id)),
                PrismAction::OpenShield => ResolvedPrismAction::OpenShield,
                PrismAction::ToggleTheme => ResolvedPrismAction::ToggleTheme,
                PrismAction::LockSession => ResolvedPrismAction::LockSession,
            };
            all.push(ResolvedPrismEntry {
                category: e.category,
                title: String::from(e.title),
                subtitle: String::from(e.subtitle),
                icon: e.icon,
                action,
            });
        }
        for app in &self.installed_apps {
            let subtitle = if app.version.is_empty() {
                String::from("Installed package application")
            } else {
                format!("Installed app · v{}", app.version)
            };
            all.push(ResolvedPrismEntry {
                category: "Applications",
                title: app.name.clone(),
                subtitle,
                icon: Icon::Prism,
                action: ResolvedPrismAction::Launch(app.app_id.clone()),
            });
        }

        let q = self.prism_query.trim();
        if q.is_empty() {
            return all;
        }
        let mut title_hits = Vec::new();
        let mut other_hits = Vec::new();
        for e in all {
            if contains_ascii_ci(&e.title, q) || matches!(&e.action, ResolvedPrismAction::Launch(id) if contains_ascii_ci(id, q)) {
                title_hits.push(e);
            } else if contains_ascii_ci(&e.subtitle, q) || contains_ascii_ci(e.category, q) {
                other_hits.push(e);
            }
        }
        title_hits.extend(other_hits);
        title_hits
    }

    /// Close Command Prism cleanly and damage only its bounding region + dock.
    fn close_prism(&mut self) {
        if !self.prism_open {
            return;
        }
        let dmg = self.prism_damage_rect();
        self.prism_open = false;
        self.prism_query.clear();
        self.prism_selected = 0;
        self.hovered_prism_esc = false;
        self.pressed_prism_esc = false;
        self.pressed_prism_row = None;
        self.last_prism_hits = PrismHits::default();
        self.a11y_dirty = true;
        self.mark_desktop_damage(dmg);
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
    }

    /// Close any open Dock popover cleanly and damage only its bounding region + dock.
    fn close_popover(&mut self) {
        if self.active_popover.is_none() {
            return;
        }
        self.damage_active_popover();
        self.active_popover = None;
        self.hovered_revoke = None;
        self.pressed_revoke = None;
        self.audio_slider.dragging = false;
        self.audio_slider.hovered = false;
        self.audio_mute_btn = ButtonState::new();
        self.audio_settings_btn = ButtonState::new();
        self.clock_theme_btn = ButtonState::new();
        self.net_settings_btn = ButtonState::new();
        self.cap_scrollbar.dragging = false;
        self.cap_scrollbar.hovered = false;
        self.last_popover_rect = Rect::EMPTY;
        self.last_popover_hits = PopoverHits::default();
        self.last_audio_hits = AudioPopoverHits::default();
        self.last_clock_hits = ClockPopoverHits::default();
        self.last_net_hits = NetworkPopoverHits::default();
        self.a11y_dirty = true;
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
    }

    /// Toggle `pop`: if already open, closes it; otherwise closes Prism / other popover and opens `pop`.
    fn toggle_popover(&mut self, pop: ActivePopover) {
        if self.active_popover == Some(pop) {
            self.close_popover();
            return;
        }
        self.close_prism();
        self.close_popover();
        self.set_hovered_surface(None);
        self.active_popover = Some(pop);
        if pop == ActivePopover::Audio {
            self.audio_slider.set_value(self.telemetry.audio_pct.min(100));
        }
        self.a11y_dirty = true;
        self.damage_active_popover();
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
    }

    /// Execute the selected Command Prism entry and close the overlay.
    fn execute_prism_selection(&mut self, _now_ns: u64) -> ShellAction {
        let matches = self.filtered_prism_entries();
        let entry = matches.get(self.prism_selected).or_else(|| matches.first()).cloned();
        self.close_prism();
        let Some(entry) = entry else {
            return ShellAction::default();
        };
        match entry.action {
            ResolvedPrismAction::Launch(app) => self.focus_or_launch_app(&app),
            ResolvedPrismAction::OpenShield => {
                self.toggle_popover(ActivePopover::CapShield);
                ShellAction::default()
            }
            ResolvedPrismAction::ToggleTheme => {
                self.toggle_theme();
                let act = ShellAction { toggle_theme: true, ..Default::default() };
                self.queue_shell_action(act.clone());
                act
            }
            ResolvedPrismAction::LockSession => {
                let act = ShellAction { lock_requested: true, ..Default::default() };
                self.queue_shell_action(act.clone());
                act
            }
        }
    }

    /// Toggle Command Prism overlay.
    fn toggle_prism(&mut self, _now_ns: u64) {
        if self.prism_open {
            self.close_prism();
            return;
        }
        self.close_popover();
        self.set_hovered_surface(None);
        self.prism_open = true;
        self.prism_query.clear();
        self.prism_selected = 0;
        self.hovered_prism_esc = false;
        self.pressed_prism_esc = false;
        self.pressed_prism_row = None;
        self.a11y_dirty = true;
        let dmg = self.prism_damage_rect();
        self.mark_desktop_damage(dmg);
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
    }

    /// Handle a USB HID keyboard key event (`usage`, `down`) at monotonic `now_ns`.
    /// Returns any immediate [`ShellAction`] produced (also queued for `poll_shell_action`).
    pub fn handle_key(&mut self, usage: u16, down: bool, now_ns: u64) -> ShellAction {
        self.set_uptime_secs(self.uptime_secs.max(now_ns / 1_000_000_000));
        let super_tapped = self.keyboard.update_modifiers(usage, down);
        let mods = self.keyboard.mods();

        // Release Alt/Super terminates an active MRU Tab cycle session cleanly.
        if !down
            && let Some(ref tc) = self.tab_cycle
            && (mods & tc.mod_mask) == 0
        {
            self.tab_cycle = None;
        }

        // Standalone Super tap toggles Command Prism (only when unlocked).
        if super_tapped && !self.locked {
            self.toggle_prism(now_ns);
            return ShellAction::default();
        }

        // Global compositor shortcuts (only when unlocked).
        if !self.locked && down {
            // Alt+Space: toggle Command Prism.
            if usage == hid::KEY_SPACE && (mods & MOD_ALT) != 0 && (mods & (MOD_CTRL | MOD_SUPER)) == 0 {
                self.toggle_prism(now_ns);
                return ShellAction::default();
            }
            // Super+L: request session lock.
            if usage == hid::KEY_L && (mods & MOD_SUPER) != 0 {
                let act = ShellAction { lock_requested: true, ..Default::default() };
                self.queue_shell_action(act.clone());
                return act;
            }
            // Super+S: toggle Capability Shield popover.
            if usage == hid::KEY_S && (mods & MOD_SUPER) != 0 {
                self.toggle_popover(ActivePopover::CapShield);
                return ShellAction::default();
            }
            // Super+Tab or Alt+Tab (+ Shift reverse): MRU window cycling across 3+ windows.
            if usage == hid::KEY_TAB && (mods & (MOD_SUPER | MOD_ALT)) != 0 {
                self.close_prism();
                self.close_popover();
                let mod_mask = if (mods & MOD_ALT) != 0 { MOD_ALT } else { MOD_SUPER };
                self.cycle_focus_mru((mods & MOD_SHIFT) != 0, mod_mask);
                return ShellAction::default();
            }
            // Super+Left/Right/Up/Down: tile focused window.
            if (mods & MOD_SUPER) != 0 {
                let tile_opt = match usage {
                    hid::KEY_LEFT => Some(Tile::Left),
                    hid::KEY_RIGHT => Some(Tile::Right),
                    hid::KEY_UP => Some(Tile::Maximized),
                    hid::KEY_DOWN => Some(Tile::Floating),
                    _ => None,
                };
                if let Some(tile) = tile_opt {
                    if let Some(wid) = self.focused_window_id() {
                        self.tile_window(wid, tile, now_ns);
                    }
                    return ShellAction::default();
                }
                // Super+1..5: Dock slot launcher / switcher (dismisses Prism & popovers on 2..5).
                match usage {
                    hid::KEY_1 => {
                        self.toggle_prism(now_ns);
                        return ShellAction::default();
                    }
                    hid::KEY_2 => {
                        self.close_prism();
                        self.close_popover();
                        return self.focus_or_launch_app("terminal");
                    }
                    hid::KEY_3 => {
                        self.close_prism();
                        self.close_popover();
                        return self.focus_or_launch_app("files");
                    }
                    hid::KEY_4 => {
                        self.close_prism();
                        self.close_popover();
                        return self.focus_or_launch_app("settings");
                    }
                    _ => {}
                }
            }
        }

        // Command Prism modal keyboard navigation.
        if !self.locked && self.prism_open {
            if !down {
                return ShellAction::default();
            }
            match usage {
                hid::KEY_ESC => self.close_prism(),
                hid::KEY_UP => {
                    let count = self.filtered_prism_entries().len();
                    if count > 0 {
                        self.prism_selected = if self.prism_selected == 0 { count - 1 } else { self.prism_selected - 1 };
                        self.a11y_dirty = true;
                        let dmg = self.prism_damage_rect();
                        self.mark_desktop_damage(dmg);
                    }
                }
                hid::KEY_DOWN => {
                    let count = self.filtered_prism_entries().len();
                    if count > 0 {
                        self.prism_selected = (self.prism_selected + 1) % count;
                        self.a11y_dirty = true;
                        let dmg = self.prism_damage_rect();
                        self.mark_desktop_damage(dmg);
                    }
                }
                hid::KEY_ENTER | hid::KEY_KP_ENTER => return self.execute_prism_selection(now_ns),
                hid::KEY_BACKSPACE => {
                    if self.prism_query.pop().is_some() {
                        self.prism_selected = 0;
                        self.a11y_dirty = true;
                        let dmg = self.prism_damage_rect();
                        self.mark_desktop_damage(dmg);
                    }
                }
                _ => {
                    if (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == 0
                        && let Some(c) = self.keyboard.translate_char(usage)
                        && self.prism_query.len() < 64
                    {
                        self.prism_query.push(c);
                        self.prism_selected = 0;
                        self.a11y_dirty = true;
                        let dmg = self.prism_damage_rect();
                        self.mark_desktop_damage(dmg);
                    }
                }
            }
            return ShellAction::default();
        }

        // Esc dismisses any active Dock popover.
        if !self.locked && self.active_popover.is_some() && down && usage == hid::KEY_ESC {
            self.close_popover();
            return ShellAction::default();
        }

        // Forward key event to focused visible non-minimized surface (strictly Login-only when locked).
        let target_id = self
            .windows
            .iter()
            .rev()
            .find(|w| w.focused && w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login))
            .or_else(|| if self.locked { self.windows.iter().rev().find(|w| w.visible && w.role == SurfaceRole::Login) } else { None })
            .map(|w| w.id);
        if !down {
            if self.held_key.is_some_and(|k| k.usage == usage) {
                self.held_key = None;
            }
        } else if is_modifier_usage(usage) {
            self.held_key = None;
        }

        if let Some(wid) = target_id {
            // Right-Alt (AltGr) + accent key arms a dead-key compose sequence; the next
            // base character emits a UTF-8 `UiEvent::Text` commit (e.g. `é`, `ñ`, `ü`).
            if down && self.keyboard.right_alt && (mods & (MOD_CTRL | MOD_SUPER)) == 0 {
                let dead = match self.keyboard.translate_char(usage) {
                    Some('\'') => Some(b'\''),
                    Some('`') => Some(b'`'),
                    Some('^') => Some(b'^'),
                    Some('~') => Some(b'~'),
                    Some('"') => Some(b'"'),
                    _ => None,
                };
                if let Some(accent) = dead {
                    self.keyboard.pending_dead = Some(accent);
                    self.held_key = None;
                    return ShellAction::default();
                }
            }
            if down
                && let Some(accent) = self.keyboard.pending_dead.take()
                && !is_modifier_usage(usage)
                && (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == 0
                && let Some(base) = self.keyboard.translate_char(usage)
                && let Some(composed) = compose_dead_char(accent, base)
            {
                let mut buf = [0u8; 4];
                let s = composed.encode_utf8(&mut buf);
                if let Some(ev) = UiEvent::text(s) {
                    self.push_surface_event(wid, ev);
                    return ShellAction::default();
                }
            }

            let ch = if (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == 0 {
                self.keyboard.translate_char(usage).map_or(0, |c| c as u32)
            } else {
                0
            };
            self.push_surface_event(wid, UiEvent::Key { usage, pressed: down, repeat: false, mods, ch });
            if down && !is_modifier_usage(usage) {
                self.held_key = Some(HeldKey { usage, window_id: wid, next_repeat_ns: now_ns.saturating_add(KEY_REPEAT_DELAY_NS) });
            }
        }
        ShellAction::default()
    }

    /// Commit UTF-8 text (IME / compose / automation) as one or more `UiEvent::Text` records
    /// to the focused visible surface.
    pub fn commit_text(&mut self, text: &str) {
        let target_id = self
            .windows
            .iter()
            .rev()
            .find(|w| w.focused && w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login))
            .or_else(|| if self.locked { self.windows.iter().rev().find(|w| w.visible && w.role == SurfaceRole::Login) } else { None })
            .map(|w| w.id);
        let Some(wid) = target_id else { return };
        let mut rest = text;
        while !rest.is_empty() {
            let mut cut = rest.len().min(silica_protocols::ui::events::MAX_TEXT_CHUNK);
            while cut > 0 && !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            if cut == 0 {
                break;
            }
            if let Some(ev) = UiEvent::text(&rest[..cut]) {
                self.push_surface_event(wid, ev);
            }
            rest = &rest[cut..];
        }
    }

    /// Move pointer to absolute logical desktop coordinate `(x, y)`.
    pub fn handle_pointer_move(&mut self, x: i32, y: i32, hw_cursor: bool) {
        let (nx, ny) = self.clamp_to_desktop(x, y);
        let old_cursor_rect = cursor_damage_rect(self.cursor_x, self.cursor_y, self.active_cursor);
        let pos_changed = !self.cursor_visible || nx != self.cursor_x || ny != self.cursor_y;
        self.cursor_x = nx;
        self.cursor_y = ny;
        self.cursor_visible = true;

        // 1. Active 8-edge floating window resize.
        if let Some(rs) = self.resizing {
            let work = self.work_area_for_rect(rs.orig_rect);
            if let Some(idx) = self.windows.iter().position(|w| w.id == rs.window_id) {
                let old_dmg = Self::window_damage_rect(&self.windows[idx]);
                let old_rect = self.windows[idx].rect;
                let dx = nx - rs.start_px;
                let dy = ny - rs.start_py;
                let (min_w, min_h) = self.windows[idx].min_size_in(work);
                let (min_w, min_h) = (min_w as i32, min_h as i32);

                let mut left = rs.orig_rect.x;
                let mut top = rs.orig_rect.y;
                let mut right = rs.orig_rect.right();
                let mut bottom = rs.orig_rect.bottom();

                match rs.edge {
                    ResizeEdge::E | ResizeEdge::NE | ResizeEdge::SE => {
                        let lo = left.saturating_add(min_w).min(work.right());
                        right = right.saturating_add(dx).clamp(lo, work.right().max(lo));
                    }
                    ResizeEdge::W | ResizeEdge::NW | ResizeEdge::SW => {
                        let hi = right.saturating_sub(min_w).max(work.x);
                        left = left.saturating_add(dx).clamp(work.x.min(hi), hi);
                    }
                    ResizeEdge::N | ResizeEdge::S => {}
                }
                match rs.edge {
                    ResizeEdge::S | ResizeEdge::SE | ResizeEdge::SW => {
                        let lo = top.saturating_add(min_h).min(work.bottom());
                        bottom = bottom.saturating_add(dy).clamp(lo, work.bottom().max(lo));
                    }
                    ResizeEdge::N | ResizeEdge::NE | ResizeEdge::NW => {
                        let hi = bottom.saturating_sub(min_h).max(work.y);
                        top = top.saturating_add(dy).clamp(work.y.min(hi), hi);
                    }
                    ResizeEdge::E | ResizeEdge::W => {}
                }

                let new_w = (right - left).max(1) as u32;
                let new_h = (bottom - top).max(1) as u32;
                let new_rect = Rect::new(left, top, new_w, new_h);
                if new_rect != old_rect {
                    let new_scale = self.scale_for_rect(new_rect);
                    let dark = self.theme.is_dark();
                    let win = &mut self.windows[idx];
                    win.rect = new_rect;
                    win.restore_rect = new_rect;
                    win.scale_pct = new_scale;
                    win.reconfigure();
                    let wid = win.id;
                    let ev = win.configure_event(dark);
                    let new_dmg = Self::window_damage_rect(win);
                    self.push_surface_event(wid, ev);
                    self.a11y_dirty = true;
                    self.mark_desktop_damage(old_dmg);
                    self.mark_desktop_damage(new_dmg);
                }
            }
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 2. Active window drag with 4 px (floating) / 6 px (tiled) hysteresis.
        if let Some(mut drag) = self.dragging {
            let desktop = self.desktop_bounds();
            let out_rect = self.output_rect_at(nx, ny);
            let work = self.work_area_for_point(nx, ny);
            if let Some(idx) = self.windows.iter().position(|w| w.id == drag.window_id) {
                let thresh = if drag.started_tiled { TILED_DRAG_HYSTERESIS_PX } else { DRAG_HYSTERESIS_PX };
                if !drag.moved {
                    if (nx - drag.start_px).abs() < thresh && (ny - drag.start_py).abs() < thresh {
                        self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
                        return;
                    }
                    drag.moved = true;
                    self.last_header_click = None;
                }

                let old_dmg = Self::window_damage_rect(&self.windows[idx]);
                let old_win_rect = self.windows[idx].rect;

                // Tearing a maximized/tiled window cleanly restores it to `restore_rect` right when drag starts.
                if drag.started_tiled {
                    let (min_w, min_h) = self.windows[idx].min_size_in(work);
                    let mut r = self.windows[idx].restore_rect;
                    r.w = r.w.clamp(min_w, work.w.max(min_w));
                    r.h = r.h.clamp(min_h, work.h.max(min_h));
                    let old_w = old_win_rect.w.max(1) as i64;
                    let scaled_off = ((drag.offset_x as i64) * (r.w as i64)) / old_w;
                    drag.offset_x = scaled_off.clamp(24, (r.w as i64).saturating_sub(96).max(24)) as i32;
                    drag.offset_y = drag.offset_y.clamp(4, WINDOW_HEADER_H - 4);
                    drag.started_tiled = false;

                    let dark = self.theme.is_dark();
                    let win = &mut self.windows[idx];
                    win.tile = Tile::Floating;
                    win.restore_tile = Tile::Floating;
                    win.rect.w = r.w;
                    win.rect.h = r.h;
                    win.reconfigure();
                    let wid = win.id;
                    let ev = win.configure_event(dark);
                    self.push_surface_event(wid, ev);
                }

                let win_w = self.windows[idx].rect.w as i32;
                let win_h = self.windows[idx].rect.h as i32;
                let keep_x = 96.min(win_w.max(32));
                let min_x = desktop.x - win_w + keep_x;
                let max_x = desktop.right() - keep_x;
                let mut new_x = (nx - drag.offset_x).clamp(min_x, max_x.max(min_x));
                if (new_x - work.x).abs() <= EDGE_MAGNET_PX {
                    new_x = work.x;
                } else if ((new_x + win_w) - work.right()).abs() <= EDGE_MAGNET_PX {
                    new_x = work.right() - win_w;
                }

                let min_y = desktop.y;
                let max_y = (desktop.bottom() - WINDOW_HEADER_H).max(min_y);
                let mut new_y = (ny - drag.offset_y).clamp(min_y, max_y);
                if (new_y - work.y).abs() <= EDGE_MAGNET_PX {
                    new_y = work.y;
                } else if ((new_y + win_h) - work.bottom()).abs() <= EDGE_MAGNET_PX {
                    new_y = (work.bottom() - win_h).clamp(min_y, max_y);
                }

                let next_preview = if !out_rect.is_empty() && nx <= out_rect.x + 6 {
                    Some(Tile::Left)
                } else if !out_rect.is_empty() && nx >= out_rect.right().saturating_sub(7) {
                    Some(Tile::Right)
                } else if !out_rect.is_empty() && ny <= out_rect.y + 4 {
                    Some(Tile::Maximized)
                } else {
                    None
                };

                if next_preview != drag.snap_preview {
                    if let Some(old_tile) = drag.snap_preview {
                        let r = self.snap_preview_rect_at(old_tile, nx, ny);
                        self.mark_desktop_damage(r.inset(-6));
                    }
                    if let Some(new_tile) = next_preview {
                        let r = self.snap_preview_rect_at(new_tile, nx, ny);
                        self.mark_desktop_damage(r.inset(-6));
                    }
                    drag.snap_preview = next_preview;
                }

                self.dragging = Some(drag);
                if new_x != old_win_rect.x || new_y != old_win_rect.y || self.windows[idx].rect.w != old_win_rect.w {
                    self.windows[idx].rect.x = new_x;
                    self.windows[idx].rect.y = new_y;
                    if self.windows[idx].tile == Tile::Floating {
                        self.windows[idx].restore_rect = self.windows[idx].rect;
                    }
                    let new_scale = self.scale_for_rect(self.windows[idx].rect);
                    if self.windows[idx].scale_pct != new_scale {
                        self.windows[idx].scale_pct = new_scale;
                        self.windows[idx].reconfigure();
                        let wid = self.windows[idx].id;
                        let ev = self.windows[idx].configure_event(self.theme.is_dark());
                        self.push_surface_event(wid, ev);
                    }
                    let new_dmg = Self::window_damage_rect(&self.windows[idx]);
                    self.a11y_dirty = true;
                    self.mark_desktop_damage(old_dmg);
                    self.mark_desktop_damage(new_dmg);
                }
            }
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 3. Active pointer capture on a client surface (routes ALL motion to `wid`, even outside `win.rect`!).
        if let Some(wid) = self.captured_surface {
            if let Some(rect) = self
                .window(wid)
                .filter(|w| w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login))
                .map(|w| w.rect)
            {
                let mods = self.keyboard.mods();
                self.push_surface_event(wid, UiEvent::PointerMove { x: nx - rect.x, y: ny - rect.y, mods });
                self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
                return;
            } else {
                self.captured_surface = None;
                self.captured_buttons = 0;
            }
        }

        // 4. Armed chrome press capture (dock icon, window header control, or post-dismiss swallow).
        if self.dismiss_swallow_buttons != 0 {
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }
        if !self.locked && self.pressed_dock.is_some() {
            let next_dock_hov = self.dock_item_at(nx, ny);
            if next_dock_hov != self.hovered_dock {
                self.hovered_dock = next_dock_hov;
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
            }
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }
        if !self.locked && self.pressed_win_ctrl.is_some() {
            let next_ctrl_hov = self.win_ctrl_at(nx, ny);
            if next_ctrl_hov != self.hovered_win_ctrl {
                if let Some((old_wid, _)) = self.hovered_win_ctrl
                    && let Some(w) = self.window(old_wid)
                {
                    let hr = w.chrome_rects().header;
                    self.mark_desktop_damage(hr);
                }
                if let Some((new_wid, _)) = next_ctrl_hov
                    && let Some(w) = self.window(new_wid)
                {
                    let hr = w.chrome_rects().header;
                    self.mark_desktop_damage(hr);
                }
                self.hovered_win_ctrl = next_ctrl_hov;
            }
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 5. Command Prism modal overlay: strict isolation (never leaks to windows underneath).
        if !self.locked && self.prism_open {
            self.set_hovered_surface(None);
            self.hovered_resize_edge = None;
            let esc_hov = self.last_prism_hits.esc_rect.contains(nx, ny);
            let mut prism_dirty = esc_hov != self.hovered_prism_esc;
            self.hovered_prism_esc = esc_hov;
            if let Some(row_idx) = self.last_prism_hits.rows.iter().position(|r| r.contains(nx, ny))
                && row_idx != self.prism_selected
            {
                self.prism_selected = row_idx;
                prism_dirty = true;
            }
            if prism_dirty {
                let dmg = self.prism_damage_rect();
                self.mark_desktop_damage(dmg);
            }
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 6. Active Dock Popover: strict isolation (handles slider/scrollbar drags & hover, never leaks).
        if !self.locked
            && let Some(pop) = self.active_popover
        {
            self.set_hovered_surface(None);
            self.hovered_resize_edge = None;
            match pop {
                ActivePopover::Audio => {
                    let prev_hov = self.audio_slider.hovered;
                    let ev = self.audio_slider.pointer_move(nx, ny, self.last_audio_hits.slider_rect);
                    let mut pop_dirty = prev_hov != self.audio_slider.hovered;
                    if let SliderEvent::Changed(v) = ev {
                        self.telemetry.audio_pct = v;
                        self.pending_audio_volume = Some(v);
                        self.a11y_dirty = true;
                        pop_dirty = true;
                        if let Some(dock_rect) = self.dock_damage_rect() {
                            self.mark_desktop_damage(dock_rect);
                        }
                    }
                    if !self.audio_slider.dragging {
                        pop_dirty |= self.audio_mute_btn.pointer_move(nx, ny, self.last_audio_hits.mute_rect);
                        pop_dirty |= self.audio_settings_btn.pointer_move(nx, ny, self.last_audio_hits.settings_rect);
                    }
                    if pop_dirty {
                        self.damage_active_popover();
                    }
                }
                ActivePopover::Clock => {
                    if self.clock_theme_btn.pointer_move(nx, ny, self.last_clock_hits.theme_rect) {
                        self.damage_active_popover();
                    }
                }
                ActivePopover::Network => {
                    if self.net_settings_btn.pointer_move(nx, ny, self.last_net_hits.settings_rect) {
                        self.damage_active_popover();
                    }
                }
                ActivePopover::CapShield => {
                    let prev_sb_hov = self.cap_scrollbar.hovered;
                    let mut pop_dirty = false;
                    if !self.last_popover_hits.scrollbar_rect.is_empty() {
                        if let ScrollbarEvent::Scrolled(_) = self.cap_scrollbar.pointer_move(nx, ny, self.last_popover_hits.scrollbar_rect)
                        {
                            self.a11y_dirty = true;
                            pop_dirty = true;
                        }
                        pop_dirty |= prev_sb_hov != self.cap_scrollbar.hovered;
                    }
                    if !self.cap_scrollbar.dragging {
                        let hovered = self.last_popover_hits.revoke_buttons.iter().position(|(_, r)| r.contains(nx, ny));
                        if hovered != self.hovered_revoke {
                            self.hovered_revoke = hovered;
                            pop_dirty = true;
                        }
                    }
                    if pop_dirty {
                        self.damage_active_popover();
                    }
                }
            }
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 7. Bottom Telemetry Rail hover & isolation.
        let over_dock = !self.locked && self.primary_dock_layout().is_some_and(|dl| dl.dock.contains(nx, ny));
        if !self.locked {
            let next_dock_hov = if over_dock { self.dock_item_at(nx, ny) } else { None };
            if next_dock_hov != self.hovered_dock {
                self.hovered_dock = next_dock_hov;
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
            }
        }
        if over_dock {
            self.set_hovered_surface(None);
            self.hovered_resize_edge = None;
            if let Some((old_wid, _)) = self.hovered_win_ctrl.take()
                && let Some(w) = self.window(old_wid)
            {
                let hr = w.chrome_rects().header;
                self.mark_desktop_damage(hr);
            }
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 8. Window header controls & 8-edge resize band hover.
        let next_ctrl_hov = self.win_ctrl_at(nx, ny);
        if next_ctrl_hov != self.hovered_win_ctrl {
            if let Some((old_wid, _)) = self.hovered_win_ctrl
                && let Some(w) = self.window(old_wid)
            {
                let hr = w.chrome_rects().header;
                self.mark_desktop_damage(hr);
            }
            if let Some((new_wid, _)) = next_ctrl_hov
                && let Some(w) = self.window(new_wid)
            {
                let hr = w.chrome_rects().header;
                self.mark_desktop_damage(hr);
            }
            self.hovered_win_ctrl = next_ctrl_hov;
        }

        let next_resize = if next_ctrl_hov.is_none() { self.resize_edge_at(nx, ny) } else { None };
        self.hovered_resize_edge = next_resize;
        if next_resize.is_some() {
            self.set_hovered_surface(None);
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 9. Forward pointer motion to topmost visible window under cursor, updating hover/leave.
        if let Some((wid, rect)) = self.window_at(nx, ny).map(|w| (w.id, w.rect)) {
            self.set_hovered_surface(Some(wid));
            let mods = self.keyboard.mods();
            self.push_surface_event(wid, UiEvent::PointerMove { x: nx - rect.x, y: ny - rect.y, mods });
        } else {
            self.set_hovered_surface(None);
        }
        self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
    }

    /// Apply relative pointer motion `(dx, dy)`.
    pub fn handle_pointer_rel(&mut self, dx: i32, dy: i32, hw_cursor: bool) {
        let nx = self.cursor_x.saturating_add(dx);
        let ny = self.cursor_y.saturating_add(dy);
        self.handle_pointer_move(nx, ny, hw_cursor);
    }

    /// Apply normalized absolute pointer coordinates (`0..=32767`).
    pub fn handle_pointer_abs(&mut self, norm_x: u16, norm_y: u16, hw_cursor: bool) {
        let bounds = self.desktop_bounds();
        if bounds.is_empty() {
            return;
        }
        let x = bounds.x + ((u64::from(norm_x.min(32767)) * u64::from(bounds.w.saturating_sub(1))) / 32767) as i32;
        let y = bounds.y + ((u64::from(norm_y.min(32767)) * u64::from(bounds.h.saturating_sub(1))) / 32767) as i32;
        self.handle_pointer_move(x, y, hw_cursor);
    }

    /// Handle pointer button press or release (`button`: `BTN_LEFT = 1`, `BTN_RIGHT = 2`, ...).
    pub fn handle_pointer_button(&mut self, button: u16, pressed: bool, now_ns: u64) -> ShellAction {
        self.set_uptime_secs(self.uptime_secs.max(now_ns / 1_000_000_000));
        let (px, py) = (self.cursor_x, self.cursor_y);
        let mods = self.keyboard.mods();
        let old_cursor_rect = cursor_damage_rect(px, py, self.active_cursor);

        // 0. Swallow matching release for any button that dismissed an overlay or hit chrome padding.
        if !pressed && (self.dismiss_swallow_buttons & button_bit(button)) != 0 {
            self.dismiss_swallow_buttons &= !button_bit(button);
            return ShellAction::default();
        }

        // 1. Active window resize release/consumption.
        if let Some(rs) = self.resizing {
            if button == BTN_LEFT && !pressed {
                self.resizing = None;
                if let Some(w) = self.window(rs.window_id) {
                    let dmg = Self::window_damage_rect(w);
                    self.mark_desktop_damage(dmg);
                }
                self.sync_cursor_shape(true, old_cursor_rect, false);
            }
            return ShellAction::default();
        }

        // 2. Active window drag release/consumption.
        if let Some(drag) = self.dragging {
            if button == BTN_LEFT && !pressed {
                self.dragging = None;
                if let Some(tile) = drag.snap_preview {
                    let pr = self.snap_preview_rect_at(tile, px, py);
                    self.mark_desktop_damage(pr.inset(-6));
                    self.tile_window(drag.window_id, tile, now_ns);
                } else if drag.moved
                    && let Some(w) = self.window(drag.window_id)
                {
                    let dmg = Self::window_damage_rect(w);
                    self.mark_desktop_damage(dmg);
                }
                self.sync_cursor_shape(true, old_cursor_rect, false);
            }
            return ShellAction::default();
        }

        // 3. Active pointer capture on a client surface (delivers ALL presses/releases until all buttons up).
        if let Some(wid) = self.captured_surface {
            if let Some(rect) = self
                .window(wid)
                .filter(|w| w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login))
                .map(|w| w.rect)
            {
                let bit = button_bit(button);
                if pressed {
                    self.captured_buttons |= bit;
                    self.push_surface_event(wid, UiEvent::PointerButton { button, pressed: true, x: px - rect.x, y: py - rect.y, mods });
                } else {
                    self.captured_buttons &= !bit;
                    self.push_surface_event(wid, UiEvent::PointerButton { button, pressed: false, x: px - rect.x, y: py - rect.y, mods });
                    if self.captured_buttons == 0 {
                        self.captured_surface = None;
                        let over_dock = !self.locked && self.primary_dock_layout().is_some_and(|dl| dl.dock.contains(px, py));
                        let under = if over_dock { None } else { self.window_at(px, py).map(|w| w.id) };
                        if under != Some(wid) {
                            self.push_surface_event(wid, UiEvent::PointerLeave);
                        }
                        self.hovered_surface = under;
                    }
                }
                return ShellAction::default();
            } else {
                self.captured_surface = None;
                self.captured_buttons = 0;
            }
        }

        // 4. Armed chrome press-capture-release-inside: Window header buttons.
        if let Some((wid, ctrl)) = self.pressed_win_ctrl {
            if button == BTN_LEFT && !pressed {
                self.pressed_win_ctrl = None;
                if let Some(w) = self.window(wid) {
                    let hr = w.chrome_rects().header;
                    self.mark_desktop_damage(hr);
                }
                if self.win_ctrl_at(px, py) == Some((wid, ctrl))
                    && let Some(tile) = self.window(wid).map(|w| w.tile)
                {
                    match ctrl {
                        WindowCtrl::Minimize => {
                            self.tile_window(wid, Tile::Minimized, now_ns);
                        }
                        WindowCtrl::Split => {
                            let next_tile = match tile {
                                Tile::Left => Tile::Right,
                                Tile::Right => Tile::Floating,
                                _ => Tile::Left,
                            };
                            self.tile_window(wid, next_tile, now_ns);
                        }
                        WindowCtrl::Expand => {
                            let next_tile = if tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                            self.tile_window(wid, next_tile, now_ns);
                        }
                        WindowCtrl::Close => {
                            if let Some(w) = self.windows.iter_mut().find(|w| w.id == wid) {
                                w.pending_close = true;
                            }
                            self.push_surface_event(wid, UiEvent::Close);
                        }
                    }
                }
            }
            return ShellAction::default();
        }

        // 5. Armed chrome press-capture-release-inside: Bottom Telemetry Rail icons.
        if let Some(item) = self.pressed_dock {
            if button == BTN_LEFT && !pressed {
                self.pressed_dock = None;
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
                if !self.locked && self.dock_item_at(px, py) == Some(item) {
                    match item {
                        DockHover::App(0) => self.toggle_prism(now_ns),
                        DockHover::App(1) => return self.dock_toggle_or_launch_app("terminal", now_ns),
                        DockHover::App(2) => return self.dock_toggle_or_launch_app("files", now_ns),
                        DockHover::App(3) => return self.dock_toggle_or_launch_app("settings", now_ns),
                        DockHover::ExtraApp(idx) => {
                            let extra = collect_dock_extra_apps(&self.windows, &self.installed_apps, self.prism_open);
                            if let Some((app_id, _, _, _)) = extra.get(idx) {
                                return self.dock_toggle_or_launch_app(app_id, now_ns);
                            }
                        }
                        DockHover::Clock => self.toggle_popover(ActivePopover::Clock),
                        DockHover::Network => self.toggle_popover(ActivePopover::Network),
                        DockHover::Audio => self.toggle_popover(ActivePopover::Audio),
                        DockHover::Shield => self.toggle_popover(ActivePopover::CapShield),
                        _ => {}
                    }
                }
            }
            return ShellAction::default();
        }

        // 6. Command Prism modal overlay: consumes ALL buttons; click-outside closes & consumes.
        if !self.locked && self.prism_open {
            if pressed {
                if !self.last_prism_hits.card.contains(px, py) {
                    self.dismiss_swallow_buttons |= button_bit(button);
                    self.close_prism();
                    return ShellAction::default();
                }
                if button == BTN_LEFT {
                    if self.last_prism_hits.esc_rect.contains(px, py) {
                        self.pressed_prism_esc = true;
                        let dmg = self.prism_damage_rect();
                        self.mark_desktop_damage(dmg);
                    } else if let Some(row_idx) = self.last_prism_hits.rows.iter().position(|r| r.contains(px, py)) {
                        self.pressed_prism_row = Some(row_idx);
                        self.prism_selected = row_idx;
                        let dmg = self.prism_damage_rect();
                        self.mark_desktop_damage(dmg);
                    }
                }
            } else if button == BTN_LEFT {
                let was_esc = core::mem::take(&mut self.pressed_prism_esc);
                let was_row = self.pressed_prism_row.take();
                if was_esc && self.last_prism_hits.esc_rect.contains(px, py) {
                    self.close_prism();
                } else if let Some(idx) = was_row
                    && self.last_prism_hits.rows.get(idx).is_some_and(|r| r.contains(px, py))
                {
                    self.prism_selected = idx;
                    return self.execute_prism_selection(now_ns);
                } else {
                    let dmg = self.prism_damage_rect();
                    self.mark_desktop_damage(dmg);
                }
            }
            return ShellAction::default();
        }

        // 7. Active Dock Popover: consumes ALL buttons; clicking another Dock popover tile
        //    switches cleanly in one click, while clicking anywhere else outside closes & consumes.
        if !self.locked
            && let Some(pop) = self.active_popover
        {
            if button == BTN_LEFT
                && pressed
                && let Some(dock_item) = self.dock_item_at(px, py)
                && matches!(dock_item, DockHover::Clock | DockHover::Network | DockHover::Audio | DockHover::Shield)
            {
                self.pressed_dock = Some(dock_item);
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
                return ShellAction::default();
            }
            match pop {
                ActivePopover::Audio => {
                    if button == BTN_LEFT && pressed {
                        if self.last_audio_hits.slider_rect.contains(px, py) {
                            if self.telemetry.audio_muted {
                                self.telemetry.audio_muted = false;
                                self.pending_mute_action = 1;
                            }
                            if let SliderEvent::Changed(v) = self.audio_slider.pointer_down(px, py, self.last_audio_hits.slider_rect) {
                                self.telemetry.audio_pct = v;
                                self.pending_audio_volume = Some(v);
                                self.a11y_dirty = true;
                            }
                            self.damage_active_popover();
                            if let Some(dock_rect) = self.dock_damage_rect() {
                                self.mark_desktop_damage(dock_rect);
                            }
                        } else if self.audio_mute_btn.pointer_down(px, py, self.last_audio_hits.mute_rect)
                            || self.audio_settings_btn.pointer_down(px, py, self.last_audio_hits.settings_rect)
                        {
                            self.damage_active_popover();
                        } else if !self.last_audio_hits.panel.contains(px, py) {
                            self.dismiss_swallow_buttons |= button_bit(button);
                            self.close_popover();
                        }
                    } else if button == BTN_LEFT && !pressed {
                        if self.audio_slider.dragging {
                            if let SliderEvent::Committed(v) = self.audio_slider.pointer_up(px, py, self.last_audio_hits.slider_rect) {
                                self.telemetry.audio_pct = v;
                                self.pending_audio_volume = Some(v);
                                self.a11y_dirty = true;
                            }
                            self.damage_active_popover();
                            if let Some(dock_rect) = self.dock_damage_rect() {
                                self.mark_desktop_damage(dock_rect);
                            }
                        }
                        if self.audio_mute_btn.pointer_up(px, py, self.last_audio_hits.mute_rect) {
                            self.telemetry.audio_muted = !self.telemetry.audio_muted;
                            self.pending_mute_action = if self.telemetry.audio_muted { 2 } else { 1 };
                            self.a11y_dirty = true;
                            self.damage_active_popover();
                            if let Some(dock_rect) = self.dock_damage_rect() {
                                self.mark_desktop_damage(dock_rect);
                            }
                        } else if self.audio_settings_btn.pointer_up(px, py, self.last_audio_hits.settings_rect) {
                            self.close_popover();
                            return self.launch_settings_sub("settings:audio");
                        } else {
                            self.damage_active_popover();
                        }
                    } else if pressed && !self.last_audio_hits.panel.contains(px, py) {
                        self.dismiss_swallow_buttons |= button_bit(button);
                        self.close_popover();
                    }
                }
                ActivePopover::Clock => {
                    if button == BTN_LEFT && pressed {
                        if self.clock_theme_btn.pointer_down(px, py, self.last_clock_hits.theme_rect) {
                            self.damage_active_popover();
                        } else if !self.last_clock_hits.panel.contains(px, py) {
                            self.dismiss_swallow_buttons |= button_bit(button);
                            self.close_popover();
                        }
                    } else if button == BTN_LEFT && !pressed {
                        if self.clock_theme_btn.pointer_up(px, py, self.last_clock_hits.theme_rect) {
                            self.toggle_theme();
                            let act = ShellAction { toggle_theme: true, ..Default::default() };
                            self.queue_shell_action(act.clone());
                            return act;
                        }
                        self.damage_active_popover();
                    } else if pressed && !self.last_clock_hits.panel.contains(px, py) {
                        self.dismiss_swallow_buttons |= button_bit(button);
                        self.close_popover();
                    }
                }
                ActivePopover::Network => {
                    if button == BTN_LEFT && pressed {
                        if self.net_settings_btn.pointer_down(px, py, self.last_net_hits.settings_rect) {
                            self.damage_active_popover();
                        } else if !self.last_net_hits.panel.contains(px, py) {
                            self.dismiss_swallow_buttons |= button_bit(button);
                            self.close_popover();
                        }
                    } else if button == BTN_LEFT && !pressed {
                        if self.net_settings_btn.pointer_up(px, py, self.last_net_hits.settings_rect) {
                            self.close_popover();
                            return self.launch_settings_sub("settings:network");
                        }
                        self.damage_active_popover();
                    } else if pressed && !self.last_net_hits.panel.contains(px, py) {
                        self.dismiss_swallow_buttons |= button_bit(button);
                        self.close_popover();
                    }
                }
                ActivePopover::CapShield => {
                    if button == BTN_LEFT && pressed {
                        if !self.last_popover_hits.scrollbar_rect.is_empty() && self.last_popover_hits.scrollbar_rect.contains(px, py) {
                            if let ScrollbarEvent::Scrolled(_) =
                                self.cap_scrollbar.pointer_down(px, py, self.last_popover_hits.scrollbar_rect)
                            {
                                self.a11y_dirty = true;
                            }
                            self.damage_active_popover();
                        } else if let Some(&(gid, _)) = self.last_popover_hits.revoke_buttons.iter().find(|(_, r)| r.contains(px, py)) {
                            self.pressed_revoke = Some(gid);
                            self.damage_active_popover();
                        } else if !self.last_popover_hits.bounds.contains(px, py) {
                            self.dismiss_swallow_buttons |= button_bit(button);
                            self.close_popover();
                        }
                    } else if button == BTN_LEFT && !pressed {
                        if self.cap_scrollbar.dragging {
                            self.cap_scrollbar.pointer_up(px, py, self.last_popover_hits.scrollbar_rect);
                            self.damage_active_popover();
                        }
                        if let Some(gid) = self.pressed_revoke.take() {
                            self.damage_active_popover();
                            if self.last_popover_hits.revoke_buttons.iter().any(|(id, r)| *id == gid && r.contains(px, py)) {
                                let act = ShellAction { revoke_grant_id: Some(gid), ..Default::default() };
                                self.queue_shell_action(act.clone());
                                return act;
                            }
                        }
                    } else if pressed && !self.last_popover_hits.bounds.contains(px, py) {
                        self.dismiss_swallow_buttons |= button_bit(button);
                        self.close_popover();
                    }
                }
            }
            return ShellAction::default();
        }

        // 8. Bottom Telemetry Rail hit-testing: consumes ALL buttons (left/right/middle, press/release).
        if !self.locked
            && let Some(dl) = self.primary_dock_layout()
            && dl.dock.contains(px, py)
        {
            if button == BTN_LEFT && pressed {
                self.pressed_dock = self.dock_item_at(px, py);
                if self.pressed_dock.is_none() {
                    self.dismiss_swallow_buttons |= button_bit(button);
                }
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
            } else if pressed {
                self.dismiss_swallow_buttons |= button_bit(button);
            }
            return ShellAction::default();
        }

        // 9. Unlocked left-click: 8-edge resize, window header controls (press-capture), header drag, or body click.
        if !self.locked && button == BTN_LEFT && pressed {
            self.tab_cycle = None;
            if let Some((wid, edge)) = self.resize_edge_at(px, py) {
                self.focus_window(wid);
                if let Some(rect) = self.window(wid).map(|w| w.rect) {
                    self.resizing = Some(ResizeState { window_id: wid, edge, start_px: px, start_py: py, orig_rect: rect });
                    self.set_hovered_surface(None);
                }
                return ShellAction::default();
            }

            if let Some((wid, rect, tile, chrome)) = self.window_at(px, py).map(|w| (w.id, w.rect, w.tile, w.chrome_rects())) {
                self.focus_window(wid);
                if chrome.header.contains(px, py) {
                    let ctrl = if chrome.close.contains(px, py) {
                        Some(WindowCtrl::Close)
                    } else if chrome.expand.contains(px, py) {
                        Some(WindowCtrl::Expand)
                    } else if chrome.split.contains(px, py) {
                        Some(WindowCtrl::Split)
                    } else if chrome.minimize.contains(px, py) {
                        Some(WindowCtrl::Minimize)
                    } else {
                        None
                    };
                    if let Some(c) = ctrl {
                        self.pressed_win_ctrl = Some((wid, c));
                        self.hovered_win_ctrl = Some((wid, c));
                        self.mark_desktop_damage(chrome.header);
                        return ShellAction::default();
                    }
                    // Double-clicking header (with <= 6 px spatial drift) toggles Maximize / Restore.
                    if let Some((prev_wid, prev_ns, prev_x, prev_y)) = self.last_header_click
                        && prev_wid == wid
                        && now_ns.saturating_sub(prev_ns) <= HEADER_DBLCLICK_NS
                        && (px - prev_x).abs() <= HEADER_DBLCLICK_DIST_PX
                        && (py - prev_y).abs() <= HEADER_DBLCLICK_DIST_PX
                    {
                        self.last_header_click = None;
                        let next_tile = if tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                        self.tile_window(wid, next_tile, now_ns);
                        return ShellAction::default();
                    }
                    self.last_header_click = Some((wid, now_ns, px, py));
                    self.dragging = Some(DragState {
                        window_id: wid,
                        offset_x: px - rect.x,
                        offset_y: py - rect.y,
                        start_px: px,
                        start_py: py,
                        started_tiled: tile != Tile::Floating,
                        moved: false,
                        snap_preview: None,
                    });
                    return ShellAction::default();
                }

                // Client surface body click: start pointer capture!
                self.captured_surface = Some(wid);
                self.captured_buttons = button_bit(button);
                self.hovered_surface = Some(wid);
                self.push_surface_event(wid, UiEvent::PointerButton { button, pressed: true, x: px - rect.x, y: py - rect.y, mods });
                return ShellAction::default();
            }
            return ShellAction::default();
        }

        // 10. Non-left buttons (right/middle) or locked-mode login clicks.
        if let Some((wid, rect)) = self.window_at(px, py).map(|w| (w.id, w.rect)) {
            if pressed {
                self.focus_window(wid);
                self.captured_surface = Some(wid);
                self.captured_buttons |= button_bit(button);
                self.hovered_surface = Some(wid);
            }
            self.push_surface_event(wid, UiEvent::PointerButton { button, pressed, x: px - rect.x, y: py - rect.y, mods });
        }
        ShellAction::default()
    }

    /// Handle pointer scroll wheel deltas `(dx, dy)` in discrete detents (`1` detent = `120`).
    pub fn handle_pointer_wheel(&mut self, dx: i32, dy: i32) {
        self.handle_pointer_wheel_inner(
            dx,
            dy,
            dx.saturating_mul(120).clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            dy.saturating_mul(120).clamp(i16::MIN as i32, i16::MAX as i32) as i16,
        );
    }

    /// Handle high-resolution pointer wheel deltas in `1/120` detent units.
    pub fn handle_pointer_wheel_120(&mut self, dx_120: i32, dy_120: i32) {
        self.handle_pointer_wheel_inner(
            dx_120 / 120,
            dy_120 / 120,
            dx_120.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
            dy_120.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
        );
    }

    fn handle_pointer_wheel_inner(&mut self, dx: i32, dy: i32, dx_120: i16, dy_120: i16) {
        if dx == 0 && dy == 0 && dx_120 == 0 && dy_120 == 0 {
            return;
        }
        // Strict overlay & dock isolation: never leak scroll wheel through Prism, popovers, or Dock!
        if !self.locked {
            if self.prism_open {
                return;
            }
            if let Some(pop) = self.active_popover {
                match pop {
                    ActivePopover::CapShield => {
                        if let ScrollbarEvent::Scrolled(_) = self.cap_scrollbar.wheel(dy, CAP_SCROLL_STEP_PX) {
                            self.hovered_revoke = None;
                            self.a11y_dirty = true;
                            self.damage_active_popover();
                        }
                    }
                    ActivePopover::Audio => {
                        if let SliderEvent::Changed(v) = self.audio_slider.wheel(dy) {
                            self.telemetry.audio_pct = v;
                            self.pending_audio_volume = Some(v);
                            self.a11y_dirty = true;
                            self.damage_active_popover();
                            if let Some(dock_rect) = self.dock_damage_rect() {
                                self.mark_desktop_damage(dock_rect);
                            }
                        }
                    }
                    ActivePopover::Clock | ActivePopover::Network => {}
                }
                return;
            }
            if self.primary_dock_layout().is_some_and(|dl| dl.dock.contains(self.cursor_x, self.cursor_y)) {
                return;
            }
        }

        let mods = self.keyboard.mods();
        if let Some(wid) = self.window_at(self.cursor_x, self.cursor_y).map(|w| w.id) {
            self.push_surface_event(wid, UiEvent::PointerWheel { dx, dy, dx_120, dy_120, mods });
        }
    }

    /// Perform a semantic `silica.ui.A11y` action on a compositor-owned node ID.
    pub fn perform_a11y_action(&mut self, node_id: u32, action: A11yAction, now_ns: u64) -> Result<ShellAction, A11yError> {
        if self.a11y_dirty {
            self.rebuild_a11y();
        }
        let Some(&(_, target)) = self.a11y_targets.iter().find(|&&(id, _)| id == node_id) else {
            return Err(A11yError::UnknownNode);
        };
        match (target, action) {
            (A11yTarget::DockApp(0), A11yAction::Activate) => {
                self.toggle_prism(now_ns);
                Ok(ShellAction::default())
            }
            (A11yTarget::DockApp(1), A11yAction::Activate) => Ok(self.dock_toggle_or_launch_app("terminal", now_ns)),
            (A11yTarget::DockApp(2), A11yAction::Activate) => Ok(self.dock_toggle_or_launch_app("files", now_ns)),
            (A11yTarget::DockApp(3), A11yAction::Activate) => Ok(self.dock_toggle_or_launch_app("settings", now_ns)),
            (A11yTarget::DockExtraApp(idx), A11yAction::Activate) => {
                let extra = collect_dock_extra_apps(&self.windows, &self.installed_apps, self.prism_open);
                if let Some((app_id, _, _, _)) = extra.get(idx) {
                    Ok(self.dock_toggle_or_launch_app(app_id, now_ns))
                } else {
                    Ok(ShellAction::default())
                }
            }
            (A11yTarget::DockClock, A11yAction::Activate) => {
                self.toggle_popover(ActivePopover::Clock);
                Ok(ShellAction::default())
            }
            (A11yTarget::DockNetwork, A11yAction::Activate) => {
                self.toggle_popover(ActivePopover::Network);
                Ok(ShellAction::default())
            }
            (A11yTarget::DockAudio, A11yAction::Activate) => {
                self.toggle_popover(ActivePopover::Audio);
                Ok(ShellAction::default())
            }
            (A11yTarget::DockShield, A11yAction::Activate) => {
                self.toggle_popover(ActivePopover::CapShield);
                Ok(ShellAction::default())
            }
            (A11yTarget::RevokeGrant(grant_id), A11yAction::Activate) => {
                let act = ShellAction { revoke_grant_id: Some(grant_id), ..Default::default() };
                self.queue_shell_action(act.clone());
                self.damage_active_popover();
                Ok(act)
            }
            (A11yTarget::AudioMute, A11yAction::Activate) => {
                self.telemetry.audio_muted = !self.telemetry.audio_muted;
                self.pending_mute_action = if self.telemetry.audio_muted { 2 } else { 1 };
                self.a11y_dirty = true;
                self.damage_active_popover();
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
                Ok(ShellAction::default())
            }
            (A11yTarget::AudioSettings, A11yAction::Activate) => {
                self.close_popover();
                Ok(self.launch_settings_sub("settings:audio"))
            }
            (A11yTarget::ClockTheme, A11yAction::Activate) => {
                self.toggle_theme();
                let act = ShellAction { toggle_theme: true, ..Default::default() };
                self.queue_shell_action(act.clone());
                Ok(act)
            }
            (A11yTarget::NetworkSettings, A11yAction::Activate) => {
                self.close_popover();
                Ok(self.launch_settings_sub("settings:network"))
            }
            (A11yTarget::PrismDialog, A11yAction::Dismiss) => {
                self.close_prism();
                Ok(ShellAction::default())
            }
            (A11yTarget::PrismItem(idx), A11yAction::Activate) => {
                self.prism_selected = idx;
                Ok(self.execute_prism_selection(now_ns))
            }
            (A11yTarget::Popover, A11yAction::Dismiss) => {
                self.close_popover();
                Ok(ShellAction::default())
            }
            (A11yTarget::Window(wid), A11yAction::Focus | A11yAction::Activate) => {
                self.focus_window(wid);
                Ok(ShellAction::default())
            }
            (_, A11yAction::Focus) => {
                self.a11y.set_focus(Some(node_id));
                Ok(ShellAction::default())
            }
            _ => Err(A11yError::UnsupportedAction),
        }
    }

    /// Composite each disjoint dirty rectangle of `output_idx` into BGRA8888 framebuffer `fb`
    /// (with row stride `fb_stride` pixels), returning the list of output-local dirty [`Rect`]s
    /// that were updated (empty if no damage).
    pub fn compose_output_rects<F>(
        &mut self,
        output_idx: usize,
        fb: &mut [u32],
        fb_stride: u32,
        hw_cursor: bool,
        mut read_surface_row: F,
    ) -> Vec<Rect>
    where
        F: FnMut(u32, u32, u32, &mut [u32]) -> bool,
    {
        let Some(&out) = self.outputs.get(output_idx) else {
            return Vec::new();
        };
        let raw_rects = match self.damage.get_mut(output_idx) {
            Some(dt) => dt.take_rects(),
            None => return Vec::new(),
        };
        let out_bounds = Rect::new(0, 0, out.width, out.height);
        let dirty_rects: Vec<Rect> = raw_rects.into_iter().map(|r| r.intersect(out_bounds)).filter(|r| !r.is_empty()).collect();
        if dirty_rects.is_empty() {
            return Vec::new();
        }

        // 1. Ensure cached wallpaper matches (width, height, theme); NEVER rebuild per frame.
        self.ensure_wallpaper(out.width, out.height);
        if self.row_scratch.len() < out.width as usize {
            self.row_scratch.resize(out.width as usize, 0);
        }

        let th = theme(self.theme);
        let drag_snap = self.dragging.filter(|d| d.moved).and_then(|d| d.snap_preview.map(|t| (d.window_id, t)));
        let drag_snap_rect = drag_snap.map(|(wid, tile)| {
            let r = self.snap_preview_rect_at(tile, self.cursor_x, self.cursor_y);
            (wid, Rect::new(r.x - out.x, r.y - out.y, r.w, r.h))
        });
        let cursor_shape = self.effective_cursor();
        self.active_cursor = cursor_shape;

        let dock_local_damage = if out.primary && !self.locked {
            let total_h = (DOCK_RESERVE_H + DOCK_TOOLTIP_PAD).min(out.height);
            Rect::new(0, (out.height as i32) - (total_h as i32), out.width, total_h)
        } else {
            Rect::EMPTY
        };

        // Glass shows a blur of what lies within a halo beneath it. So a
        // change there changes the glass too: each damage rect first grows
        // into the glass it reaches. And a repaint of glass must sample only
        // layers composed beneath it in this pass, never what an earlier
        // frame left in `fb`: each damage rect is recomposed out to where the
        // halo reaches, and the ring outside the damage is put back after.
        let glass = self.glass_areas(&out, drag_snap_rect, dock_local_damage);
        let halo = backdrop_halo(GLASS_BLUR_RADIUS);
        let dirty_rects: Vec<Rect> = dirty_rects.into_iter().map(|d| glass_damage(d, &glass, halo, out_bounds)).collect();
        let mut ring_scratch = core::mem::take(&mut self.ring_scratch);
        let mut total_pixels = 0u64;
        for &damage in &dirty_rects {
            let dirty = glass_reach(damage, &glass, halo, out_bounds);
            let ring = dirty != damage;
            if ring {
                save_rect(fb, fb_stride, dirty, &mut ring_scratch);
            }
            {
                total_pixels = total_pixels.saturating_add(u64::from(dirty.w) * u64::from(dirty.h));

                // 2. Copy ONLY this dirty rectangle from the cached wallpaper into `fb`.
                if self.wallpaper.len() >= (out.width as usize).saturating_mul(out.height as usize)
                    && self.wallpaper_w == out.width
                    && self.wallpaper_h == out.height
                {
                    let w_stride = out.width as usize;
                    let d_stride = fb_stride as usize;
                    let x0 = dirty.x as usize;
                    let copy_w = dirty.w as usize;
                    for y in dirty.y..dirty.bottom() {
                        let y_u = y as usize;
                        let s_off = y_u * w_stride + x0;
                        let d_off = y_u * d_stride + x0;
                        if s_off + copy_w <= self.wallpaper.len() && d_off + copy_w <= fb.len() {
                            fb[d_off..d_off + copy_w].copy_from_slice(&self.wallpaper[s_off..s_off + copy_w]);
                        }
                    }
                } else {
                    let mut full_canvas = Canvas::new(fb, out.width, out.height, fb_stride);
                    full_canvas.fill_rect(dirty, th.canvas_bg_mid);
                }

                let mut base_canvas = Canvas::new(fb, out.width, out.height, fb_stride);
                let mut canvas = base_canvas.with_clip(dirty);

                // 3. Composite visible non-minimized windows in back-to-front layered z-order.
                for win in &self.windows {
                    if !win.visible || win.tile == Tile::Minimized {
                        continue;
                    }
                    if self.locked && win.role != SurfaceRole::Login {
                        continue;
                    }

                    // Translucent frosted-glass edge-snap preview card directly beneath the dragged window.
                    if let Some((drag_wid, snap_local)) = drag_snap_rect
                        && drag_wid == win.id
                        && !snap_local.intersect(dirty).is_empty()
                    {
                        self.blur_scratch.draw_glass_panel(&mut canvas, snap_local, WINDOW_CORNER_RADIUS, th, false);
                        fill_rounded_rect(
                            &mut canvas,
                            snap_local,
                            WINDOW_CORNER_RADIUS as f32,
                            th.accent_primary.with_alpha(if th.kind.is_dark() { 38 } else { 28 }),
                        );
                        stroke_rounded_rect(&mut canvas, snap_local, WINDOW_CORNER_RADIUS as f32, 1.5, th.accent_primary);
                    }

                    let wx = win.rect.x - out.x;
                    let wy = win.rect.y - out.y;
                    let win_local = Rect::new(wx, wy, win.rect.w, win.rect.h);
                    let is_dragging = self.dragging.is_some_and(|d| d.window_id == win.id && d.moved);
                    // Floating windows get 12 px sculpted corners & shadow; maximized/tiled get crisp 0 px corners.
                    let is_floating = win.role != SurfaceRole::Login && win.tile == Tile::Floating;
                    let win_radius: u32 = if is_floating { WINDOW_CORNER_RADIUS } else { 0 };

                    let win_outer_dirty = if is_floating { win_local.inset(-WINDOW_SHADOW_PAD) } else { win_local }.intersect(dirty);
                    if win_outer_dirty.is_empty() {
                        continue;
                    }

                    let drawn = win.drawn_rect();
                    let (vis_w, vis_h) = (drawn.w, drawn.h);
                    let surf_local = Rect::new(wx, wy, vis_w, vis_h);

                    if is_floating && win.width > 0 && win.height > 0 {
                        let (spread, dy, shadow_col) = if is_dragging {
                            (20, 8, th.shadow_ambient.with_alpha(th.shadow_ambient.a.saturating_add(28)))
                        } else if win.focused {
                            (16, 6, th.shadow_ambient)
                        } else {
                            (10, 4, th.shadow_ambient.with_alpha(th.shadow_ambient.a / 2))
                        };
                        draw_shadow(&mut canvas, surf_local, win_radius as f32, shadow_col, spread, dy);
                    }

                    let win_dirty = win_local.intersect(dirty);
                    if win_dirty.is_empty() || win.width == 0 || win.height == 0 {
                        continue;
                    }

                    // Skip dead `draw_glass_panel` over opaque client buffers: probe a couple of rows
                    // first and run backdrop blur ONLY when the client region actually has alpha < 255.
                    let surf_vis = surf_local.intersect(win_dirty);
                    for &gr in &win.glass_regions {
                        let g_local = Rect::new(wx.saturating_add(gr.x), wy.saturating_add(gr.y), gr.w, gr.h);
                        let g_clip = g_local.intersect(surf_vis);
                        if g_clip.is_empty() {
                            continue;
                        }
                        let gsx0 = (g_clip.x - wx) as u32;
                        let gw = g_clip.w as usize;
                        let sample_ys = [(g_clip.y - wy) as u32, (g_clip.y + (g_clip.h as i32) / 2 - wy) as u32];
                        let mut has_alpha = false;
                        for &sy in &sample_ys {
                            if read_surface_row(win.id, sy, gsx0, &mut self.row_scratch[..gw])
                                && self.row_scratch[..gw].iter().any(|&px| (px >> 24) < 255)
                            {
                                has_alpha = true;
                                break;
                            }
                        }
                        if has_alpha {
                            let mut g_canvas = canvas.with_clip(g_clip);
                            let extended = Rect::new(g_local.x, g_local.y, g_local.w, g_local.h.saturating_add(win_radius));
                            self.blur_scratch.draw_glass_panel(&mut g_canvas, extended, win_radius, th, false);
                        }
                    }

                    // Blit client surface pixels with analytical SDF rounded corners (floating only).
                    let blit_bounds = surf_local.intersect(win_dirty);
                    if blit_bounds.is_empty() {
                        continue;
                    }
                    let sx0 = (blit_bounds.x - wx) as u32;
                    let sy0 = (blit_bounds.y - wy) as u32;
                    let copy_w = blit_bounds.w as usize;
                    let d_stride = canvas.stride as usize;
                    let rad_i = (win_radius as i32) + 1;
                    let hx = (vis_w as f32) * 0.5;
                    let hy = (vis_h as f32) * 0.5;
                    let rf = (win_radius as f32).min(hx.min(hy));

                    for row in 0..blit_bounds.h {
                        let sy = sy0 + row;
                        let dy = (blit_bounds.y as usize) + (row as usize);
                        if !read_surface_row(win.id, sy, sx0, &mut self.row_scratch[..copy_w]) {
                            break;
                        }
                        let d_off = dy * d_stride + (blit_bounds.x as usize);
                        if d_off + copy_w > canvas.pixels.len() {
                            break;
                        }
                        let dst_row = &mut canvas.pixels[d_off..d_off + copy_w];
                        let in_corner_y = win_radius > 0 && ((sy as i32) < rad_i || (sy as i32) >= (vis_h as i32) - rad_i);
                        if !in_corner_y {
                            for (d, &s) in dst_row.iter_mut().zip(self.row_scratch[..copy_w].iter()) {
                                let a = (s >> 24) as u8;
                                if a == 255 {
                                    *d = s;
                                } else if a != 0 {
                                    *d = blend_pixel_linear(*d, Color::from_bgra_u32(s), 255);
                                }
                            }
                        } else {
                            let py = (sy as f32) + 0.5;
                            for (col, (d, &s)) in dst_row.iter_mut().zip(self.row_scratch[..copy_w].iter()).enumerate() {
                                let a = (s >> 24) as u8;
                                if a == 0 {
                                    continue;
                                }
                                let sx = sx0 + (col as u32);
                                let in_corner_x = (sx as i32) < rad_i || (sx as i32) >= (vis_w as i32) - rad_i;
                                if !in_corner_x {
                                    if a == 255 {
                                        *d = s;
                                    } else {
                                        *d = blend_pixel_linear(*d, Color::from_bgra_u32(s), 255);
                                    }
                                    continue;
                                }
                                let dist = sd_rounded_box((sx as f32) + 0.5, py, hx, hy, hx, hy, rf);
                                let cov = ((0.5 - dist).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
                                if cov == 0 {
                                    continue;
                                }
                                if cov == 255 && a == 255 {
                                    *d = s;
                                } else {
                                    *d = blend_pixel_linear(*d, Color::from_bgra_u32(s), cov);
                                }
                            }
                        }
                    }

                    // Crisp outer border rim ONLY for floating windows (no duplicate overdraw on tiled/maximized).
                    if is_floating {
                        let border_col = if is_dragging {
                            th.accent_primary
                        } else if win.focused {
                            th.accent_primary.with_alpha(150)
                        } else {
                            th.glass_border
                        };
                        stroke_rounded_rect(&mut canvas, surf_local, win_radius as f32, if is_dragging { 1.5 } else { 1.0 }, border_col);
                    }

                    // Instant zero-IPC hover & press feedback on window header controls `[min] [split] [expand] [x]`.
                    if win.role != SurfaceRole::Login {
                        let active_ctrl = self
                            .pressed_win_ctrl
                            .filter(|&(wid, c)| wid == win.id && self.hovered_win_ctrl == Some((wid, c)))
                            .map(|(_, c)| (c, true))
                            .or_else(|| {
                                if self.pressed_win_ctrl.is_none() {
                                    self.hovered_win_ctrl.filter(|&(wid, _)| wid == win.id).map(|(_, c)| (c, false))
                                } else {
                                    None
                                }
                            });
                        if let Some((ctrl, pressed)) = active_ctrl {
                            let chrome = win.chrome_rects();
                            let (btn_world, icon) = match ctrl {
                                WindowCtrl::Minimize => (chrome.minimize, Icon::Minimize),
                                WindowCtrl::Split => (chrome.split, Icon::Split),
                                WindowCtrl::Expand => {
                                    (chrome.expand, if win.tile != Tile::Floating { Icon::Restore } else { Icon::Expand })
                                }
                                WindowCtrl::Close => (chrome.close, Icon::Close),
                            };
                            let btn_local = Rect::new(btn_world.x - out.x, btn_world.y - out.y, btn_world.w, btn_world.h);
                            let (fill, icon_col) = match (ctrl, pressed) {
                                (WindowCtrl::Close, true) => (
                                    Color::rgb(
                                        th.status_danger.r.saturating_sub(24),
                                        th.status_danger.g.saturating_sub(24),
                                        th.status_danger.b.saturating_sub(24),
                                    ),
                                    Color::rgb(255, 255, 255),
                                ),
                                (WindowCtrl::Close, false) => (th.status_danger, Color::rgb(255, 255, 255)),
                                (_, true) => (th.accent_primary.with_alpha(72), th.accent_primary),
                                (_, false) => (th.accent_tint, th.accent_primary),
                            };
                            fill_rounded_rect(&mut canvas, btn_local, 6.0, fill);
                            draw_icon(&mut canvas, icon, btn_local.inset(5), icon_col);
                        }
                    }
                }

                // 4. Unlocked desktop chrome on primary output: Telemetry Rail, Active Popover, Command Prism.
                if out.primary && !self.locked {
                    let (date_month, date_day) = self.telemetry.date_parts();
                    let vis_pressed_dock = self.pressed_dock.filter(|p| self.hovered_dock == Some(*p));
                    let extra_owned = collect_dock_extra_apps(&self.windows, &self.installed_apps, self.prism_open);
                    let extra_views: Vec<DockAppView<'_>> = extra_owned
                        .iter()
                        .map(|(_, name, running, focused)| DockAppView { name: name.as_str(), running: *running, focused: *focused })
                        .collect();
                    let dock_state = build_dock_state_from(
                        &self.windows,
                        &self.telemetry,
                        self.grants.len(),
                        self.prism_open,
                        self.active_popover == Some(ActivePopover::CapShield),
                        self.hovered_dock,
                        vis_pressed_dock,
                        date_month,
                        date_day,
                        &extra_views,
                    );
                    let dock_layout = layout_dock(out.width, out.height, &dock_state);

                    if !dock_local_damage.intersect(dirty).is_empty() {
                        self.a11y_scratch.clear();
                        draw_dock(&mut canvas, &mut self.atlas, th, &dock_layout, &dock_state, &mut self.a11y_scratch);
                    }

                    // Active Dock Popover (translated to virtual desktop coordinates on hit storage!).
                    if let Some(pop) = self.active_popover {
                        self.a11y_scratch.clear();
                        match pop {
                            ActivePopover::CapShield => {
                                let grant_views: Vec<CapGrantView<'_>> = self
                                    .grants
                                    .iter()
                                    .map(|g| CapGrantView {
                                        grant_id: g.grant_id,
                                        app_name: g.app_name.as_str(),
                                        scope_label: g.scope_label.as_str(),
                                        revocable: g.revocable,
                                    })
                                    .collect();
                                let mut hits = draw_cap_popover_scrollable(
                                    &mut canvas,
                                    &mut self.atlas,
                                    th,
                                    dock_layout.shield.x,
                                    dock_layout.dock.y,
                                    &grant_views,
                                    self.hovered_revoke,
                                    &mut self.cap_scrollbar,
                                    &mut self.a11y_scratch,
                                );
                                translate_popover_hits(&mut hits, out.x, out.y);
                                self.last_popover_rect = hits.bounds;
                                self.last_popover_hits = hits;
                            }
                            ActivePopover::Audio => {
                                let mut hits = draw_audio_popover(
                                    &mut canvas,
                                    &mut self.atlas,
                                    th,
                                    dock_layout.audio.x + (dock_layout.audio.w as i32) / 2,
                                    dock_layout.dock.y,
                                    &self.audio_slider,
                                    self.telemetry.audio_muted,
                                    &self.audio_mute_btn,
                                    &self.audio_settings_btn,
                                    &mut self.a11y_scratch,
                                );
                                translate_audio_hits(&mut hits, out.x, out.y);
                                self.last_popover_rect = hits.panel;
                                self.last_audio_hits = hits;
                            }
                            ActivePopover::Clock => {
                                let uptime_str = format_uptime_label(self.uptime_secs);
                                let mut hits = draw_clock_popover(
                                    &mut canvas,
                                    &mut self.atlas,
                                    th,
                                    dock_layout.clock.x + (dock_layout.clock.w as i32) / 2,
                                    dock_layout.dock.y,
                                    &self.telemetry.clock_hm,
                                    &self.telemetry.date_short,
                                    &uptime_str,
                                    self.theme.is_dark(),
                                    &self.clock_theme_btn,
                                    &mut self.a11y_scratch,
                                );
                                translate_clock_hits(&mut hits, out.x, out.y);
                                self.last_popover_rect = hits.panel;
                                self.last_clock_hits = hits;
                            }
                            ActivePopover::Network => {
                                let mut hits = draw_network_popover(
                                    &mut canvas,
                                    &mut self.atlas,
                                    th,
                                    dock_layout.network.x + (dock_layout.network.w as i32) / 2,
                                    dock_layout.dock.y,
                                    &self.telemetry.net_label,
                                    self.telemetry.net_up,
                                    &self.net_settings_btn,
                                    &mut self.a11y_scratch,
                                );
                                translate_network_hits(&mut hits, out.x, out.y);
                                self.last_popover_rect = hits.panel;
                                self.last_net_hits = hits;
                            }
                        }
                    }

                    // Command Prism overlay (translated to virtual desktop coordinates!).
                    if self.prism_open {
                        let entries = self.filtered_prism_entries();
                        let items: Vec<PrismItem<'_>> = entries
                            .iter()
                            .map(|e| PrismItem {
                                category: e.category,
                                title: e.title.as_str(),
                                subtitle: e.subtitle.as_str(),
                                icon: e.icon,
                            })
                            .collect();
                        let sel = if items.is_empty() { 0 } else { self.prism_selected.min(items.len() - 1) };
                        self.a11y_scratch.clear();
                        let mut prism_hits = draw_command_prism_hits(
                            &mut canvas,
                            &mut self.atlas,
                            th,
                            out.width,
                            out.height,
                            &self.prism_query,
                            &items,
                            sel,
                            &mut self.a11y_scratch,
                        );
                        translate_prism_hits(&mut prism_hits, out.x, out.y);
                        self.last_prism_hits = prism_hits;
                    }
                }

                // 5. Software pointer cursor when hardware cursor plane is unavailable.
                if !hw_cursor && self.cursor_visible {
                    let cx = self.cursor_x - out.x;
                    let cy = self.cursor_y - out.y;
                    draw_software_cursor_shape(&mut canvas, cx, cy, cursor_shape);
                }
            }
            if ring {
                restore_ring(fb, fb_stride, dirty, damage, &ring_scratch);
            }
        }
        self.ring_scratch = ring_scratch;

        // Rebuild cached A11y tree ONLY when structural state changed (never on plain mouse moves!).
        if out.primary && self.a11y_dirty {
            self.rebuild_a11y();
        }

        self.stats.frames_rendered = self.stats.frames_rendered.saturating_add(1);
        self.stats.damage_pixels = self.stats.damage_pixels.saturating_add(total_pixels);
        dirty_rects
    }

    /// Composite all damaged regions of `output_idx` into BGRA8888 framebuffer `fb`, returning
    /// the bounding dirty [`Rect`] that was updated (or `None` if no damage).
    pub fn compose_output<F>(
        &mut self,
        output_idx: usize,
        fb: &mut [u32],
        fb_stride: u32,
        hw_cursor: bool,
        read_surface_row: F,
    ) -> Option<Rect>
    where
        F: FnMut(u32, u32, u32, &mut [u32]) -> bool,
    {
        let rects = self.compose_output_rects(output_idx, fb, fb_stride, hw_cursor, read_surface_row);
        if rects.is_empty() {
            return None;
        }
        let mut u = Rect::EMPTY;
        for r in rects {
            u = u.union(r);
        }
        (!u.is_empty()).then_some(u)
    }

    /// Rebuild the cached root accessibility tree and semantic target map from structural state.
    fn rebuild_a11y(&mut self) {
        self.a11y.clear();
        self.a11y_targets.clear();
        self.window_a11y_ids.clear();
        self.a11y_dirty = false;

        let Some(out) = self.primary_output() else {
            return;
        };
        let out_bounds = Rect::new(0, 0, out.width, out.height);

        // 1. Visible non-minimized windows.
        for win in &self.windows {
            if !win.visible || win.tile == Tile::Minimized {
                continue;
            }
            if self.locked && win.role != SurfaceRole::Login {
                continue;
            }
            // What the buffer draws (as for input), not the layout rect.
            let drawn = win.drawn_rect();
            let win_local = Rect::new(drawn.x - out.x, drawn.y - out.y, drawn.w, drawn.h);
            let vis_bounds = win_local.intersect(out_bounds);
            if !vis_bounds.is_empty() {
                let node_id = self.a11y.push(
                    A11yNode::new(0, Role::Window, win.title.clone(), win.app_id.clone(), vis_bounds)
                        .with_state(if win.focused { STATE_FOCUSED } else { 0 })
                        .with_actions(ACTION_FOCUS | ACTION_ACTIVATE),
                );
                self.a11y_targets.push((node_id, A11yTarget::Window(win.id)));
                self.window_a11y_ids.push((win.id, node_id));
            }
        }

        if self.locked {
            return;
        }

        // 2. Bottom Telemetry Rail Dock.
        let (date_month, date_day) = self.telemetry.date_parts();
        let extra_owned = collect_dock_extra_apps(&self.windows, &self.installed_apps, self.prism_open);
        let extra_views: Vec<DockAppView<'_>> = extra_owned
            .iter()
            .map(|(_, name, running, focused)| DockAppView { name: name.as_str(), running: *running, focused: *focused })
            .collect();
        let dock_state = build_dock_state_from(
            &self.windows,
            &self.telemetry,
            self.grants.len(),
            self.prism_open,
            self.active_popover == Some(ActivePopover::CapShield),
            None,
            None,
            date_month,
            date_day,
            &extra_views,
        );
        let dl = layout_dock(out.width, out.height, &dock_state);
        if !dl.dock.is_empty() {
            let dock_id = self.a11y.push(A11yNode::new(0, Role::Dock, "Telemetry Rail", "", dl.dock));
            const APP_NAMES: [&str; 4] = ["Command Prism", "Terminal", "Files", "Settings"];
            for (i, &name) in APP_NAMES.iter().enumerate() {
                let r = dl.apps[i];
                if r.is_empty() {
                    continue;
                }
                let is_focused = dock_state.focused_app == Some(i);
                let is_running = dock_state.running[i];
                let val = if is_focused {
                    "Focused"
                } else if is_running {
                    "Running"
                } else {
                    "Pinned"
                };
                let nid = self.a11y.push(
                    A11yNode::new(dock_id, Role::Button, name, val, r)
                        .with_state(if is_focused { STATE_SELECTED } else { 0 })
                        .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
                self.a11y_targets.push((nid, A11yTarget::DockApp(i)));
            }
            for i in 0..dl.extra_count.min(extra_views.len()) {
                let r = dl.extra_apps[i];
                if r.is_empty() {
                    continue;
                }
                let app = extra_views[i];
                let val = if app.focused {
                    "Focused"
                } else if app.running {
                    "Running"
                } else {
                    "Installed"
                };
                let nid = self.a11y.push(
                    A11yNode::new(dock_id, Role::Button, app.name, val, r)
                        .with_state(if app.focused { STATE_SELECTED } else { 0 })
                        .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
                self.a11y_targets.push((nid, A11yTarget::DockExtraApp(i)));
            }
            if !dl.clock.is_empty() {
                let nid = self.a11y.push(
                    A11yNode::new(
                        dock_id,
                        Role::Button,
                        "Clock",
                        format!("{} {} {}", dock_state.clock_hm, dock_state.date_month, dock_state.date_day),
                        dl.clock,
                    )
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS)
                    .with_state(STATE_LIVE),
                );
                self.a11y_targets.push((nid, A11yTarget::DockClock));
            }
            if !dl.network.is_empty() {
                let nid = self.a11y.push(
                    A11yNode::new(
                        dock_id,
                        Role::Button,
                        "Network",
                        if dock_state.net_up { format!("{} connected", dock_state.net_label) } else { String::from("Offline") },
                        dl.network,
                    )
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
                self.a11y_targets.push((nid, A11yTarget::DockNetwork));
            }
            if !dl.audio.is_empty() {
                let nid = self.a11y.push(
                    A11yNode::new(
                        dock_id,
                        Role::Button,
                        "Audio",
                        if dock_state.audio_muted { String::from("Muted") } else { format!("{}%", dock_state.audio_pct.min(100)) },
                        dl.audio,
                    )
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
                self.a11y_targets.push((nid, A11yTarget::DockAudio));
            }
            if !dl.shield.is_empty() {
                let nid = self.a11y.push(
                    A11yNode::new(dock_id, Role::Button, "Active Capabilities", format!("{} grants", dock_state.active_grants), dl.shield)
                        .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
                self.a11y_targets.push((nid, A11yTarget::DockShield));
            }
        }

        // 3. Active Dock Popover.
        if let Some(pop) = self.active_popover {
            let local_rect = |r: Rect| Rect::new(r.x - out.x, r.y - out.y, r.w, r.h).intersect(out_bounds);
            match pop {
                ActivePopover::CapShield => {
                    let b = local_rect(self.last_popover_hits.bounds);
                    if !b.is_empty() {
                        let pid = self.a11y.push(
                            A11yNode::new(0, Role::Popover, "Active Capabilities", format!("{} grants", self.grants.len()), b)
                                .with_actions(ACTION_DISMISS),
                        );
                        self.a11y_targets.push((pid, A11yTarget::Popover));
                        for &(gid, r) in &self.last_popover_hits.revoke_buttons {
                            let lr = local_rect(r);
                            if lr.is_empty() {
                                continue;
                            }
                            let label = self
                                .grants
                                .iter()
                                .find(|g| g.grant_id == gid)
                                .map(|g| (format!("Revoke {}", g.app_name), g.scope_label.clone()))
                                .unwrap_or_else(|| (String::from("Revoke"), String::new()));
                            let nid = self
                                .a11y
                                .push(A11yNode::new(pid, Role::Button, label.0, label.1, lr).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                            self.a11y_targets.push((nid, A11yTarget::RevokeGrant(gid)));
                        }
                    }
                }
                ActivePopover::Audio => {
                    let b = local_rect(self.last_audio_hits.panel);
                    if !b.is_empty() {
                        let val = if self.telemetry.audio_muted {
                            String::from("Muted")
                        } else {
                            format!("{}%", self.audio_slider.value.min(100))
                        };
                        let pid = self.a11y.push(A11yNode::new(0, Role::Popover, "Audio Output", &val, b).with_actions(ACTION_DISMISS));
                        self.a11y_targets.push((pid, A11yTarget::Popover));
                        let sr = local_rect(self.last_audio_hits.slider_rect);
                        if !sr.is_empty() {
                            self.a11y.push(A11yNode::new(pid, Role::Slider, "Master Volume", &val, sr).with_actions(ACTION_FOCUS));
                        }
                        let mr = local_rect(self.last_audio_hits.mute_rect);
                        if !mr.is_empty() {
                            let label = if self.telemetry.audio_muted { "Unmute" } else { "Mute" };
                            let nid = self
                                .a11y
                                .push(A11yNode::new(pid, Role::Button, label, "", mr).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                            self.a11y_targets.push((nid, A11yTarget::AudioMute));
                        }
                        let setr = local_rect(self.last_audio_hits.settings_rect);
                        if !setr.is_empty() {
                            let nid = self.a11y.push(
                                A11yNode::new(pid, Role::Button, "Sound Settings", "", setr).with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                            );
                            self.a11y_targets.push((nid, A11yTarget::AudioSettings));
                        }
                    }
                }
                ActivePopover::Clock => {
                    let b = local_rect(self.last_clock_hits.panel);
                    if !b.is_empty() {
                        let pid = self.a11y.push(
                            A11yNode::new(
                                0,
                                Role::Popover,
                                "Clock & Appearance",
                                format!("{} · {}", self.telemetry.clock_hm, self.telemetry.date_short),
                                b,
                            )
                            .with_actions(ACTION_DISMISS),
                        );
                        self.a11y_targets.push((pid, A11yTarget::Popover));
                        let tr = local_rect(self.last_clock_hits.theme_rect);
                        if !tr.is_empty() {
                            let label = if self.theme.is_dark() { "Daylight Quartz" } else { "Dark Prism" };
                            let nid = self
                                .a11y
                                .push(A11yNode::new(pid, Role::Button, label, "", tr).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                            self.a11y_targets.push((nid, A11yTarget::ClockTheme));
                        }
                    }
                }
                ActivePopover::Network => {
                    let b = local_rect(self.last_net_hits.panel);
                    if !b.is_empty() {
                        let status = if self.telemetry.net_up { "Connected" } else { "Offline" };
                        let pid = self.a11y.push(A11yNode::new(0, Role::Popover, "Network", status, b).with_actions(ACTION_DISMISS));
                        self.a11y_targets.push((pid, A11yTarget::Popover));
                        let sr = local_rect(self.last_net_hits.settings_rect);
                        if !sr.is_empty() {
                            let nid = self.a11y.push(
                                A11yNode::new(pid, Role::Button, "Network Settings", "", sr).with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                            );
                            self.a11y_targets.push((nid, A11yTarget::NetworkSettings));
                        }
                    }
                }
            }
        }

        // 4. Command Prism overlay.
        if self.prism_open {
            let card = Rect::new(
                self.last_prism_hits.card.x - out.x,
                self.last_prism_hits.card.y - out.y,
                self.last_prism_hits.card.w,
                self.last_prism_hits.card.h,
            )
            .intersect(out_bounds);
            if !card.is_empty() {
                let dlg_id = self
                    .a11y
                    .push(A11yNode::new(0, Role::Dialog, "Command Prism", self.prism_query.clone(), card).with_actions(ACTION_DISMISS));
                self.a11y_targets.push((dlg_id, A11yTarget::PrismDialog));
                let entries = self.filtered_prism_entries();
                let sel = if entries.is_empty() { 0 } else { self.prism_selected.min(entries.len() - 1) };
                for (idx, r) in self.last_prism_hits.rows.iter().enumerate() {
                    let lr = Rect::new(r.x - out.x, r.y - out.y, r.w, r.h).intersect(out_bounds);
                    if lr.is_empty() {
                        continue;
                    }
                    let Some(e) = entries.get(idx) else {
                        break;
                    };
                    let nid = self.a11y.push(
                        A11yNode::new(dlg_id, Role::ListItem, e.title.as_str(), e.subtitle.as_str(), lr)
                            .with_state(if idx == sel { STATE_SELECTED } else { 0 })
                            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                    );
                    self.a11y_targets.push((nid, A11yTarget::PrismItem(idx)));
                }
            }
        }
    }

    fn ensure_wallpaper(&mut self, w: u32, h: u32) {
        if self.wallpaper_w == w && self.wallpaper_h == h && self.wallpaper_theme == Some(self.theme) && !self.wallpaper.is_empty() {
            return;
        }
        let len = (w as usize).saturating_mul(h as usize);
        if len == 0 {
            return;
        }
        if self.wallpaper.len() != len {
            self.wallpaper.clear();
            if self.wallpaper.try_reserve_exact(len).is_err() {
                self.wallpaper_w = 0;
                self.wallpaper_h = 0;
                self.wallpaper_theme = None;
                return;
            }
            self.wallpaper.resize(len, 0);
        }
        render_wallpaper(&mut self.wallpaper, w, h, self.theme);
        self.wallpaper_w = w;
        self.wallpaper_h = h;
        self.wallpaper_theme = Some(self.theme);
        self.wallpaper_builds = self.wallpaper_builds.saturating_add(1);
    }

    fn primary_dock_layout(&self) -> Option<DockLayout> {
        let p = self.primary_output()?;
        let (mo, day) = self.telemetry.date_parts();
        let extra_owned = collect_dock_extra_apps(&self.windows, &self.installed_apps, self.prism_open);
        let extra_views: Vec<DockAppView<'_>> = extra_owned
            .iter()
            .map(|(_, name, running, focused)| DockAppView { name: name.as_str(), running: *running, focused: *focused })
            .collect();
        let state = build_dock_state_from(
            &self.windows,
            &self.telemetry,
            self.grants.len(),
            self.prism_open,
            self.active_popover == Some(ActivePopover::CapShield),
            self.hovered_dock,
            self.pressed_dock.filter(|pr| self.hovered_dock == Some(*pr)),
            mo,
            day,
            &extra_views,
        );
        let mut dl = layout_dock(p.width, p.height, &state);
        if p.x != 0 || p.y != 0 {
            dl.dock.x += p.x;
            dl.dock.y += p.y;
            for r in &mut dl.apps {
                r.x += p.x;
                r.y += p.y;
            }
            for r in dl.extra_apps.iter_mut().take(dl.extra_count) {
                r.x += p.x;
                r.y += p.y;
            }
            dl.separator.x += p.x;
            dl.separator.y += p.y;
            dl.clock.x += p.x;
            dl.clock.y += p.y;
            dl.network.x += p.x;
            dl.network.y += p.y;
            dl.audio.x += p.x;
            dl.audio.y += p.y;
            dl.shield.x += p.x;
            dl.shield.y += p.y;
        }
        Some(dl)
    }

    fn window_at(&self, px: i32, py: i32) -> Option<&WindowState> {
        self.windows.iter().rev().find(|w| {
            w.visible
                && w.tile != Tile::Minimized
                && w.width > 0
                && w.height > 0
                && (!self.locked || w.role == SurfaceRole::Login)
                && w.drawn_rect().contains(px, py)
        })
    }

    fn clamp_to_desktop(&self, x: i32, y: i32) -> (i32, i32) {
        let b = self.desktop_bounds();
        if b.is_empty() {
            return (x.max(0), y.max(0));
        }
        (x.clamp(b.x, b.right().saturating_sub(1)), y.clamp(b.y, b.bottom().saturating_sub(1)))
    }
}

#[inline]
/// The rectangle a repaint of `damage` recomposes so that every glass pixel
/// in `damage` samples only layers composed in the same pass. Going down
/// from the top layer (`glass` is in compositing order, bottom first), glass
/// that meets the region needed so far reads a `halo` beneath it, so the
/// layers under it are needed one halo further out. Clamped to `bounds`;
/// without glass in the way it is the damage itself.
fn glass_reach(damage: Rect, glass: &[Rect], halo: i32, bounds: Rect) -> Rect {
    let mut need = damage;
    for g in glass.iter().rev() {
        if !g.intersect(need).is_empty() {
            need = need.inset(-halo).intersect(bounds);
        }
    }
    need
}

/// What a change in `damage` repaints. Going up from the bottom layer
/// (`glass` is in compositing order), glass within a `halo` of what changed
/// blurs it, so that part of the glass changes too, and glass above sees
/// that change in turn. Clamped to `bounds`.
fn glass_damage(damage: Rect, glass: &[Rect], halo: i32, bounds: Rect) -> Rect {
    let mut changed = damage;
    for g in glass {
        let hit = g.intersect(changed.inset(-halo));
        if !hit.is_empty() {
            changed = changed.union(hit).intersect(bounds);
        }
    }
    changed
}

/// Copy `r` of `fb` (row stride `stride` pixels) into `out`, row by row.
fn save_rect(fb: &[u32], stride: u32, r: Rect, out: &mut Vec<u32>) {
    out.clear();
    let (s, x0, w, h) = (stride as usize, r.x as usize, r.w as usize, r.h as usize);
    let need = w.saturating_mul(h);
    if out.capacity() < need {
        // Release the smaller buffer before allocating the exact size so peak heap
        // never holds both the old and doubled capacities simultaneously.
        out.shrink_to(0);
        if out.try_reserve_exact(need).is_err() {
            return;
        }
    }
    for y in r.y..r.bottom() {
        let o = (y as usize) * s + x0;
        if let Some(row) = fb.get(o..o + w) {
            out.extend_from_slice(row);
        }
    }
}

/// Put back the part of `area` outside `keep` from what [`save_rect`] saved of `area`.
fn restore_ring(fb: &mut [u32], stride: u32, area: Rect, keep: Rect, saved: &[u32]) {
    let (s, w) = (stride as usize, area.w as usize);
    let keep = keep.intersect(area);
    let (l, r) = ((keep.x - area.x) as usize, (keep.right() - area.x) as usize);
    for (i, y) in (area.y..area.bottom()).enumerate() {
        let o = (y as usize) * s + area.x as usize;
        let (Some(src), Some(dst)) = (saved.get(i * w..(i + 1) * w), fb.get_mut(o..o + w)) else {
            return;
        };
        if !keep.is_empty() && y >= keep.y && y < keep.bottom() {
            dst[..l].copy_from_slice(&src[..l]);
            dst[r..].copy_from_slice(&src[r..]);
        } else {
            dst.copy_from_slice(src);
        }
    }
}

fn translate_rect(r: &mut Rect, ox: i32, oy: i32) {
    if !r.is_empty() {
        r.x = r.x.saturating_add(ox);
        r.y = r.y.saturating_add(oy);
    }
}

fn translate_popover_hits(hits: &mut PopoverHits, ox: i32, oy: i32) {
    if ox == 0 && oy == 0 {
        return;
    }
    translate_rect(&mut hits.bounds, ox, oy);
    translate_rect(&mut hits.scrollbar_rect, ox, oy);
    for (_, r) in &mut hits.revoke_buttons {
        translate_rect(r, ox, oy);
    }
}

fn translate_audio_hits(hits: &mut AudioPopoverHits, ox: i32, oy: i32) {
    if ox == 0 && oy == 0 {
        return;
    }
    translate_rect(&mut hits.panel, ox, oy);
    translate_rect(&mut hits.slider_rect, ox, oy);
    translate_rect(&mut hits.mute_rect, ox, oy);
    translate_rect(&mut hits.settings_rect, ox, oy);
}

fn translate_clock_hits(hits: &mut ClockPopoverHits, ox: i32, oy: i32) {
    if ox == 0 && oy == 0 {
        return;
    }
    translate_rect(&mut hits.panel, ox, oy);
    translate_rect(&mut hits.theme_rect, ox, oy);
}

fn translate_network_hits(hits: &mut NetworkPopoverHits, ox: i32, oy: i32) {
    if ox == 0 && oy == 0 {
        return;
    }
    translate_rect(&mut hits.panel, ox, oy);
    translate_rect(&mut hits.settings_rect, ox, oy);
}

fn translate_prism_hits(hits: &mut PrismHits, ox: i32, oy: i32) {
    if ox == 0 && oy == 0 {
        return;
    }
    translate_rect(&mut hits.card, ox, oy);
    translate_rect(&mut hits.esc_rect, ox, oy);
    for r in &mut hits.rows {
        translate_rect(r, ox, oy);
    }
}

fn format_uptime_label(uptime_secs: u64) -> String {
    let days = uptime_secs / 86_400;
    let hours = (uptime_secs / 3600) % 24;
    let mins = (uptime_secs / 60) % 60;
    let secs = uptime_secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else {
        format!("{mins}m {secs:02}s")
    }
}

/// Collect up to [`MAX_DOCK_EXTRA_APPS`] dynamic installed or running non-builtin
/// applications as `(app_id, display_name, running, focused)`.
fn collect_dock_extra_apps(
    windows: &[WindowState],
    installed: &[OwnedInstalledApp],
    prism_open: bool,
) -> Vec<(String, String, bool, bool)> {
    let mut out: Vec<(String, String, bool, bool)> = Vec::new();
    for app in installed {
        if out.len() >= MAX_DOCK_EXTRA_APPS {
            break;
        }
        let mut running = false;
        let mut focused = false;
        for w in windows {
            if !w.visible || w.role == SurfaceRole::Login {
                continue;
            }
            if w.app_id.eq_ignore_ascii_case(&app.app_id) {
                running = true;
                if w.focused && w.tile != Tile::Minimized && !prism_open {
                    focused = true;
                }
            }
        }
        out.push((app.app_id.clone(), app.name.clone(), running, focused));
    }
    for w in windows {
        if out.len() >= MAX_DOCK_EXTRA_APPS {
            break;
        }
        if !w.visible || w.role == SurfaceRole::Login || w.app_id.is_empty() || dock_slot_for_app(&w.app_id).is_some() {
            continue;
        }
        if out.iter().any(|(id, _, _, _)| id.eq_ignore_ascii_case(&w.app_id)) {
            continue;
        }
        let focused = w.focused && w.tile != Tile::Minimized && !prism_open;
        let name = if w.title.is_empty() { w.app_id.clone() } else { w.title.clone() };
        out.push((w.app_id.clone(), name, true, focused));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_dock_state_from<'a>(
    windows: &[WindowState],
    telemetry: &'a OwnedTelemetry,
    grants_len: usize,
    prism_open: bool,
    cap_popover_open: bool,
    hovered: Option<DockHover>,
    pressed: Option<DockHover>,
    date_month: &'a str,
    date_day: &'a str,
    extra_apps: &'a [DockAppView<'a>],
) -> DockState<'a> {
    let mut running = [prism_open, false, false, false];
    let mut focused_app = if prism_open { Some(0) } else { None };
    for w in windows {
        if !w.visible || w.role == SurfaceRole::Login {
            continue;
        }
        let is_vis_focused = w.focused && w.tile != Tile::Minimized && !prism_open;
        if let Some(idx) = dock_slot_for_app(&w.app_id) {
            running[idx] = true;
            if is_vis_focused {
                focused_app = Some(idx);
            }
        }
    }
    DockState {
        running,
        focused_app,
        hovered,
        pressed,
        clock_hm: telemetry.clock_hm.as_str(),
        date_month,
        date_day,
        net_label: telemetry.net_label.as_str(),
        net_up: telemetry.net_up,
        audio_pct: telemetry.audio_pct,
        audio_muted: telemetry.audio_muted,
        active_grants: telemetry.active_grants.max(grants_len as u32),
        shield_open: cap_popover_open,
        extra_apps,
    }
}

fn dock_slot_for_app(app_id: &str) -> Option<usize> {
    if app_id.eq_ignore_ascii_case("terminal") {
        Some(1)
    } else if app_id.eq_ignore_ascii_case("files") {
        Some(2)
    } else if app_id.eq_ignore_ascii_case("settings") {
        Some(3)
    } else {
        None
    }
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.iter().zip(n.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

// ============================================================================
// Multi-Shape Crisp Software & Hardware Cursors (all 10 `Cursor` variants)
// ============================================================================

const CURSOR_DEFAULT: &[&[u8]] = &[
    b"#.............",
    b"##............",
    b"#@#...........",
    b"#@@#..........",
    b"#@@@#.........",
    b"#@@@@#........",
    b"#@@@@@#.......",
    b"#@@@@@@#......",
    b"#@@@@@@@#.....",
    b"#@@@@@@@@#....",
    b"#@@@@@@@@@#...",
    b"#@@@@@@#####..",
    b"#@@@#@@#......",
    b"#@@#.#@@#.....",
    b"#@#..#@@#.....",
    b"##....#@@#....",
    b"......#@@#....",
    b".......##.....",
];

const CURSOR_TEXT: &[&[u8]] = &[
    b"###...###",
    b"#@@###@@#",
    b".##@@@##.",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b"...#@#...",
    b".##@@@##.",
    b"#@@###@@#",
    b"###...###",
];

const CURSOR_POINTER: &[&[u8]] = &[
    b"....###........",
    b"....#@#........",
    b"....#@#........",
    b"....#@#........",
    b"....#@###......",
    b"....#@#@###....",
    b".##.#@#@#@###..",
    b"#@@##@#@#@#@#..",
    b"#@@@#@#@#@#@#..",
    b".#@@@@@@@@@@#..",
    b"..#@@@@@@@@@#..",
    b"..#@@@@@@@@@#..",
    b"...#@@@@@@@@#..",
    b"...#@@@@@@@#...",
    b"....#@@@@@@#...",
    b"....#@@@@@@#...",
    b"....########...",
    b"...............",
];

const CURSOR_GRAB: &[&[u8]] = &[
    b".....##.##......",
    b"..##.#@#@#.##...",
    b"..#@##@#@##@#...",
    b"..#@#@#@#@#@#...",
    b"..#@#@#@#@#@#...",
    b".##@@@@@@@@@#...",
    b"#@#@@@@@@@@@#...",
    b"#@@@@@@@@@@@#...",
    b".#@@@@@@@@@@#...",
    b"..#@@@@@@@@@#...",
    b"..#@@@@@@@@#....",
    b"...#@@@@@@@#....",
    b"...#@@@@@@#.....",
    b"....#@@@@@#.....",
    b"....#######.....",
    b"................",
];

const CURSOR_GRABBING: &[&[u8]] = &[
    b"................",
    b"................",
    b"....#########...",
    b"...#@#@#@#@#@#..",
    b"..##@@@@@@@@@#..",
    b".#@#@@@@@@@@@#..",
    b".#@@@@@@@@@@@#..",
    b"..#@@@@@@@@@@#..",
    b"..#@@@@@@@@@#...",
    b"...#@@@@@@@@#...",
    b"...#@@@@@@@#....",
    b"....#@@@@@@#....",
    b"....#@@@@@#.....",
    b"....#######.....",
    b"................",
    b"................",
];

const CURSOR_RESIZE_EW: &[&[u8]] = &[
    b"....#.........#....",
    b"...##.........##...",
    b"..#@#.........#@#..",
    b".#@@###########@@#.",
    b"#@@@@@@@@@@@@@@@@@#",
    b"#@@@@@@@@@@@@@@@@@#",
    b"#@@@@@@@@@@@@@@@@@#",
    b".#@@###########@@#.",
    b"..#@#.........#@#..",
    b"...##.........##...",
    b"....#.........#....",
];

const CURSOR_RESIZE_NS: &[&[u8]] = &[
    b".....#.....",
    b"....#@#....",
    b"...#@@@#...",
    b"..#@@@@@#..",
    b".#@@@@@@@#.",
    b"####@@@####",
    b"...#@@@#...",
    b"...#@@@#...",
    b"...#@@@#...",
    b"...#@@@#...",
    b"...#@@@#...",
    b"...#@@@#...",
    b"...#@@@#...",
    b"####@@@####",
    b".#@@@@@@@#.",
    b"..#@@@@@#..",
    b"...#@@@#...",
    b"....#@#....",
    b".....#.....",
];

const CURSOR_RESIZE_NWSE: &[&[u8]] = &[
    b"#######........",
    b"#@@@@@#........",
    b"#@@@@#.........",
    b"#@@@@@#........",
    b"#@@#@@@#.......",
    b"#@@##@@@#......",
    b"##...#@@@#.....",
    b"......#@@@#....",
    b".....#@@@#...##",
    b"......#@@@##@@#",
    b".......#@@@#@@#",
    b"........#@@@@@#",
    b".........#@@@@#",
    b"........#@@@@@#",
    b"........#######",
];

const CURSOR_RESIZE_NESW: &[&[u8]] = &[
    b"........#######",
    b"........#@@@@@#",
    b".........#@@@@#",
    b"........#@@@@@#",
    b".......#@@@#@@#",
    b"......#@@@##@@#",
    b".....#@@@#...##",
    b"....#@@@#......",
    b"##...#@@@#.....",
    b"#@@##@@@#......",
    b"#@@#@@@#.......",
    b"#@@@@@#........",
    b"#@@@@#.........",
    b"#@@@@@#........",
    b"#######........",
];

const CURSOR_NOT_ALLOWED: &[&[u8]] = &[
    b".....######.....",
    b"...##@@@@@@##...",
    b"..#@@######@@#..",
    b".#@@#......#@@#.",
    b".#@#.#......#@#.",
    b"#@@#.##......@@#",
    b"#@@#.#@#.....@@#",
    b"#@@#..#@#....@@#",
    b"#@@#...#@#...@@#",
    b"#@@#....#@#..@@#",
    b"#@@#.....#@#.@@#",
    b".#@#......#.#@#.",
    b".#@@#......#@@#.",
    b"..#@@######@@#..",
    b"...##@@@@@@##...",
    b".....######.....",
];

fn cursor_bitmap(shape: Cursor) -> (&'static [&'static [u8]], i32, i32) {
    match shape {
        Cursor::Text => (CURSOR_TEXT, 4, 8),
        Cursor::Pointer => (CURSOR_POINTER, 5, 0),
        Cursor::Grab => (CURSOR_GRAB, 7, 7),
        Cursor::Grabbing => (CURSOR_GRABBING, 7, 7),
        Cursor::ResizeEw => (CURSOR_RESIZE_EW, 9, 5),
        Cursor::ResizeNs => (CURSOR_RESIZE_NS, 5, 9),
        Cursor::ResizeNwse => (CURSOR_RESIZE_NWSE, 7, 7),
        Cursor::ResizeNesw => (CURSOR_RESIZE_NESW, 7, 7),
        Cursor::NotAllowed => (CURSOR_NOT_ALLOWED, 8, 8),
        _ => (CURSOR_DEFAULT, 0, 0),
    }
}

/// Exact `(hot_x, hot_y)` hotspot offset for `shape`.
#[inline]
pub fn cursor_hotspot(shape: Cursor) -> (i32, i32) {
    let (_, hx, hy) = cursor_bitmap(shape);
    (hx, hy)
}

fn cursor_damage_rect(cx: i32, cy: i32, shape: Cursor) -> Rect {
    let (bmp, hx, hy) = cursor_bitmap(shape);
    let h = bmp.len() as u32;
    let w = bmp.first().map_or(0, |r| r.len()) as u32;
    Rect::new(cx - hx, cy - hy, w, h)
}

/// Draw software cursor `shape` onto `canvas` with its hotspot at `(cx, cy)`.
pub fn draw_software_cursor_shape(canvas: &mut Canvas<'_>, cx: i32, cy: i32, shape: Cursor) {
    let (bmp, hx, hy) = cursor_bitmap(shape);
    let outline = Color::rgb(20, 24, 28);
    let fill = Color::rgb(252, 252, 252);
    let ox = cx - hx;
    let oy = cy - hy;
    for (dy, row) in bmp.iter().enumerate() {
        for (dx, &ch) in row.iter().enumerate() {
            match ch {
                b'#' => canvas.put_pixel_aa(ox + dx as i32, oy + dy as i32, outline, 255),
                b'@' => canvas.put_pixel_aa(ox + dx as i32, oy + dy as i32, fill, 255),
                _ => {}
            }
        }
    }
}

/// Draw the default software pointer cursor onto `canvas` with hotspot at `(cx, cy)`.
pub fn draw_software_cursor(canvas: &mut Canvas<'_>, cx: i32, cy: i32) {
    draw_software_cursor_shape(canvas, cx, cy, Cursor::Default);
}

/// Rasterize cursor `shape` into a 64x64 RGBA8888 hardware cursor buffer (`16384` bytes),
/// returning its exact `(hot_x, hot_y)` hotspot coordinates.
pub fn render_hw_cursor_shape_rgba(shape: Cursor, out: &mut [u8]) -> (u32, u32) {
    let (bmp, hx, hy) = cursor_bitmap(shape);
    if out.len() < 64 * 64 * 4 {
        return (hx.max(0) as u32, hy.max(0) as u32);
    }
    out[..64 * 64 * 4].fill(0);
    for (dy, row) in bmp.iter().enumerate() {
        for (dx, &ch) in row.iter().enumerate() {
            let px = match ch {
                b'#' => [20u8, 24, 28, 255],
                b'@' => [252u8, 252, 252, 255],
                _ => continue,
            };
            let off = (dy * 64 + dx) * 4;
            out[off..off + 4].copy_from_slice(&px);
        }
    }
    (hx.max(0) as u32, hy.max(0) as u32)
}

/// Rasterize the default pointer cursor into a 64x64 RGBA8888 hardware cursor buffer (`16384` bytes).
pub fn render_hw_cursor_rgba(out: &mut [u8]) {
    let _ = render_hw_cursor_shape_rgba(Cursor::Default, out);
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use silica_input::BTN_RIGHT;
    use silica_ui::png::fnv1a_bgra;

    /// What a client does on each configure: acknowledge the latest one and
    /// lend a buffer at the size it carried.
    fn attach_configured(c: &mut CompositorCore, id: u32) {
        let cfg = c.configure_for(id).expect("surface");
        c.ack_configure(id, cfg.serial).expect("ack the latest configure");
        c.attach_surface(id, cfg.width, cfg.height, cfg.width).expect("attach at the configured size");
    }

    fn test_core() -> CompositorCore {
        let mut c = CompositorCore::new();
        c.set_outputs(vec![OutputGeometry {
            id: 0,
            x: 0,
            y: 0,
            width: 1280,
            height: 800,
            refresh_mhz: 60_000,
            primary: true,
            scale_pct: 100,
        }]);
        c.set_telemetry(
            OwnedTelemetry {
                clock_hm: String::from("3:45"),
                date_short: String::from("DEC 9"),
                net_label: String::from("2.5G"),
                net_up: true,
                audio_pct: 65,
                audio_muted: false,
                active_grants: 2,
            },
            vec![
                OwnedGrant {
                    grant_id: 42,
                    app_name: String::from("Files"),
                    scope_label: String::from("fs.Directory:read+write"),
                    revocable: true,
                },
                OwnedGrant {
                    grant_id: 99,
                    app_name: String::from("Terminal"),
                    scope_label: String::from("console.Terminal:local"),
                    revocable: true,
                },
            ],
        );
        c
    }

    fn click_left(c: &mut CompositorCore, x: i32, y: i32, now_ns: u64) -> ShellAction {
        c.handle_pointer_move(x, y, true);
        let a1 = c.handle_pointer_button(BTN_LEFT, true, now_ns);
        let a2 = c.handle_pointer_button(BTN_LEFT, false, now_ns + 10_000);
        if !a2.is_empty() { a2 } else { a1 }
    }

    #[test]
    fn damage_tracker_clamps_coalesces_and_bounds_hostile_rects() {
        let mut dt = DamageTracker::new(1280, 800);
        assert!(!dt.is_dirty());

        dt.add(Rect::new(-500, -500, 100, 100));
        assert!(!dt.is_dirty());
        dt.add(Rect::new(2000, 2000, 400, 400));
        assert!(!dt.is_dirty());
        dt.add(Rect::new(-20, -10, 60, 50));
        assert_eq!(dt.rects(), &[Rect::new(0, 0, 40, 40)]);

        dt.add(Rect::new(40, 0, 20, 40));
        assert_eq!(dt.rects(), &[Rect::new(0, 0, 60, 40)]);
        dt.add(Rect::new(50, 20, 30, 30));
        assert_eq!(dt.rects(), &[Rect::new(0, 0, 80, 50)]);

        dt.clear();
        for i in 0..9 {
            dt.add(Rect::new(i * 40, 100, 10, 10));
        }
        assert_eq!(dt.rects().len(), 1);
        assert_eq!(dt.rects()[0], Rect::new(0, 100, 330, 10));
        dt.add(Rect::new(360, 100, 10, 10));
        assert_eq!(dt.rects().len(), 2);
        assert_eq!(dt.take_union(), Some(Rect::new(0, 100, 370, 10)));
        assert!(!dt.is_dirty());
        assert_eq!(dt.take_union(), None);
    }

    #[test]
    fn security_clipboard_strictly_gated_to_focused_surface() {
        let mut c = test_core();
        let victim = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, victim);
        c.show_surface(victim, &[]);

        let attacker = c.create_surface("Background", "files", SurfaceRole::Normal, 400, 300).unwrap();
        // Uncommitted surface must NOT steal focus!
        assert_eq!(c.focused_window_id(), Some(victim));
        assert_eq!(c.clipboard_set(attacker, "poison"), Err(SurfaceError::Denied));
        assert_eq!(c.clipboard_get(attacker), Err(SurfaceError::Denied));

        // Focused victim writes secret to clipboard and reads it back.
        assert_eq!(c.clipboard_set(victim, "silica-secret-token"), Ok(()));
        assert_eq!(c.clipboard_get(victim), Ok("silica-secret-token"));

        // Once attacker commits it takes focus, now victim becomes unfocused and is denied.
        attach_configured(&mut c, attacker);
        c.show_surface(attacker, &[]);
        assert_eq!(c.focused_window_id(), Some(attacker));
        assert_eq!(c.clipboard_get(victim), Err(SurfaceError::Denied));
        assert_eq!(c.clipboard_set(victim, "overwrite"), Err(SurfaceError::Denied));

        // Refocus victim; attacker is strictly denied both read and write.
        c.focus_window(victim);
        assert_eq!(c.clipboard_get(attacker), Err(SurfaceError::Denied));
        assert_eq!(c.clipboard_set(attacker, "pwned"), Err(SurfaceError::Denied));
        assert_eq!(c.clipboard_get(victim), Ok("silica-secret-token"));

        // Oversized write from the focused surface is refused whole (a cut copy
        // would paste text the user never selected); the clipboard keeps the old text.
        let huge = "é".repeat(3000); // 6000 bytes
        assert_eq!(c.clipboard_set(victim, &huge), Err(SurfaceError::InvalidSize));
        assert_eq!(c.clipboard_get(victim), Ok("silica-secret-token"));
        let exact = "a".repeat(MAX_CLIPBOARD_BYTES);
        assert_eq!(c.clipboard_set(victim, &exact), Ok(()));
        assert_eq!(c.clipboard_get(victim).map(str::len), Ok(MAX_CLIPBOARD_BYTES));
    }

    #[test]
    fn security_a_buffer_unlike_the_configured_size_is_refused() {
        let mut c = test_core();
        let w = c.create_surface("Overlay", "files", SurfaceRole::Normal, 1000, 700).unwrap();
        let cfg = c.configure_for(w).unwrap();
        // A 1x1 buffer for a 1000x700 window: everything but one pixel would show
        // what lies behind while the window still owned that area.
        assert_eq!(c.attach_surface(w, 1, 1, 1), Err(SurfaceError::InvalidSize));
        // Not even the configured size before the configure is acknowledged.
        assert_eq!(c.attach_surface(w, cfg.width, cfg.height, cfg.width), Err(SurfaceError::InvalidSize));
        c.ack_configure(w, cfg.serial).unwrap();
        assert_eq!(c.attach_surface(w, cfg.width + 1, cfg.height, cfg.width + 1), Err(SurfaceError::InvalidSize));
        assert_eq!(c.attach_surface(w, cfg.width, cfg.height, cfg.width), Ok(()));

        // A newer configure the client has not acknowledged: the old size stays
        // the one it may lend (for instance when it has no memory for the new one).
        assert!(c.request_surface_action(w, Tile::Maximized, false, 0));
        let max = c.configure_for(w).unwrap();
        assert_ne!((max.width, max.height), (cfg.width, cfg.height));
        assert_eq!(c.attach_surface(w, max.width, max.height, max.width), Err(SurfaceError::InvalidSize));
        assert_eq!(c.attach_surface(w, cfg.width, cfg.height, cfg.width), Ok(()));
        c.ack_configure(w, max.serial).unwrap();
        assert_eq!(c.attach_surface(w, max.width, max.height, max.width), Ok(()));
        assert_eq!(c.attach_surface(w, cfg.width, cfg.height, cfg.width), Err(SurfaceError::InvalidSize));
    }

    #[test]
    fn a_window_is_settled_only_when_its_latest_state_is_presented_and_composited() {
        let mut c = test_core();
        let a = c.create_surface("A", "files", SurfaceRole::Normal, 640, 480).unwrap();
        let b = c.create_surface("B", "terminal", SurfaceRole::Normal, 640, 480).unwrap();
        assert_eq!(c.unsettled(), 2, "created, not yet drawn");

        let sa = c.configure_for(a).unwrap().serial;
        assert_eq!(c.present_surface(a, &[], 0), Err(SurfaceError::Outside), "no serial");
        assert_eq!(c.present_surface(a, &[], sa + 1), Err(SurfaceError::Outside), "never sent");
        // Showing `a` focuses it: a new configure it has not drawn yet.
        assert_eq!(c.present_surface(a, &[], sa), Ok(()));
        assert_eq!(c.unsettled(), 2, "a is behind, b not drawn");
        let sa = c.configure_for(a).unwrap().serial;
        assert!(c.configure_for(a).unwrap().focused);
        assert_eq!(c.present_surface(a, &[], sa), Ok(()));
        assert_eq!(c.unsettled(), 2, "a presented but not composited");
        c.mark_composited();
        assert_eq!(c.unsettled(), 1, "b not drawn");
        assert_eq!(c.present_surface(a, &[], sa - 1), Err(SurfaceError::Outside), "older than presented");

        // Focus moving to `b` changes both windows' state.
        let sb = c.configure_for(b).unwrap().serial;
        assert_eq!(c.present_surface(b, &[], sb), Ok(()));
        c.mark_composited();
        assert_eq!(c.unsettled(), 2, "a lost focus, b gained it");
        for w in [a, b] {
            let s = c.configure_for(w).unwrap().serial;
            assert_eq!(c.present_surface(w, &[], s), Ok(()));
        }
        c.mark_composited();
        assert_eq!(c.unsettled(), 0);

        // A theme change reaches every window as a configure, never as a separate record.
        c.set_theme(c.theme_kind().toggled());
        assert_eq!(c.unsettled(), 2);
        let evs = c.drain_surface_events();
        assert!(evs.iter().all(|(_, e)| matches!(e, UiEvent::Configure { .. })));
        // A stale frame never settles a window.
        assert_eq!(c.present_surface(a, &[], c.window(a).unwrap().drawn_for), Ok(()));
        c.mark_composited();
        assert_eq!(c.unsettled(), 2);
        // A minimized window is not on screen.
        assert!(c.request_surface_action(b, Tile::Minimized, false, 0));
        let s = c.configure_for(a).unwrap().serial;
        assert_eq!(c.present_surface(a, &[], s), Ok(()));
        c.mark_composited();
        assert_eq!(c.unsettled(), 0);
    }

    #[test]
    fn acknowledgements_name_only_remembered_configures() {
        let mut c = test_core();
        let w = c.create_surface("T", "terminal", SurfaceRole::Normal, 640, 480).unwrap();
        for _ in 0..CONFIGURE_HISTORY {
            assert!(c.request_surface_action(w, Tile::Maximized, false, 0));
            assert!(c.request_surface_action(w, Tile::Floating, false, 0));
        }
        let latest = c.configure_for(w).unwrap().serial;
        assert_eq!(c.ack_configure(w, 1), Err(SurfaceError::Outside), "forgotten configure");
        assert_eq!(c.ack_configure(w, latest + 1), Err(SurfaceError::Outside), "never sent");
        assert_eq!(c.ack_configure(w, latest), Ok(()));
        assert_eq!(c.ack_configure(w, latest - 1), Err(SurfaceError::Outside), "older than acknowledged");
    }

    #[test]
    fn a_floating_window_is_never_configured_below_the_client_minimum() {
        let mut c = test_core();
        let w = c.create_surface_with_min("Servo", "servo", SurfaceRole::Normal, 100, 100, (320, 240)).unwrap();
        let cfg = c.configure_for(w).unwrap();
        assert_eq!((cfg.width, cfg.height), (320, 240), "the initial size honours the client minimum");
        let huge = c.create_surface_with_min("Big", "big", SurfaceRole::Normal, 100, 100, (9000, 9000)).unwrap();
        let r = c.window(huge).unwrap().rect;
        assert!(r.w <= 1280 && r.h <= 800, "a minimum beyond the screen is bounded by the work area");
    }

    #[test]
    fn security_input_goes_to_what_is_drawn_not_to_the_window_rect() {
        let mut c = test_core();
        let victim = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, victim);
        c.show_surface(victim, &[]);
        let v = c.window(victim).unwrap().rect;

        let attacker = c.create_surface("Overlay", "files", SurfaceRole::Normal, 300, 220).unwrap();
        attach_configured(&mut c, attacker);
        c.show_surface(attacker, &[]);
        let a = c.window(attacker).unwrap().rect;
        // Maximized, the attacker acknowledges but never lends a buffer at the new
        // size: its old one covers only the top-left corner, the victim shows beside it.
        assert!(c.request_surface_action(attacker, Tile::Maximized, false, 0));
        let serial = c.configure_for(attacker).unwrap().serial;
        c.ack_configure(attacker, serial).unwrap();
        let r = c.window(attacker).unwrap().rect;
        let (px, py) = (r.x + a.w as i32 + 20, v.y + 40);
        assert!(v.contains(px, py), "the point is on the victim");
        c.handle_pointer_move(px, py, false);
        c.handle_pointer_button(1, true, 0);
        c.handle_pointer_button(1, false, 0);
        assert_eq!(c.focused_window_id(), Some(victim), "a click on the visible victim went to the window drawn elsewhere");
    }

    /// A client that lets go of its buffers to lend a larger size (maximize,
    /// a resize) keeps its window: losing the buffer is not losing the
    /// window. Until it attaches again nothing of it is drawn or takes input,
    /// and the size it acknowledged is still the one it may attach.
    #[test]
    fn a_window_whose_buffer_is_let_go_stays_until_the_next_attach() {
        let mut c = test_core();
        let below = c.create_surface("Files", "files", SurfaceRole::Normal, 900, 600).unwrap();
        attach_configured(&mut c, below);
        c.show_surface(below, &[]);
        let w = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        assert!(c.request_surface_action(w, Tile::Maximized, false, 0));
        let max = c.configure_for(w).unwrap();
        c.ack_configure(w, max.serial).unwrap();

        c.detach_surface(w);
        let r = c.window(w).expect("the window is still there").rect;
        // Nothing of it takes input: a click on it reaches the window below.
        let b = c.window(below).unwrap().rect;
        let (px, py) = (b.x + 20, b.y + 40);
        assert!(r.contains(px, py));
        c.handle_pointer_move(px, py, false);
        c.handle_pointer_button(1, true, 0);
        c.handle_pointer_button(1, false, 0);
        assert_eq!(c.focused_window_id(), Some(below));
        // It is still in the Dock's running windows and attaches its new size.
        assert!(c.window(w).unwrap().visible);
        assert_eq!(c.attach_surface(w, max.width, max.height, max.width), Ok(()));
        assert_eq!(c.window(w).unwrap().width, max.width);
    }

    #[test]
    fn the_window_described_to_assistive_technology_is_what_its_buffer_draws() {
        let mut c = test_core();
        let w = c.create_surface("Servo", "servo", SurfaceRole::Normal, 640, 480).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        let mut fb = vec![0u32; 1280 * 800];
        let window_width = |c: &mut CompositorCore, fb: &mut [u32]| {
            assert!(c.compose_output(0, fb, 1280, false, |_, _, _, _| false).is_some());
            c.a11y_tree().nodes().iter().find(|n| n.role == Role::Window && n.name == "Servo").map(|n| n.bounds.w)
        };
        assert_eq!(window_width(&mut c, &mut fb), Some(640));

        // Maximized: until the client lends the new size, the old one is what shows.
        assert!(c.request_surface_action(w, Tile::Maximized, false, 0));
        let max = c.configure_for(w).unwrap();
        assert_eq!(window_width(&mut c, &mut fb), Some(640));
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        assert_eq!(window_width(&mut c, &mut fb), Some(max.width), "the node follows the buffer once attached");
    }

    #[test]
    fn pointer_capture_outside_window_and_pointer_leave_emission() {
        let mut c = test_core();
        let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 400, 300).unwrap();
        attach_configured(&mut c, w1);
        c.show_surface(w1, &[]);
        let _ = c.drain_surface_events();

        let rect = c.window(w1).unwrap().rect;
        // Hover inside window body, then move onto wallpaper -> PointerLeave emitted.
        c.handle_pointer_move(rect.x + 100, rect.y + 100, true);
        let _ = c.drain_surface_events();
        c.handle_pointer_move(rect.right() + 50, rect.y + 100, true);
        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|(id, e)| *id == w1 && *e == UiEvent::PointerLeave));

        // Press inside body -> pointer captured -> drag FAR outside window -> w1 still gets PointerMove and NO PointerLeave!
        c.handle_pointer_move(rect.x + 80, rect.y + 80, true);
        c.handle_pointer_button(BTN_LEFT, true, 1_000);
        let _ = c.drain_surface_events();

        c.handle_pointer_move(rect.x - 20, rect.bottom() + 40, true);
        let drag_evs = c.drain_surface_events();
        assert!(
            drag_evs.iter().any(|(id, e)| *id == w1 && matches!(e, UiEvent::PointerMove { x: -20, y, .. } if *y == rect.h as i32 + 40))
        );
        assert!(!drag_evs.iter().any(|(_, e)| *e == UiEvent::PointerLeave), "must not emit PointerLeave while captured");

        // Release outside window -> release delivered to w1 AND PointerLeave emitted immediately!
        c.handle_pointer_button(BTN_LEFT, false, 2_000);
        let rel_evs = c.drain_surface_events();
        assert!(rel_evs.iter().any(|(id, e)| *id == w1 && matches!(e, UiEvent::PointerButton { button: 1, pressed: false, .. })));
        assert!(rel_evs.iter().any(|(id, e)| *id == w1 && *e == UiEvent::PointerLeave));
    }

    #[test]
    fn overlay_and_dock_strict_isolation_consumes_all_buttons_and_wheel() {
        let mut c = test_core();
        let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 1200, 700).unwrap();
        attach_configured(&mut c, w1);
        c.show_surface(w1, &[]);
        c.tile_window(w1, Tile::Maximized, 100);
        let mut fb = vec![0u32; 1280 * 800];
        let _ = c.compose_output(0, &mut fb, 1280, true, |_, _, _, _| false);
        let _ = c.drain_surface_events();

        // Right-click & wheel on Dock never leak to window underneath.
        let dl = c.primary_dock_layout().unwrap();
        c.handle_pointer_move(dl.dock.x + 20, dl.dock.y + 20, true);
        c.handle_pointer_button(BTN_RIGHT, true, 1_000);
        c.handle_pointer_button(BTN_RIGHT, false, 1_100);
        c.handle_pointer_wheel(0, -5);
        let evs = c.drain_surface_events();
        assert!(!evs.iter().any(|(_, e)| matches!(e, UiEvent::PointerButton { .. } | UiEvent::PointerWheel { .. })));

        // Open Command Prism -> right-click, wheel, and click-outside NEVER leak to w1 underneath!
        c.handle_key(hid::KEY_LSUPER, true, 2_000);
        c.handle_key(hid::KEY_LSUPER, false, 2_100);
        assert!(c.is_prism_open());
        let _ = c.compose_output(0, &mut fb, 1280, true, |_, _, _, _| false);
        let _ = c.drain_surface_events();

        c.handle_pointer_move(20, 20, true);
        c.handle_pointer_wheel(0, 3);
        // Click outside closes Prism AND consumes click!
        c.handle_pointer_button(BTN_LEFT, true, 3_000);
        c.handle_pointer_button(BTN_LEFT, false, 3_100);
        assert!(!c.is_prism_open());
        let evs = c.drain_surface_events();
        assert!(
            !evs.iter().any(|(_, e)| matches!(e, UiEvent::PointerButton { .. } | UiEvent::PointerWheel { .. })),
            "click-outside dismiss must never punch through to underlying window"
        );
    }

    #[test]
    fn eight_edge_resize_and_minimize_restore_from_dock() {
        let mut c = test_core();
        let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, w1);
        c.show_surface(w1, &[]);
        let _ = c.drain_surface_events();

        // Hover SE corner -> ResizeNwse cursor; drag by (+60, +50) -> resizes cleanly.
        let r0 = c.window(w1).unwrap().rect;
        c.handle_pointer_move(r0.right() - 1, r0.bottom() - 1, true);
        assert_eq!(c.effective_cursor(), Cursor::ResizeNwse);
        c.handle_pointer_button(BTN_LEFT, true, 1_000);
        c.handle_pointer_move(r0.right() - 1 + 60, r0.bottom() - 1 + 50, true);
        c.handle_pointer_button(BTN_LEFT, false, 2_000);
        let r1 = c.window(w1).unwrap().rect;
        assert_eq!((r1.w, r1.h), (r0.w + 60, r0.h + 50));

        // Hover W edge -> ResizeEw cursor; shrink past MIN_WIN_W -> clamps to MIN_WIN_W.
        c.handle_pointer_move(r1.x, r1.y + 120, true);
        assert_eq!(c.effective_cursor(), Cursor::ResizeEw);
        c.handle_pointer_button(BTN_LEFT, true, 3_000);
        c.handle_pointer_move(r1.right(), r1.y + 120, true);
        c.handle_pointer_button(BTN_LEFT, false, 4_000);
        assert_eq!(c.window(w1).unwrap().rect.w, MIN_WIN_W);

        // Minimize via titlebar Minimize button (press + release inside!).
        let chrome = c.window(w1).unwrap().chrome_rects();
        assert_eq!(chrome.header.h, 36);
        assert_eq!(chrome.minimize.y, c.window(w1).unwrap().rect.y + 6);
        click_left(&mut c, chrome.minimize.x + 6, chrome.minimize.y + 6, 5_000);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Minimized);
        assert_eq!(c.focused_window_id(), None);
        assert!(c.window_at(r1.x + 50, r1.y + 50).is_none());

        // Clicking Terminal Dock icon restores & focuses it; clicking again minimizes it!
        let dl = c.primary_dock_layout().unwrap();
        let term_slot = dl.apps[1];
        click_left(&mut c, term_slot.x + 10, term_slot.y + 10, 6_000);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Floating);
        assert_eq!(c.focused_window_id(), Some(w1));

        click_left(&mut c, term_slot.x + 10, term_slot.y + 10, 7_000);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Minimized);
    }

    #[test]
    fn audio_popover_slider_drag_queues_poll_audio_action() {
        let mut c = test_core();
        let mut fb = vec![0u32; 1280 * 800];
        let _ = c.compose_output(0, &mut fb, 1280, true, |_, _, _, _| false);

        // Click Audio tile in Dock to open Audio popover.
        let dl = c.primary_dock_layout().unwrap();
        click_left(&mut c, dl.audio.x + 10, dl.audio.y + 10, 1_000);
        assert_eq!(c.active_popover(), Some(ActivePopover::Audio));
        let _ = c.compose_output(0, &mut fb, 1280, true, |_, _, _, _| false);

        // Drag slider to far right -> volume becomes 100 and signals pending shell/audio action.
        let sr = c.last_audio_hits.slider_rect;
        assert!(!sr.is_empty());
        c.handle_pointer_move(sr.x + 12, sr.y + 10, true);
        c.handle_pointer_button(BTN_LEFT, true, 2_000);
        c.handle_pointer_move(sr.right() + 30, sr.y + 10, true);
        c.handle_pointer_button(BTN_LEFT, false, 3_000);
        assert!(c.has_pending_shell_action());
        let (vol, mute) = c.take_audio_action();
        assert_eq!(vol, 100);
        assert_eq!(mute, 0);

        // Click Mute button (press + release inside) -> mute_action = 2 (mute).
        let mr = c.last_audio_hits.mute_rect;
        click_left(&mut c, mr.x + 10, mr.y + 10, 4_000);
        let (vol2, mute2) = c.take_audio_action();
        assert_eq!(vol2, 0xFFFF_FFFF);
        assert_eq!(mute2, 2);

        // Click Settings button -> closes popover & queues "settings:audio".
        let setr = c.last_audio_hits.settings_rect;
        let act = click_left(&mut c, setr.x + 10, setr.y + 10, 5_000);
        assert_eq!(c.active_popover(), None);
        assert_eq!(act.launch_app.as_deref(), Some("settings:audio"));
    }

    #[test]
    fn pointer_header_drag_chrome_buttons_and_surface_event_forwarding() {
        let mut c = test_core();
        let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, w1);
        c.show_surface(w1, &[]);
        let _ = c.drain_surface_events();

        let orig = c.window(w1).unwrap().rect;
        // Drag top 36 px header by (+40, +30).
        c.handle_pointer_move(orig.x + 20, orig.y + 12, true);
        c.handle_pointer_button(BTN_LEFT, true, 1_000);
        c.handle_pointer_move(orig.x + 60, orig.y + 42, true);
        c.handle_pointer_button(BTN_LEFT, false, 2_000);
        let moved = c.window(w1).unwrap().rect;
        assert_eq!((moved.x, moved.y), (orig.x + 40, orig.y + 30));

        // Clicking body forwards surface-local PointerButton + PointerWheel.
        let _ = c.drain_surface_events();
        c.handle_pointer_move(moved.x + 100, moved.y + 100, true);
        c.handle_pointer_button(BTN_LEFT, true, 3_000);
        c.handle_pointer_button(BTN_LEFT, false, 3_100);
        c.handle_pointer_wheel(0, -3);
        let evs = c.drain_surface_events();
        assert!(
            evs.iter().any(|(id, e)| *id == w1 && matches!(e, UiEvent::PointerButton { button: 1, pressed: true, x: 100, y: 100, .. }))
        );
        assert!(evs.iter().any(|(id, e)| *id == w1 && matches!(e, UiEvent::PointerWheel { dx: 0, dy: -3, .. })));

        // Press-capture-release-outside on [split] cancels cleanly!
        let chrome = c.window(w1).unwrap().chrome_rects();
        c.handle_pointer_move(chrome.split.x + 4, chrome.split.y + 4, true);
        c.handle_pointer_button(BTN_LEFT, true, 3_500);
        c.handle_pointer_move(chrome.split.x - 40, chrome.split.y + 4, true);
        c.handle_pointer_button(BTN_LEFT, false, 3_600);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Floating);

        // Clicking (press + release inside) top-right [split], [expand], and [x] triggers tile/maximize/close.
        click_left(&mut c, chrome.split.x + 4, chrome.split.y + 4, 4_000);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Left);

        let chrome = c.window(w1).unwrap().chrome_rects();
        click_left(&mut c, chrome.expand.x + 4, chrome.expand.y + 4, 5_000);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Maximized);

        let _ = c.drain_surface_events();
        let chrome = c.window(w1).unwrap().chrome_rects();
        click_left(&mut c, chrome.close.x + 4, chrome.close.y + 4, 6_000);
        assert!(c.window(w1).unwrap().pending_close);
        assert!(c.drain_surface_events().iter().any(|(id, e)| *id == w1 && *e == UiEvent::Close));

        // Standalone Super tap toggles Command Prism.
        assert!(!c.is_prism_open());
        c.handle_key(hid::KEY_LSUPER, true, 7_000);
        c.handle_key(hid::KEY_LSUPER, false, 7_100);
        assert!(c.is_prism_open());
        c.handle_key(hid::KEY_ESC, true, 7_200);
        assert!(!c.is_prism_open());
    }

    #[test]
    fn keyboard_shortcuts_tiling_prism_shield_lock_and_mru_focus_cycle() {
        let mut c = test_core();
        let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 360).unwrap();
        attach_configured(&mut c, w1);
        c.show_surface(w1, &[]);
        let w2 = c.create_surface("Files", "files", SurfaceRole::Normal, 540, 400).unwrap();
        attach_configured(&mut c, w2);
        c.show_surface(w2, &[]);
        let w3 = c.create_surface("Settings", "settings", SurfaceRole::Normal, 540, 400).unwrap();
        attach_configured(&mut c, w3);
        c.show_surface(w3, &[]);
        assert_eq!(c.focused_window_id(), Some(w3));

        // Super+Left / Super+Right / Super+Up / Super+Down tile respecting dock reserve (800 - 80 = 720).
        c.handle_key(hid::KEY_LSUPER, true, 1_000);
        c.handle_key(hid::KEY_LEFT, true, 1_000);
        assert_eq!(c.window(w3).unwrap().tile, Tile::Left);
        assert_eq!(c.window(w3).unwrap().rect, Rect::new(0, 0, 640, 720));

        c.handle_key(hid::KEY_RIGHT, true, 2_000);
        assert_eq!(c.window(w3).unwrap().tile, Tile::Right);
        assert_eq!(c.window(w3).unwrap().rect, Rect::new(640, 0, 640, 720));

        c.handle_key(hid::KEY_UP, true, 3_000);
        assert_eq!(c.window(w3).unwrap().tile, Tile::Maximized);
        assert_eq!(c.window(w3).unwrap().rect, Rect::new(0, 0, 1280, 720));

        c.handle_key(hid::KEY_DOWN, true, 4_000);
        assert_eq!(c.window(w3).unwrap().tile, Tile::Floating);
        assert_eq!(c.window(w3).unwrap().rect.w, 540);
        assert_eq!(c.window(w3).unwrap().rect.h, 400);
        c.handle_key(hid::KEY_LSUPER, false, 5_000);

        // MRU Alt+Tab cycles across all 3 windows: w3 -> w2 -> w1 -> w3, and Shift+Tab reverses!
        c.handle_key(hid::KEY_LALT, true, 6_000);
        c.handle_key(hid::KEY_TAB, true, 6_000);
        assert_eq!(c.focused_window_id(), Some(w2));
        c.handle_key(hid::KEY_TAB, true, 7_000);
        assert_eq!(c.focused_window_id(), Some(w1));
        c.handle_key(hid::KEY_TAB, true, 7_500);
        assert_eq!(c.focused_window_id(), Some(w3));
        // Shift+Tab reverse -> w1
        c.handle_key(hid::KEY_LSHIFT, true, 7_800);
        c.handle_key(hid::KEY_TAB, true, 7_900);
        assert_eq!(c.focused_window_id(), Some(w1));
        c.handle_key(hid::KEY_LSHIFT, false, 7_950);
        c.handle_key(hid::KEY_LALT, false, 8_000);

        // Alt+Space opens Command Prism; typing "set" filters to Settings; KP_ENTER launches it.
        c.remove_surface(w3);
        c.handle_key(hid::KEY_LALT, true, 9_000);
        c.handle_key(hid::KEY_SPACE, true, 9_000);
        c.handle_key(hid::KEY_LALT, false, 9_500);
        assert!(c.is_prism_open());
        c.handle_key(hid::KEY_A + 18, true, 10_000); // 's'
        c.handle_key(hid::KEY_A + 4, true, 10_100); // 'e'
        c.handle_key(hid::KEY_A + 19, true, 10_200); // 't'
        assert_eq!(c.prism_query(), "set");
        let act = c.handle_key(hid::KEY_KP_ENTER, true, 10_300);
        assert!(!c.is_prism_open());
        assert_eq!(act.launch_app.as_deref(), Some("settings"));
        assert_eq!(c.take_shell_action().launch_app.as_deref(), Some("settings"));

        // Super+S toggles Capability Shield popover; press+release Revoke emits revoke_grant_id.
        c.handle_key(hid::KEY_LSUPER, true, 20_000);
        c.handle_key(hid::KEY_S, true, 20_000);
        c.handle_key(hid::KEY_LSUPER, false, 20_100);
        assert!(c.is_cap_popover_open());

        let mut fb = vec![0u32; 1280 * 800];
        let _ = c.compose_output(0, &mut fb, 1280, true, |_, _, _, _| false);
        assert!(!c.last_popover_hits.revoke_buttons.is_empty());
        let (gid, btn_rect) = c.last_popover_hits.revoke_buttons[0];
        assert_eq!(gid, 42);
        let rev_act = click_left(&mut c, btn_rect.x + 10, btn_rect.y + 10, 21_000);
        assert_eq!(rev_act.revoke_grant_id, Some(42));
        assert_eq!(c.take_shell_action().revoke_grant_id, Some(42));

        // Super+L queues lock_requested.
        c.handle_key(hid::KEY_LSUPER, true, 30_000);
        c.handle_key(hid::KEY_L, true, 30_000);
        c.handle_key(hid::KEY_LSUPER, false, 30_100);
        assert!(c.take_shell_action().lock_requested);
    }

    #[test]
    fn fifo_shell_action_queue_never_overwrites_rapid_actions() {
        let mut c = test_core();
        c.queue_shell_action(ShellAction { revoke_grant_id: Some(10), ..Default::default() });
        c.queue_shell_action(ShellAction { revoke_grant_id: Some(20), ..Default::default() });
        c.queue_shell_action(ShellAction { launch_app: Some(String::from("terminal")), ..Default::default() });
        c.queue_shell_action(ShellAction { launch_app: Some(String::from("files")), ..Default::default() });

        let a1 = c.take_shell_action();
        let a2 = c.take_shell_action();
        let a3 = c.take_shell_action();
        assert_eq!(a1.revoke_grant_id, Some(10));
        assert_eq!(a2.revoke_grant_id, Some(20));
        assert_eq!(a2.launch_app.as_deref(), Some("terminal"));
        assert_eq!(a3.launch_app.as_deref(), Some("files"));
        assert!(c.take_shell_action().is_empty());
    }

    #[test]
    fn locked_mode_strictly_hides_non_login_windows() {
        let mut c = test_core();
        let user_win = c.create_surface("Secrets", "files", SurfaceRole::Normal, 400, 300).unwrap();
        attach_configured(&mut c, user_win);
        c.show_surface(user_win, &[]);

        let login_win = c.create_surface("Login", "login", SurfaceRole::Login, 1280, 800).unwrap();
        attach_configured(&mut c, login_win);
        c.show_surface(login_win, &[]);

        let user_pixel = Color::rgb(0xEE, 0x11, 0x22).to_bgra_u32();
        let login_pixel = Color::rgb(0x11, 0x22, 0x33).to_bgra_u32();

        c.set_locked(true);
        assert!(c.is_locked());
        assert_eq!(c.focused_window_id(), Some(login_win));

        let mut fb = vec![0u32; 1280 * 800];
        let mut saw_user_read = false;
        let dirty = c.compose_output(0, &mut fb, 1280, true, |sid, _y, _x0, dst| {
            if sid == user_win {
                saw_user_read = true;
                dst.fill(user_pixel);
                true
            } else if sid == login_win {
                dst.fill(login_pixel);
                true
            } else {
                false
            }
        });
        assert!(dirty.is_some());
        assert!(!saw_user_read, "locked mode must never composite non-login user windows");
        assert!(fb.iter().all(|&p| p == login_pixel));
        assert!(c.a11y_tree().nodes().iter().all(|n| n.name == "Login"));
    }

    #[test]
    fn animation_settles_to_zero_idle_wakeups() {
        let mut c = test_core();
        assert_eq!(c.animation_deadline(), None);
        c.start_animation(1_000_000_000);
        assert!(c.animation_deadline().is_some());

        let mut steps = 0;
        let mut now = 1_000_000_000;
        while let Some(next) = c.animation_deadline() {
            now = next;
            assert!(c.tick_animation(now));
            steps += 1;
            assert!(steps <= 12, "140 ms @ 60 Hz animation must settle in <= 9 frames");
        }
        assert_eq!(c.animation_deadline(), None);
        assert_eq!(c.animation_progress(), 1.0);
        assert!(!c.tick_animation(now + 1_000_000_000));
        assert_eq!(c.stats().idle_wakeups, 0);
    }

    #[test]
    fn compose_output_renders_deterministically_with_glass_wallpaper_cache_and_a11y() {
        let render_once = || {
            let mut c = test_core();
            let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 480, 320).unwrap();
            attach_configured(&mut c, w1);
            c.set_surface_glass_regions(w1, &[Rect::new(0, 0, 480, 36)]);
            c.show_surface(w1, &[]);
            c.handle_pointer_move(200, 180, false);

            let mut surf = vec![Color::rgb(0x1E, 0x20, 0x22).to_bgra_u32(); 480 * 320];
            for p in &mut surf[..480 * 36] {
                *p = Color::rgba(255, 255, 255, 40).to_bgra_u32();
            }

            let mut fb = vec![0u32; 1280 * 800];
            let dirty1 = c.compose_output(0, &mut fb, 1280, false, |sid, y, x0, dst| {
                if sid != w1 {
                    return false;
                }
                let off = (y as usize) * 480 + (x0 as usize);
                dst.copy_from_slice(&surf[off..off + dst.len()]);
                true
            });
            assert_eq!(dirty1, Some(Rect::new(0, 0, 1280, 800)));
            assert_eq!(c.wallpaper_builds(), 1);

            assert_eq!(c.compose_output(0, &mut fb, 1280, false, |_, _, _, _| true), None);
            c.show_surface(w1, &[Rect::new(10, 40, 64, 32)]);
            assert!(
                c.compose_output(0, &mut fb, 1280, false, |sid, y, x0, dst| {
                    if sid != w1 {
                        return false;
                    }
                    let off = (y as usize) * 480 + (x0 as usize);
                    dst.copy_from_slice(&surf[off..off + dst.len()]);
                    true
                })
                .is_some()
            );
            assert_eq!(c.wallpaper_builds(), 1, "wallpaper must never rebuild per frame");

            let nodes = c.a11y_tree().nodes();
            assert!(nodes.iter().any(|n| n.role == Role::Window && n.name == "Terminal"));
            assert!(nodes.iter().any(|n| n.role == Role::Dock && n.name == "Telemetry Rail"));
            assert!(nodes.iter().any(|n| n.name == "Clock" && n.value.contains("3:45")));
            assert!(nodes.iter().any(|n| n.name == "Network" && n.value.contains("2.5G")));
            assert!(nodes.iter().any(|n| n.name == "Audio" && n.value == "65%"));
            assert!(nodes.iter().any(|n| n.name == "Active Capabilities" && n.value.contains("2 grants")));

            fnv1a_bgra(&fb)
        };

        let hash_a = render_once();
        let hash_b = render_once();
        assert_ne!(hash_a, 0);
        assert_eq!(hash_a, hash_b, "compositor render must be bit-deterministic");
    }

    /// Glass sees only the layers beneath it, so a partial repaint gives the
    /// pixels a full one does. The CI shot that found this: Terminal's glass
    /// header under the edge of Files, repainted on its own, blurred in Files
    /// and its shadow left in the framebuffer by the frame before.
    #[test]
    fn a_partial_repaint_of_glass_matches_a_full_one() {
        let setup = || {
            let mut c = test_core();
            let term = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 640, 420).unwrap();
            attach_configured(&mut c, term);
            c.set_surface_glass_regions(term, &[Rect::new(0, 0, 640, 36)]);
            c.show_surface(term, &[]);
            let files = c.create_surface("Files", "files", SurfaceRole::Normal, 640, 480).unwrap();
            attach_configured(&mut c, files);
            c.show_surface(files, &[]);
            let t = c.windows().iter().find(|w| w.id == term).unwrap().rect;
            let f = c.windows().iter().find(|w| w.id == files).unwrap().rect;
            assert!(!t.intersect(f.inset(-24)).is_empty() && f.x > t.x, "Files overlaps Terminal's header from the right and below");
            (c, term, files)
        };
        let pixels = |term: u32, files: u32| {
            move |sid: u32, y: u32, x0: u32, dst: &mut [u32]| {
                let px = if sid == term && y < 36 {
                    Color::rgba(255, 255, 255, 40)
                } else if sid == term {
                    Color::rgb(0x1E, 0x20, 0x22)
                } else if sid == files {
                    Color::rgb(0xF6, 0xF4, 0xF0)
                } else {
                    return false;
                };
                let _ = x0;
                dst.fill(px.to_bgra_u32());
                true
            }
        };

        let (mut full, term, files) = setup();
        let mut want = vec![0u32; 1280 * 800];
        assert!(full.compose_output(0, &mut want, 1280, false, pixels(term, files)).is_some());

        let (mut partial, term, files) = setup();
        let mut got = vec![0u32; 1280 * 800];
        assert!(partial.compose_output(0, &mut got, 1280, false, pixels(term, files)).is_some());
        assert!(got == want, "two full composes of one state agree");
        // Terminal repaints a strip of its header that runs under Files' left edge.
        let t = partial.windows().iter().find(|w| w.id == term).unwrap().rect;
        let f = partial.windows().iter().find(|w| w.id == files).unwrap().rect;
        let strip_x = (f.x - t.x - 8).max(0);
        partial.show_surface(term, &[Rect::new(strip_x, 0, 24, 36)]);
        assert!(partial.compose_output(0, &mut got, 1280, false, pixels(term, files)).is_some());
        let differ = got.iter().zip(&want).filter(|(a, b)| a != b).count();
        assert_eq!(differ, 0, "a partial repaint must equal a full one; {differ} pixels differ");
    }

    /// The compositor draws a focused window's shadow larger than an
    /// unfocused one's, outside the window: moving focus repaints both
    /// shadows, not only what the clients present inside their windows.
    #[test]
    fn moving_focus_repaints_both_window_shadows() {
        let fill = |sid: u32, _y: u32, _x0: u32, dst: &mut [u32]| {
            dst.fill(Color::rgb(0x20 + sid as u8, 0x30, 0x40).to_bgra_u32());
            true
        };
        let mut c = test_core();
        let a = c.create_surface("A", "terminal", SurfaceRole::Normal, 400, 300).unwrap();
        attach_configured(&mut c, a);
        c.show_surface(a, &[]);
        let mut got = vec![0u32; 1280 * 800];
        assert!(c.compose_output(0, &mut got, 1280, false, fill).is_some());
        let b = c.create_surface("B", "files", SurfaceRole::Normal, 400, 300).unwrap();
        attach_configured(&mut c, b);
        c.show_surface(b, &[]);
        assert!(c.windows().iter().any(|w| w.id == b && w.focused) && c.windows().iter().any(|w| w.id == a && !w.focused));
        assert!(c.compose_output(0, &mut got, 1280, false, fill).is_some());

        let mut want = vec![0u32; 1280 * 800];
        c.mark_desktop_damage(Rect::new(0, 0, 1280, 800));
        assert!(c.compose_output(0, &mut want, 1280, false, fill).is_some());
        let differ = got.iter().zip(&want).filter(|(x, y)| x != y).count();
        assert_eq!(differ, 0, "{differ} pixels of a stale focused shadow remain");
    }

    #[test]
    fn dynamic_pkgstore_apps_appear_in_prism_dock_and_a11y_and_bound_untrusted_input() {
        let mut c = test_core();

        // Untrusted input validation: reserved IDs, invalid IDs, duplicates, and >MAX_INSTALLED_APPS
        // entries are cleanly filtered/bounded without panic.
        let mut batch = vec![
            OwnedInstalledApp { app_id: String::from("terminal"), name: String::from("Fake Term"), version: String::from("9") },
            OwnedInstalledApp { app_id: String::from("../evil"), name: String::from("Evil"), version: String::from("1") },
            OwnedInstalledApp { app_id: String::from("notepad"), name: String::from("Silica Notepad"), version: String::from("0.2.0") },
            OwnedInstalledApp { app_id: String::from("notepad"), name: String::from("Duplicate"), version: String::from("0.3.0") },
            OwnedInstalledApp { app_id: String::from("servo"), name: String::from("Servo"), version: String::from("0.9.0") },
        ];
        for i in 0..40 {
            batch.push(OwnedInstalledApp { app_id: format!("app-{i}"), name: format!("App {i}"), version: String::from("1.0") });
        }
        c.set_installed_apps(batch);
        assert_eq!(c.installed_apps().len(), MAX_INSTALLED_APPS);
        assert_eq!(c.installed_apps()[0].app_id, "notepad");
        assert_eq!(c.installed_apps()[1].app_id, "servo");
        assert!(!c.installed_apps().iter().any(|a| a.app_id == "terminal" || a.app_id == "../evil"));

        // Trim to 2 installed apps and test Command Prism search + launch.
        c.set_installed_apps(vec![
            OwnedInstalledApp { app_id: String::from("notepad"), name: String::from("Silica Notepad"), version: String::from("0.2.0") },
            OwnedInstalledApp { app_id: String::from("servo"), name: String::from("Servo"), version: String::from("0.9.0") },
        ]);
        c.handle_key(hid::KEY_LALT, true, 1_000);
        c.handle_key(hid::KEY_SPACE, true, 1_000);
        c.handle_key(hid::KEY_LALT, false, 1_100);
        assert!(c.is_prism_open());
        c.handle_key(hid::KEY_A + 13, true, 1_200); // 'n'
        c.handle_key(hid::KEY_A + 14, true, 1_300); // 'o'
        c.handle_key(hid::KEY_A + 19, true, 1_400); // 't'
        assert_eq!(c.prism_query(), "not");
        let act = c.handle_key(hid::KEY_ENTER, true, 1_500);
        assert_eq!(act.launch_app.as_deref(), Some("notepad"));

        // Dock & A11y expose dynamic installed apps without any hardcoded browser slot.
        let mut fb = vec![0u32; 1280 * 800];
        let _ = c.compose_output(0, &mut fb, 1280, false, |_, _, _, _| false);
        let nodes = c.a11y_tree().nodes();
        let servo_node = nodes
            .iter()
            .find(|n| n.role == Role::Button && n.name == "Servo" && n.value == "Installed")
            .expect("Servo dynamic dock button must be present in A11y tree");
        let servo_id = servo_node.id;
        let a11y_act = c.perform_a11y_action(servo_id, A11yAction::Activate, 2_000).unwrap();
        assert_eq!(a11y_act.launch_app.as_deref(), Some("servo"));

        // Once running, clicking the Dock tile minimizes and restores the dynamic app window.
        let ws = c.create_surface("Servo", "servo", SurfaceRole::Normal, 800, 560).unwrap();
        attach_configured(&mut c, ws);
        c.show_surface(ws, &[]);
        assert_eq!(c.focused_window_id(), Some(ws));
        let dl = c.primary_dock_layout().unwrap();
        assert_eq!(dl.extra_count, 2);
        let r = dl.extra_apps[1];
        let _ = click_left(&mut c, r.x + (r.w as i32) / 2, r.y + (r.h as i32) / 2, 3_000);
        assert_eq!(c.window(ws).unwrap().tile, Tile::Minimized);
        let _ = click_left(&mut c, r.x + (r.w as i32) / 2, r.y + (r.h as i32) / 2, 4_000);
        assert_eq!(c.window(ws).unwrap().tile, Tile::Floating);
        assert_eq!(c.focused_window_id(), Some(ws));
    }

    #[test]
    fn set_installed_apps_rejects_surface_only_caller_at_dispatch_scoped() {
        use silica_idl_rt::{Array, Caller, CapList, Header, NoCap, Status, encode_request};
        use silica_protocols::ui::compositor::{
            self as comp_proto, AppGrantReply, CapGrantInfo, CaptureFrameReply, CreateWindowReply, DisplaysReply, Error as CompError,
            InjectInputReply, InstalledAppInfo, OpenA11yReply, PollAudioActionReply, PollShellActionReply, SetInstalledAppsReply,
            SetInstalledAppsRequest, SetLockedReply, SetTelemetryReply, SetThemeReply, SettledReply, SettledRequest, Stats as WireStats,
            StatsReply, Telemetry as WireTelemetry, Theme as WireTheme, WatchSettledReply,
        };

        struct DummyServer {
            called: usize,
        }

        impl comp_proto::Server<NoCap> for DummyServer {
            fn create_window(
                &mut self,
                _title: &str,
                _role: SurfaceRole,
                _width: u32,
                _height: u32,
                _min_width: u32,
                _min_height: u32,
                _ring: NoCap,
                _events: NoCap,
                _ring_version: u32,
            ) -> Result<CreateWindowReply<NoCap>, CompError> {
                Err(CompError::TooManySurfaces)
            }
            fn app_grant(&mut self, _app_id: &str) -> Result<AppGrantReply<NoCap>, CompError> {
                Err(CompError::NoIdentity)
            }
            fn displays<'a>(&'a mut self) -> DisplaysReply<'a> {
                DisplaysReply { displays: Array::new(&[]), theme: WireTheme::DaylightQuartz }
            }
            fn set_theme(&mut self, _theme: WireTheme) -> Result<SetThemeReply, CompError> {
                Ok(SetThemeReply {})
            }
            fn set_telemetry<'a>(
                &'a mut self,
                _telemetry: WireTelemetry<'a>,
                _grants: Array<'a, CapGrantInfo<'a>>,
            ) -> Result<SetTelemetryReply, CompError> {
                Ok(SetTelemetryReply {})
            }
            fn set_locked(&mut self, _locked: bool) -> Result<SetLockedReply, CompError> {
                Ok(SetLockedReply {})
            }
            fn stats(&mut self) -> StatsReply {
                StatsReply {
                    stats: WireStats {
                        frames_rendered: 0,
                        idle_wakeups: 0,
                        last_frame_us: 0,
                        damage_pixels: 0,
                        open_surfaces: 0,
                        theme: WireTheme::DaylightQuartz,
                        locked: false,
                    },
                }
            }
            fn capture_frame(&mut self, _output: u32, _pixels: NoCap) -> Result<CaptureFrameReply, CompError> {
                Err(CompError::NoDisplay)
            }
            fn open_a11y(&mut self) -> Result<OpenA11yReply<NoCap>, CompError> {
                Err(CompError::Unsupported)
            }
            fn poll_shell_action<'a>(&'a mut self, _events: Option<NoCap>) -> PollShellActionReply<'a> {
                PollShellActionReply { launch_app: "", revoke_grant_id: 0, lock_requested: false, toggle_theme: false }
            }
            fn inject_input(&mut self, _kind: u32, _code: u32, _a: i32, _b: i32) -> Result<InjectInputReply, CompError> {
                Ok(InjectInputReply {})
            }
            fn poll_audio_action(&mut self) -> PollAudioActionReply {
                PollAudioActionReply { volume_pct: u32::MAX, mute_action: 0 }
            }
            fn set_installed_apps<'a>(&'a mut self, _apps: Array<'a, InstalledAppInfo<'a>>) -> Result<SetInstalledAppsReply, CompError> {
                self.called += 1;
                Ok(SetInstalledAppsReply {})
            }
            fn settled(&mut self) -> SettledReply {
                self.called += 1;
                SettledReply { unsettled: 0 }
            }
            fn watch_settled(&mut self, _note: NoCap) -> Result<WatchSettledReply, CompError> {
                self.called += 1;
                Ok(WatchSettledReply {})
            }
        }

        // Encode a valid `SetInstalledAppsRequest` wire message.
        let entry = InstalledAppInfo { app_id: "notepad", name: "Notepad", version: "0.2.0" };
        let req = SetInstalledAppsRequest { apps: Array::new(core::slice::from_ref(&entry)) };
        let mut req_buf = [0u8; 512];
        let mut req_caps = CapList::<NoCap>::new();
        let req_len = encode_request(&mut req_buf, &mut req_caps, SetInstalledAppsRequest::ORDINAL, comp_proto::VERSION, req).unwrap();

        let mut srv = DummyServer { called: 0 };
        let mut reply_buf = [0u8; 256];

        // Attack: a `surface`-only client attempts `set_installed_apps` -> must fail closed.
        let mut reply_caps = CapList::<NoCap>::new();
        let n = comp_proto::dispatch_scoped(
            &mut srv,
            Caller::new(comp_proto::scope::SURFACE),
            &req_buf[..req_len],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        let hdr = Header::decode(&reply_buf[..n]).expect("reply header");
        assert_eq!(hdr.status, Status::PermissionDenied);
        assert_eq!(srv.called, 0, "surface-only caller must never reach set_installed_apps");

        // Authorized: a `shell`-scoped caller (sessiond) succeeds.
        let mut reply_caps = CapList::<NoCap>::new();
        let n = comp_proto::dispatch_scoped(
            &mut srv,
            Caller::new(comp_proto::scope::SHELL),
            &req_buf[..req_len],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        let hdr = Header::decode(&reply_buf[..n]).expect("reply header");
        assert_eq!(hdr.status, Status::Ok);
        assert_eq!(srv.called, 1);

        // Whether the desktop has settled is the shell's to ask: a `surface`-only
        // client cannot learn when other apps redraw.
        let req_len = encode_request(&mut req_buf, &mut req_caps, SettledRequest::ORDINAL, comp_proto::VERSION, SettledRequest {}).unwrap();
        let mut reply_caps = CapList::<NoCap>::new();
        let n = comp_proto::dispatch_scoped(
            &mut srv,
            Caller::new(comp_proto::scope::SURFACE),
            &req_buf[..req_len],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        assert_eq!(Header::decode(&reply_buf[..n]).expect("reply header").status, Status::PermissionDenied);
        assert_eq!(srv.called, 1);
    }

    #[test]
    fn ack_configure_rejects_unknown_future_and_regressing_serials() {
        let mut c = test_core();
        let w = c.create_surface("App", "app", SurfaceRole::Normal, 480, 320).unwrap();
        attach_configured(&mut c, w);

        // Trust boundary: zero and future serials are refused with Error::Outside.
        assert_eq!(c.ack_configure(w, 0), Err(SurfaceError::Outside));
        assert_eq!(c.ack_configure(w, 2), Err(SurfaceError::Outside));
        assert_eq!(c.ack_configure(w, 1), Ok(()));
        assert_eq!(c.window(w).unwrap().acked_configure_serial, 1);

        // Tile change bumps serial to 2; acking 2 works, regressing back to 1 is refused.
        assert!(c.tile_window(w, Tile::Maximized, 1_000));
        let evs = c.drain_surface_events();
        let cfg_serial = evs
            .iter()
            .find_map(|&(id, e)| match (id == w, e) {
                (true, UiEvent::Configure { serial, scale_pct, .. }) => Some((serial, scale_pct)),
                _ => None,
            })
            .expect("configure event emitted");
        assert_eq!(cfg_serial, (2, 100));
        assert_eq!(c.ack_configure(w, 2), Ok(()));
        assert_eq!(c.ack_configure(w, 1), Err(SurfaceError::Outside));
        assert_eq!(c.ack_configure(999, 1), Err(SurfaceError::Closed));
    }

    #[test]
    fn hidpi_output_scale_propagates_to_surfaces_with_new_serial() {
        let mut c = CompositorCore::new();
        c.set_outputs(vec![OutputGeometry {
            id: 0,
            x: 0,
            y: 0,
            width: 3840,
            height: 2160,
            refresh_mhz: 60_000,
            primary: true,
            scale_pct: 0, // auto-derive 200% for 4K
        }]);
        let w = c.create_surface("HiDPI", "hidpi", SurfaceRole::Normal, 800, 600).unwrap();
        let init = c.configure_for(w).unwrap();
        assert_eq!(init.scale_pct, 200);
        assert_eq!(init.serial, 1);

        // Dynamic scale change pushes Configure with updated scale_pct and serial 2.
        assert!(c.set_output_scale(0, 150));
        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::Configure { serial: 2, scale_pct: 150, .. })));
        assert_eq!(c.configure_for(w).unwrap().scale_pct, 150);
    }

    #[test]
    fn key_repeat_compose_text_hires_wheel_and_side_buttons() {
        let mut c = test_core();
        let w = c.create_surface("Browser", "servo", SurfaceRole::Normal, 640, 480).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        let _ = c.drain_surface_events();

        // Idle: no deadline (0 idle wakeups).
        assert_eq!(c.next_deadline(), None);

        // Holding 'a' schedules repeat at t + 400 ms, then every 40 ms with repeat=true.
        c.handle_key(hid::KEY_A, true, 1_000_000);
        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::Key { usage: hid::KEY_A, pressed: true, repeat: false, .. })));
        let d1 = c.next_deadline().expect("repeat deadline armed");
        assert_eq!(d1, 1_000_000 + KEY_REPEAT_DELAY_NS);
        assert!(c.tick_key_repeat(d1));
        let rep = c.drain_surface_events();
        assert!(rep.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::Key { usage: hid::KEY_A, pressed: true, repeat: true, .. })));

        // Releasing clears repeat -> back to None (0 idle wakeups).
        c.handle_key(hid::KEY_A, false, d1 + 10_000);
        assert_eq!(c.next_deadline(), None);
        let _ = c.drain_surface_events();

        // AltGr + ' then e emits composed UTF-8 UiEvent::Text("é").
        c.handle_key(hid::KEY_RALT, true, 2_000_000);
        c.handle_key(0x34, true, 2_001_000); // '\''
        c.handle_key(0x34, false, 2_002_000);
        c.handle_key(hid::KEY_RALT, false, 2_003_000);
        c.handle_key(0x08, true, 2_004_000); // 'e'
        let composed = c.drain_surface_events();
        assert!(composed.iter().any(|&(id, e)| id == w && e.text_str() == Some("é")));

        // High-res wheel (quarter detent = 30/120) and Back/Forward buttons reach the window.
        let r = c.window(w).unwrap().rect;
        c.handle_pointer_move(r.x + 120, r.y + 120, false);
        c.handle_pointer_wheel_120(0, -30);
        c.handle_pointer_button(silica_protocols::ui::events::BTN_BACK, true, 3_000_000);
        c.handle_pointer_button(silica_protocols::ui::events::BTN_BACK, false, 3_001_000);
        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::PointerWheel { dx: 0, dy: 0, dx_120: 0, dy_120: -30, .. })));
        assert!(evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::PointerButton { button: 4, pressed: true, .. })));
    }
}

#[cfg(test)]
mod app_identity_tests {
    use super::{AppIdentities, GrantError};
    use alloc::format;
    use alloc::vec;

    /// A kept page: 4 KiB.
    const PAGE: usize = 4096;

    #[test]
    fn an_index_names_the_same_application_after_a_restart() {
        let mut t = AppIdentities::empty(PAGE);
        assert_eq!(t.grant("files"), Ok((0, true)));
        assert_eq!(t.grant("servo"), Ok((1, true)));
        assert_eq!(t.grant("files"), Ok((0, false)), "named again, same index, nothing to keep");
        let mut page = vec![0u8; PAGE];
        let bytes = t.encode();
        page[..bytes.len()].copy_from_slice(&bytes);
        let back = AppIdentities::decode(&page);
        assert_eq!(back, t);
        assert_eq!(back.name(1), Some("servo"));
    }

    #[test]
    fn a_page_never_written_or_damaged_names_nothing_wrong() {
        assert_eq!(AppIdentities::decode(&[0u8; PAGE]), AppIdentities::empty(PAGE));
        let mut t = AppIdentities::empty(PAGE);
        t.grant("files").unwrap();
        t.grant("servo").unwrap();
        let mut page = t.encode();
        // A second entry that is not an identifier: only the first is believed.
        let second = 4 + 2 + 1 + "files".len() + 1;
        page[second] = b'S';
        let back = AppIdentities::decode(&page);
        assert_eq!(back.name(0), Some("files"));
        assert_eq!(back.name(1), None);
        // A count beyond the page ends where the page does.
        page[4] = 0xFF;
        page[5] = 0xFF;
        assert!(AppIdentities::decode(&page).name(1).is_none());
    }

    #[test]
    fn identifiers_only_and_never_beyond_the_page() {
        let mut t = AppIdentities::empty(PAGE);
        for bad in ["", "Files", "-x", "x-", "a/b", "org.servo.browser", "a-very-long-application-identifier-x"] {
            assert_eq!(t.grant(bad), Err(GrantError::BadAppId), "{bad}");
        }
        let mut n = 0;
        loop {
            let id = format!("{n:0>32}");
            match t.grant(&id) {
                Ok(_) => n += 1,
                Err(e) => {
                    assert_eq!(e, GrantError::Full);
                    break;
                }
            }
        }
        assert!(n >= AppIdentities::min_capacity(PAGE), "{n} identities of the longest kind fit");
        assert!(t.encode().len() <= PAGE);
        assert_eq!(t.grant("0"), Ok((n, true)), "a shorter one may still fit");
    }
}
