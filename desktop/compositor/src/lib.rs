//! Pure `#![no_std]` Silica OS desktop compositor engine.
//!
//! Manages multi-output virtual desktop geometry, damage rectangle accumulation
//! and coalescing, z-ordered windows with tiling and dragging, keyboard-first
//! shortcuts (`Command Prism`, `Capability Shield`, tiling, focus cycling, lock),
//! cached mineral-caustic wallpaper, optical glass backdrop blur for declared
//! `glass_regions`, 140 ms vsync-paced animations with strictly `0` idle wakeups
//! once settled, and root `silica.ui.A11y` tree construction and dispatch.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use silica_input::BTN_LEFT;
use silica_protocols::ui::compositor::{SurfaceRole, Theme as WireTheme};
use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, UiEvent};
use silica_protocols::ui::surface::{Configure, Tile};
use silica_ui::a11y::{A11yError, A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_FOCUS, Action as A11yAction, Role, STATE_FOCUSED};
use silica_ui::blur::draw_glass_panel;
use silica_ui::chrome::{
    CapGrantView, DockHover, DockLayout, DockState, PopoverHits, PrismItem, draw_cap_popover, draw_command_prism_hits, draw_dock,
    layout_dock, render_wallpaper,
};
use silica_ui::draw::{Icon, draw_icon, draw_shadow, fill_rounded_rect, sd_rounded_box, stroke_rounded_rect};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect, blend_pixel_linear};
use silica_ui::tokens::{Color, ThemeKind, theme};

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
/// Number of 16-byte `UiEvent` records per 4 KiB client event ring (`64 + 128 * 16 = 2112 <= 4096`).
pub const EVENT_RING_CAPACITY: u32 = 128;
/// Vertical pixels reserved at the bottom of the primary output for the Telemetry Rail.
pub const DOCK_RESERVE_H: u32 = 80;
/// Top window header strip height (in pixels) used for dragging and bare hairline controls.
pub const WINDOW_HEADER_H: i32 = 34;
/// Outer corner radius (in pixels) applied to floating and half-tiled windows.
const WINDOW_CORNER_RADIUS: u32 = 12;
/// Extra damage margin around floating/tiled windows to cover elevation drop shadows cleanly.
const WINDOW_SHADOW_PAD: i32 = 28;
/// Extra vertical band above the Telemetry Rail reserved for floating hover tooltip pills.
const DOCK_TOOLTIP_PAD: u32 = 42;
/// Magnetic edge alignment threshold (in pixels) when gliding a window near screen borders.
const EDGE_MAGNET_PX: i32 = 8;
/// Double-click interval (in nanoseconds) on a window header to toggle Maximize/Restore.
const HEADER_DBLCLICK_NS: u64 = 350_000_000;
/// Duration of popover, Command Prism, and window-snap animations (140 ms).
pub const ANIMATION_DURATION_NS: u64 = 140_000_000;
/// Nominal 60 Hz frame pacing interval while an animation is in flight (~16.67 ms).
pub const FRAME_INTERVAL_NS: u64 = 16_666_667;
/// Software cursor bounding size in pixels.
const CURSOR_SIZE: u32 = 20;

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

/// Encode `UiEvent::Configure` flags (`bit 0` focused, `bit 1` dark_theme, `bits 2..5` tile).
#[inline]
pub const fn encode_configure_flags(focused: bool, dark: bool, tile: Tile) -> u32 {
    (if focused { 1 } else { 0 }) | (if dark { 2 } else { 0 }) | ((tile.raw() & 0x7) << 2)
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
        // Coalesce overlapping or touching rectangles to a fixed point.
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
}

impl OutputGeometry {
    /// Bounding rectangle in virtual desktop coordinates.
    #[inline]
    pub const fn desktop_rect(self) -> Rect {
        Rect::new(self.x, self.y, self.width, self.height)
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

/// Compositor-managed state for one client window surface.
#[derive(Clone, Debug)]
pub struct WindowState {
    pub id: u32,
    pub title: String,
    pub app_id: String,
    pub role: SurfaceRole,
    pub tile: Tile,
    pub rect: Rect,
    pub restore_rect: Rect,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub glass_regions: Vec<Rect>,
    pub focused: bool,
    pub visible: bool,
    pub configure_serial: u64,
    pub pending_close: bool,
}

/// Chrome hit rectangles along a window's top 34 px header strip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowChromeRects {
    pub header: Rect,
    pub split: Rect,
    pub expand: Rect,
    pub close: Rect,
}

impl WindowState {
    /// Compute top-header drag and hairline button rectangles matching `silica_ui::chrome::draw_window_header`.
    pub fn chrome_rects(&self) -> WindowChromeRects {
        let vis_w = if self.width > 0 { self.width.min(self.rect.w) } else { self.rect.w };
        let vis_h = if self.height > 0 { self.height.min(self.rect.h) } else { self.rect.h };
        let header_h = (WINDOW_HEADER_H as u32).min(vis_h);
        let header = Rect::new(self.rect.x, self.rect.y, vis_w, header_h);
        let ctrl_size: u32 = 24;
        let ctrl_gap: i32 = 4;
        let ctrl_y = self.rect.y + ((header_h as i32 - ctrl_size as i32) / 2);
        let close_x = header.right() - 10 - (ctrl_size as i32);
        let expand_x = close_x - ctrl_gap - (ctrl_size as i32);
        let split_x = expand_x - ctrl_gap - (ctrl_size as i32);
        WindowChromeRects {
            header,
            split: Rect::new(split_x, ctrl_y, ctrl_size, ctrl_size),
            expand: Rect::new(expand_x, ctrl_y, ctrl_size, ctrl_size),
            close: Rect::new(close_x, ctrl_y, ctrl_size, ctrl_size),
        }
    }

    /// Build a wire [`Configure`] snapshot for this surface.
    pub fn configure(&self, dark_theme: bool) -> Configure {
        Configure {
            serial: self.configure_serial,
            width: self.rect.w,
            height: self.rect.h,
            scale_pct: 100,
            focused: self.focused,
            dark_theme,
            tile: self.tile,
            closed: self.pending_close,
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

const PRISM_CATALOG: [PrismEntry; 7] = [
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
        category: "Applications",
        title: "Browser",
        subtitle: "Capability-isolated Servo web browser",
        icon: Icon::Browser,
        action: PrismAction::Launch("browser"),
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
    Split,
    Expand,
    Close,
}

/// Active window drag operation including edge-snap preview and drag-to-unsnap tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DragState {
    window_id: u32,
    offset_x: i32,
    offset_y: i32,
    start_px: i32,
    start_py: i32,
    started_tiled: bool,
    snap_preview: Option<Tile>,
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
    DockShield,
    RevokeGrant(u64),
    PrismDialog,
    PrismItem(usize),
    Popover,
    Window(u32),
}

/// Pure `#![no_std]` compositor core holding windows, chrome, cached wallpaper,
/// damage trackers, input state, animation timing, and the root A11y tree.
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
    prism_open: bool,
    prism_query: String,
    prism_selected: usize,
    last_prism_rect: Rect,
    last_prism_rows: Vec<Rect>,
    cap_popover_open: bool,
    hovered_revoke: Option<usize>,
    last_popover_hits: PopoverHits,
    hovered_dock: Option<DockHover>,
    pressed_dock: Option<DockHover>,
    hovered_win_ctrl: Option<(u32, WindowCtrl)>,
    pressed_win_ctrl: Option<(u32, WindowCtrl)>,
    last_header_click: Option<(u32, u64)>,
    telemetry: OwnedTelemetry,
    grants: Vec<OwnedGrant>,
    cursor_x: i32,
    cursor_y: i32,
    cursor_visible: bool,
    dragging: Option<DragState>,
    keyboard: KeyboardState,
    animation: Option<AnimationState>,
    stats: CompositorStats,
    atlas: GlyphAtlas,
    a11y: A11yTree,
    a11y_targets: Vec<(u32, A11yTarget)>,
    window_a11y_ids: Vec<(u32, u32)>,
    pending_shell_action: ShellAction,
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
            last_prism_rect: Rect::EMPTY,
            last_prism_rows: Vec::new(),
            cap_popover_open: false,
            hovered_revoke: None,
            last_popover_hits: PopoverHits::default(),
            hovered_dock: None,
            pressed_dock: None,
            hovered_win_ctrl: None,
            pressed_win_ctrl: None,
            last_header_click: None,
            telemetry: OwnedTelemetry::default(),
            grants: Vec::new(),
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: false,
            dragging: None,
            keyboard: KeyboardState::default(),
            animation: None,
            stats: CompositorStats::default(),
            atlas: GlyphAtlas::new(),
            a11y: A11yTree::new(),
            a11y_targets: Vec::new(),
            window_a11y_ids: Vec::new(),
            pending_shell_action: ShellAction::default(),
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
        self.damage.clear();
        for o in &outputs {
            let mut dt = DamageTracker::new(o.width, o.height);
            dt.mark_full();
            self.damage.push(dt);
        }
        self.outputs = outputs;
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

    /// Usable tiling work area on the primary output (excludes the bottom Telemetry Rail reserve).
    pub fn work_area(&self) -> Rect {
        match self.primary_output() {
            Some(p) => Rect::new(p.x, p.y, p.width, p.height.saturating_sub(DOCK_RESERVE_H).max(120)),
            None => Rect::new(0, 0, 1280, 720u32.saturating_sub(DOCK_RESERVE_H)),
        }
    }

    /// Current visual theme (`DaylightQuartz` or `DarkPrism`).
    #[inline]
    pub const fn theme_kind(&self) -> ThemeKind {
        self.theme
    }

    /// Switch the live visual theme, invalidate the cached wallpaper, mark all outputs dirty,
    /// and notify all open surfaces with `UiEvent::Theme`.
    pub fn set_theme(&mut self, kind: ThemeKind) {
        if self.theme == kind {
            return;
        }
        self.theme = kind;
        self.wallpaper_theme = None;
        self.mark_all_outputs_dirty();
        let dark = kind.is_dark();
        for w in &self.windows {
            self.outgoing_events.push((w.id, UiEvent::Theme { dark }));
        }
    }

    /// Toggle between `DaylightQuartz` and `DarkPrism`.
    pub fn toggle_theme(&mut self) {
        self.set_theme(self.theme.toggled());
    }

    /// Whether the session is currently locked (hides all non-Login user windows).
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Set lock state; locking dismisses overlays/drag, hides user windows, and focuses Login surface.
    pub fn set_locked(&mut self, locked: bool) {
        if self.locked == locked {
            return;
        }
        self.locked = locked;
        self.dragging = None;
        self.hovered_dock = None;
        self.pressed_dock = None;
        self.hovered_win_ctrl = None;
        self.pressed_win_ctrl = None;
        self.last_header_click = None;
        if locked {
            self.prism_open = false;
            self.cap_popover_open = false;
            // Focus login surface if present, blur non-login surfaces.
            let login_id = self.windows.iter().rev().find(|w| w.role == SurfaceRole::Login).map(|w| w.id);
            self.apply_focus(login_id);
        } else {
            let top_id = self.windows.iter().rev().find(|w| w.visible && w.role != SurfaceRole::Login).map(|w| w.id);
            self.apply_focus(top_id);
        }
        self.mark_all_outputs_dirty();
    }

    /// Update bottom Telemetry Rail values and Capability Shield grant entries.
    pub fn set_telemetry(&mut self, telemetry: OwnedTelemetry, grants: Vec<OwnedGrant>) {
        self.telemetry = telemetry;
        self.grants = grants;
        if let Some(p) = self.primary_output() {
            let dock_rect = Rect::new(p.x, p.y + (p.height as i32) - (DOCK_RESERVE_H as i32), p.width, DOCK_RESERVE_H);
            self.mark_desktop_damage(dock_rect);
            if self.cap_popover_open {
                self.mark_all_outputs_dirty();
            }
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

    /// Read current z-ordered windows (back-to-front).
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

    /// Whether the Capability Shield popover is open.
    #[inline]
    pub const fn is_cap_popover_open(&self) -> bool {
        self.cap_popover_open
    }

    /// Current pointer coordinates in virtual desktop space and visibility flag.
    #[inline]
    pub const fn cursor(&self) -> (i32, i32, bool) {
        (self.cursor_x, self.cursor_y, self.cursor_visible)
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

    /// Current eased animation progress in `[0.0, 1.0]` (`1.0` when settled).
    pub fn animation_progress(&self) -> f32 {
        match self.animation {
            Some(a) => (a.progress_milli as f32) / 1000.0,
            None => 1.0,
        }
    }

    /// Start a 140 ms critically damped cubic-out chrome/snap animation at `now_ns`.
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
            self.mark_all_outputs_dirty();
            return true;
        }
        let elapsed = now_ns.saturating_sub(anim.start_ns) as f32;
        let dur = anim.end_ns.saturating_sub(anim.start_ns).max(1) as f32;
        let t = (elapsed / dur).clamp(0.0, 1.0);
        let inv = 1.0 - t;
        let eased = 1.0 - inv * inv * inv; // 1 - (1 - t)^3
        anim.progress_milli = (eased * 1000.0 + 0.5) as u32;
        anim.next_frame_ns = now_ns.saturating_add(FRAME_INTERVAL_NS).min(anim.end_ns);
        self.animation = Some(anim);
        self.mark_all_outputs_dirty();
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

    /// Take and clear any pending [`ShellAction`] (for `poll_shell_action`).
    pub fn take_shell_action(&mut self) -> ShellAction {
        core::mem::take(&mut self.pending_shell_action)
    }

    /// Whether a non-empty [`ShellAction`] is currently queued.
    #[inline]
    pub fn has_pending_shell_action(&self) -> bool {
        !self.pending_shell_action.is_empty()
    }

    /// Drain queued per-surface [`UiEvent`]s to deliver over client event rings.
    pub fn drain_surface_events(&mut self) -> Vec<(u32, UiEvent)> {
        core::mem::take(&mut self.outgoing_events)
    }

    /// Allocate and register a new window surface; returns its assigned `surface_id`.
    pub fn create_surface(&mut self, title: &str, app_id: &str, role: SurfaceRole, width: u32, height: u32) -> Option<u32> {
        if self.windows.len() >= MAX_SURFACES {
            return None;
        }
        let id = self.next_surface_id;
        self.next_surface_id = self.next_surface_id.wrapping_add(1).max(1);

        let work = self.work_area();
        let (rect, tile) = match role {
            SurfaceRole::Login => {
                // Login surfaces cover the primary output cleanly.
                let full = self.primary_output().map_or(work, OutputGeometry::desktop_rect);
                (full, Tile::Maximized)
            }
            _ => {
                let w = width.clamp(240, work.w.max(240));
                let h = height.clamp(160, work.h.max(160));
                let step = (self.next_cascade % 6) * 28;
                self.next_cascade = self.next_cascade.wrapping_add(1);
                let x = work.x + 48 + step;
                let y = work.y + 40 + step;
                let clamped_x = x.min(work.right() - (w as i32)).max(work.x);
                let clamped_y = y.min(work.bottom() - (h as i32)).max(work.y);
                (Rect::new(clamped_x, clamped_y, w, h), Tile::Floating)
            }
        };

        let should_focus = if self.locked { role == SurfaceRole::Login } else { true };
        let win = WindowState {
            id,
            title: String::from(title),
            app_id: String::from(app_id),
            role,
            tile,
            rect,
            restore_rect: rect,
            width: 0,
            height: 0,
            stride: 0,
            glass_regions: Vec::new(),
            focused: false,
            visible: false,
            configure_serial: 1,
            pending_close: false,
        };
        self.windows.push(win);
        if should_focus {
            self.apply_focus(Some(id));
        }
        Some(id)
    }

    /// Damage rectangle for a window including its architectural drop shadow.
    fn window_damage_rect(win: &WindowState) -> Rect {
        if win.role == SurfaceRole::Login || win.tile == Tile::Maximized { win.rect } else { win.rect.inset(-WINDOW_SHADOW_PAD) }
    }

    /// Damage rectangle covering the bottom Telemetry Rail plus any floating hover tooltip pill.
    fn dock_damage_rect(&self) -> Option<Rect> {
        let p = self.primary_output()?;
        let total_h = (DOCK_RESERVE_H + DOCK_TOOLTIP_PAD).min(p.height);
        Some(Rect::new(p.x, p.y + (p.height as i32) - (total_h as i32), p.width, total_h))
    }

    /// Target tile geometry for an active edge-snap preview.
    fn snap_preview_rect(&self, tile: Tile) -> Rect {
        let work = self.work_area();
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
        if !dl.browser.is_empty() && dl.browser.contains(px, py) {
            return Some(DockHover::Browser);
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
        if self.locked || self.prism_open || self.cap_popover_open {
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
        } else {
            None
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
                let pr = self.snap_preview_rect(tile);
                self.mark_desktop_damage(pr.inset(-4));
            }
            self.dragging = None;
        }
        if self.hovered_win_ctrl.is_some_and(|(wid, _)| wid == id) {
            self.hovered_win_ctrl = None;
        }
        if self.pressed_win_ctrl.is_some_and(|(wid, _)| wid == id) {
            self.pressed_win_ctrl = None;
        }
        self.mark_desktop_damage(Self::window_damage_rect(&removed));
        if removed.focused {
            let next_focus = self.windows.iter().rev().find(|w| w.visible && (!self.locked || w.role == SurfaceRole::Login)).map(|w| w.id);
            self.apply_focus(next_focus);
        }
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        true
    }

    /// Record newly attached pixel buffer geometry on surface `id`.
    pub fn attach_surface(&mut self, id: u32, width: u32, height: u32, stride: u32) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        win.width = width;
        win.height = height;
        win.stride = stride;
        true
    }

    /// Commit damaged surface-local rectangles and make the surface visible.
    pub fn commit_surface(&mut self, id: u32, damage_rects: &[Rect]) -> bool {
        let Some(idx) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        let was_visible = self.windows[idx].visible;
        self.windows[idx].visible = true;
        let rect = self.windows[idx].rect;
        let dmg_full = Self::window_damage_rect(&self.windows[idx]);
        if !was_visible || damage_rects.is_empty() {
            self.mark_desktop_damage(dmg_full);
        } else {
            for &r in damage_rects {
                let world = Rect::new(rect.x.saturating_add(r.x), rect.y.saturating_add(r.y), r.w, r.h).intersect(rect);
                self.mark_desktop_damage(world);
            }
        }
        if !was_visible && let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        true
    }

    /// Update a surface's title and `app_id`.
    pub fn set_surface_title(&mut self, id: u32, title: &str, app_id: &str) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        win.title.clear();
        win.title.push_str(title);
        win.app_id.clear();
        win.app_id.push_str(app_id);
        let rect = win.rect;
        self.mark_desktop_damage(rect);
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
        self.mark_desktop_damage(rect);
        true
    }

    /// Return the current [`Configure`] state for surface `id`.
    pub fn configure_for(&self, id: u32) -> Option<Configure> {
        let dark = self.theme.is_dark();
        self.windows.iter().find(|w| w.id == id).map(|w| w.configure(dark))
    }

    /// Acknowledge receipt of a configure serial.
    pub fn ack_configure(&mut self, id: u32, _serial: u64) -> bool {
        self.windows.iter().any(|w| w.id == id)
    }

    /// Apply a client-initiated tile transition or close request.
    pub fn request_surface_action(&mut self, id: u32, tile: Tile, close: bool, now_ns: u64) -> bool {
        if close {
            return self.remove_surface(id);
        }
        self.tile_window(id, tile, now_ns)
    }

    /// Focus and raise window `id` to the top of the z-order.
    pub fn focus_window(&mut self, id: u32) -> bool {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        if self.locked && self.windows[pos].role != SurfaceRole::Login {
            return false;
        }
        let win = self.windows.remove(pos);
        let dmg = Self::window_damage_rect(&win);
        self.windows.push(win);
        self.apply_focus(Some(id));
        self.mark_desktop_damage(dmg);
        if let Some(dock_rect) = self.dock_damage_rect() {
            self.mark_desktop_damage(dock_rect);
        }
        true
    }

    /// Apply focus flag changes and queue `UiEvent::Focus` transitions.
    fn apply_focus(&mut self, target: Option<u32>) {
        for w in &mut self.windows {
            let want = target == Some(w.id);
            if w.focused != want {
                w.focused = want;
                self.outgoing_events.push((w.id, UiEvent::Focus { focused: want }));
            }
        }
    }

    /// Tile or restore window `id`, respecting the bottom Telemetry Rail reserve (`screen_h - 80`).
    pub fn tile_window(&mut self, id: u32, tile: Tile, now_ns: u64) -> bool {
        let work = self.work_area();
        let Some(idx) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        let old_dmg = Self::window_damage_rect(&self.windows[idx]);
        let old_rect = self.windows[idx].rect;
        let old_tile = self.windows[idx].tile;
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
                let mut r = self.windows[idx].restore_rect;
                r.w = r.w.clamp(240, work.w.max(240));
                r.h = r.h.clamp(160, work.h.max(160));
                r.x = r.x.clamp(work.x, (work.right() - (r.w as i32)).max(work.x));
                r.y = r.y.clamp(work.y, (work.bottom() - (r.h as i32)).max(work.y));
                r
            }
        };

        let win = &mut self.windows[idx];
        win.tile = tile;
        win.rect = new_rect;
        win.configure_serial = win.configure_serial.saturating_add(1);
        let flags = encode_configure_flags(win.focused, self.theme.is_dark(), tile);
        let wid = win.id;
        let new_dmg = Self::window_damage_rect(win);
        self.outgoing_events.push((wid, UiEvent::Configure { width: new_rect.w, height: new_rect.h, flags }));
        self.mark_desktop_damage(old_dmg);
        self.mark_desktop_damage(new_dmg);
        self.start_animation(now_ns);
        true
    }

    /// Cycle focus to the next visible non-login window (`Super+Tab` / `Alt+Tab`).
    fn cycle_focus(&mut self) {
        let eligible: Vec<u32> = self.windows.iter().filter(|w| w.visible && w.role != SurfaceRole::Login).map(|w| w.id).collect();
        if eligible.len() < 2 {
            if let Some(&only) = eligible.first() {
                self.focus_window(only);
            }
            return;
        }
        // Top window is last in `windows`; raise the bottom-most eligible window to cycle cleanly.
        let next_id = eligible[0];
        self.focus_window(next_id);
    }

    /// Focus an existing window matching `app_id`, or queue a `ShellAction::launch_app`.
    fn focus_or_launch_app(&mut self, app_id: &str) -> ShellAction {
        if let Some(id) = self.windows.iter().rev().find(|w| w.app_id.eq_ignore_ascii_case(app_id)).map(|w| w.id) {
            self.focus_window(id);
            ShellAction::default()
        } else {
            let act = ShellAction { launch_app: Some(String::from(app_id)), ..Default::default() };
            self.pending_shell_action.merge(act.clone());
            act
        }
    }

    /// Return filtered Command Prism catalog entries matching `self.prism_query`.
    fn filtered_prism_entries(&self) -> Vec<PrismEntry> {
        let q = self.prism_query.trim();
        if q.is_empty() {
            return PRISM_CATALOG.to_vec();
        }
        PRISM_CATALOG
            .iter()
            .copied()
            .filter(|e| contains_ascii_ci(e.title, q) || contains_ascii_ci(e.subtitle, q) || contains_ascii_ci(e.category, q))
            .collect()
    }

    /// Execute the selected Command Prism entry and close the overlay.
    fn execute_prism_selection(&mut self, now_ns: u64) -> ShellAction {
        let matches = self.filtered_prism_entries();
        let entry = matches.get(self.prism_selected).or_else(|| matches.first()).copied();
        self.prism_open = false;
        self.prism_query.clear();
        self.prism_selected = 0;
        self.mark_all_outputs_dirty();
        let Some(entry) = entry else {
            return ShellAction::default();
        };
        match entry.action {
            PrismAction::Launch(app) => self.focus_or_launch_app(app),
            PrismAction::OpenShield => {
                self.cap_popover_open = true;
                self.start_animation(now_ns);
                ShellAction::default()
            }
            PrismAction::ToggleTheme => {
                self.toggle_theme();
                let act = ShellAction { toggle_theme: true, ..Default::default() };
                self.pending_shell_action.merge(act.clone());
                act
            }
            PrismAction::LockSession => {
                let act = ShellAction { lock_requested: true, ..Default::default() };
                self.pending_shell_action.merge(act.clone());
                act
            }
        }
    }

    /// Toggle Command Prism overlay.
    fn toggle_prism(&mut self, now_ns: u64) {
        self.prism_open = !self.prism_open;
        if self.prism_open {
            self.cap_popover_open = false;
            self.prism_query.clear();
            self.prism_selected = 0;
        }
        self.start_animation(now_ns);
        self.mark_all_outputs_dirty();
    }

    /// Toggle Capability Shield popover.
    fn toggle_cap_popover(&mut self, now_ns: u64) {
        self.cap_popover_open = !self.cap_popover_open;
        if self.cap_popover_open {
            self.prism_open = false;
        }
        self.hovered_revoke = None;
        self.start_animation(now_ns);
        self.mark_all_outputs_dirty();
    }

    /// Handle a USB HID keyboard key event (`usage`, `down`) at monotonic `now_ns`.
    /// Returns any immediate [`ShellAction`] produced (also queued for `poll_shell_action`).
    pub fn handle_key(&mut self, usage: u16, down: bool, now_ns: u64) -> ShellAction {
        let super_tapped = self.keyboard.update_modifiers(usage, down);
        let mods = self.keyboard.mods();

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
                self.pending_shell_action.merge(act.clone());
                return act;
            }
            // Super+S: toggle Capability Shield popover.
            if usage == hid::KEY_S && (mods & MOD_SUPER) != 0 {
                self.toggle_cap_popover(now_ns);
                return ShellAction::default();
            }
            // Super+Tab or Alt+Tab: cycle focused window.
            if usage == hid::KEY_TAB && (mods & (MOD_SUPER | MOD_ALT)) != 0 {
                self.prism_open = false;
                self.cap_popover_open = false;
                self.cycle_focus();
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
                // Super+1..5: Dock slot launcher / switcher.
                match usage {
                    hid::KEY_1 => {
                        self.toggle_prism(now_ns);
                        return ShellAction::default();
                    }
                    hid::KEY_2 => return self.focus_or_launch_app("terminal"),
                    hid::KEY_3 => return self.focus_or_launch_app("files"),
                    hid::KEY_4 => return self.focus_or_launch_app("settings"),
                    hid::KEY_5 => return self.focus_or_launch_app("browser"),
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
                hid::KEY_ESC => {
                    self.prism_open = false;
                    self.prism_query.clear();
                    self.prism_selected = 0;
                    self.mark_all_outputs_dirty();
                }
                hid::KEY_UP => {
                    let count = self.filtered_prism_entries().len();
                    if count > 0 {
                        self.prism_selected = if self.prism_selected == 0 { count - 1 } else { self.prism_selected - 1 };
                        self.mark_all_outputs_dirty();
                    }
                }
                hid::KEY_DOWN => {
                    let count = self.filtered_prism_entries().len();
                    if count > 0 {
                        self.prism_selected = (self.prism_selected + 1) % count;
                        self.mark_all_outputs_dirty();
                    }
                }
                hid::KEY_ENTER => return self.execute_prism_selection(now_ns),
                hid::KEY_BACKSPACE => {
                    self.prism_query.pop();
                    self.prism_selected = 0;
                    self.mark_all_outputs_dirty();
                }
                _ => {
                    if (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == 0
                        && let Some(c) = self.keyboard.translate_char(usage)
                        && self.prism_query.len() < 64
                    {
                        self.prism_query.push(c);
                        self.prism_selected = 0;
                        self.mark_all_outputs_dirty();
                    }
                }
            }
            return ShellAction::default();
        }

        // Esc dismisses Capability Shield popover.
        if !self.locked && self.cap_popover_open && down && usage == hid::KEY_ESC {
            self.cap_popover_open = false;
            self.hovered_revoke = None;
            self.mark_all_outputs_dirty();
            return ShellAction::default();
        }

        // Forward key event to focused visible surface (strictly Login-only when locked).
        let target = self
            .windows
            .iter()
            .rev()
            .find(|w| w.focused && w.visible && (!self.locked || w.role == SurfaceRole::Login))
            .or_else(|| if self.locked { self.windows.iter().rev().find(|w| w.visible && w.role == SurfaceRole::Login) } else { None });
        if let Some(win) = target {
            let ch = if (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == 0 {
                self.keyboard.translate_char(usage).map_or(0, |c| c as u32)
            } else {
                0
            };
            self.outgoing_events.push((win.id, UiEvent::Key { usage, pressed: down, mods, ch }));
        }
        ShellAction::default()
    }

    /// Move pointer to absolute logical desktop coordinate `(x, y)`.
    pub fn handle_pointer_move(&mut self, x: i32, y: i32, hw_cursor: bool) {
        let (nx, ny) = self.clamp_to_desktop(x, y);
        let old_rect = Rect::new(self.cursor_x, self.cursor_y, CURSOR_SIZE, CURSOR_SIZE);
        let changed = !self.cursor_visible || nx != self.cursor_x || ny != self.cursor_y;
        self.cursor_x = nx;
        self.cursor_y = ny;
        self.cursor_visible = true;

        if changed && !hw_cursor {
            self.mark_desktop_damage(old_rect);
            self.mark_desktop_damage(Rect::new(nx, ny, CURSOR_SIZE, CURSOR_SIZE));
        }

        // Active window drag: smooth edge gliding, drag-to-unsnap from tiled/maximized,
        // soft magnetic flush alignment, and glass edge-snap preview zones.
        if let Some(mut drag) = self.dragging {
            let desktop = self.desktop_bounds();
            let work = self.work_area();
            if let Some(idx) = self.windows.iter().position(|w| w.id == drag.window_id) {
                let old_dmg = Self::window_damage_rect(&self.windows[idx]);
                let old_win_rect = self.windows[idx].rect;

                // Dragging a maximized or half-tiled window tears it cleanly back to its
                // floating `restore_rect`, preserving the proportional horizontal grab point.
                if drag.started_tiled && ((nx - drag.start_px).abs() >= 6 || (ny - drag.start_py).abs() >= 6) {
                    let mut r = self.windows[idx].restore_rect;
                    r.w = r.w.clamp(240, work.w.max(240));
                    r.h = r.h.clamp(160, work.h.max(160));
                    let old_w = old_win_rect.w.max(1) as i64;
                    let scaled_off = ((drag.offset_x as i64) * (r.w as i64)) / old_w;
                    drag.offset_x = scaled_off.clamp(24, (r.w as i64).saturating_sub(96).max(24)) as i32;
                    drag.offset_y = drag.offset_y.clamp(4, WINDOW_HEADER_H - 4);
                    drag.started_tiled = false;

                    let win = &mut self.windows[idx];
                    win.tile = Tile::Floating;
                    win.rect.w = r.w;
                    win.rect.h = r.h;
                    win.configure_serial = win.configure_serial.saturating_add(1);
                    let flags = encode_configure_flags(win.focused, self.theme.is_dark(), Tile::Floating);
                    let wid = win.id;
                    self.outgoing_events.push((wid, UiEvent::Configure { width: r.w, height: r.h, flags }));
                }

                // Compute smooth border-gliding coordinates:
                // - Horizontally glide smoothly past left/right edges while keeping >= 96 px
                //   of titlebar always reachable, with gentle 8 px magnetic flush snap to borders.
                // - Vertically glide smoothly from top edge all the way down to screen bottom - header,
                //   with gentle 8 px magnetic flush snap at top and right above the floating dock.
                let win_w = self.windows[idx].rect.w as i32;
                let win_h = self.windows[idx].rect.h as i32;
                let keep_x = 96.min(win_w.max(32));
                let min_x = desktop.x - win_w + keep_x;
                let max_x = desktop.right() - keep_x;
                let mut new_x = (nx - drag.offset_x).clamp(min_x, max_x.max(min_x));
                if (new_x - desktop.x).abs() <= EDGE_MAGNET_PX {
                    new_x = desktop.x;
                } else if ((new_x + win_w) - desktop.right()).abs() <= EDGE_MAGNET_PX {
                    new_x = desktop.right() - win_w;
                }

                let min_y = desktop.y;
                let max_y = (desktop.bottom() - WINDOW_HEADER_H).max(min_y);
                let mut new_y = (ny - drag.offset_y).clamp(min_y, max_y);
                if (new_y - work.y).abs() <= EDGE_MAGNET_PX {
                    new_y = work.y;
                } else if ((new_y + win_h) - work.bottom()).abs() <= EDGE_MAGNET_PX {
                    new_y = (work.bottom() - win_h).clamp(min_y, max_y);
                }

                // Update glass edge-snap preview when the pointer glides into a screen edge.
                let next_preview = if !desktop.is_empty() && nx <= desktop.x + 6 {
                    Some(Tile::Left)
                } else if !desktop.is_empty() && nx >= desktop.right().saturating_sub(7) {
                    Some(Tile::Right)
                } else if !desktop.is_empty() && ny <= desktop.y + 4 {
                    Some(Tile::Maximized)
                } else {
                    None
                };

                if next_preview != drag.snap_preview {
                    if let Some(old_tile) = drag.snap_preview {
                        let r = self.snap_preview_rect(old_tile);
                        self.mark_desktop_damage(r.inset(-6));
                    }
                    if let Some(new_tile) = next_preview {
                        let r = self.snap_preview_rect(new_tile);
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
                    let new_dmg = Self::window_damage_rect(&self.windows[idx]);
                    self.mark_desktop_damage(old_dmg);
                    self.mark_desktop_damage(new_dmg);
                }
            }
            return;
        }

        // Update hover highlight for Command Prism rows.
        if !self.locked && self.prism_open {
            if let Some(row_idx) = self.last_prism_rows.iter().position(|r| r.contains(nx, ny))
                && row_idx != self.prism_selected
            {
                self.prism_selected = row_idx;
                self.mark_desktop_damage(self.last_prism_rect.inset(-4));
            }
            if self.last_prism_rect.contains(nx, ny) {
                return;
            }
        }

        // Update hover highlight for bottom Telemetry Rail items + floating tooltip pill.
        if !self.locked {
            let next_dock_hov = self.dock_item_at(nx, ny);
            if next_dock_hov != self.hovered_dock {
                self.hovered_dock = next_dock_hov;
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
            }
        }

        // Update hover highlight for window top-right hairline controls `[split] [expand] [x]`.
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

        // Update hover highlight for Capability Shield popover revoke buttons.
        if !self.locked && self.cap_popover_open {
            let hovered = self.last_popover_hits.revoke_buttons.iter().position(|(_, r)| r.contains(nx, ny));
            if hovered != self.hovered_revoke {
                self.hovered_revoke = hovered;
                self.mark_desktop_damage(self.last_popover_hits.bounds);
            }
            if self.last_popover_hits.bounds.contains(nx, ny) {
                return;
            }
        }

        // Do not leak pointer motion through the Telemetry Rail to windows behind it.
        if !self.locked && self.primary_dock_layout().is_some_and(|dl| dl.dock.contains(nx, py_for_dock(ny))) {
            return;
        }

        // Forward pointer motion to topmost visible window under cursor.
        if let Some(win) = self.window_at(nx, ny) {
            let lx = nx - win.rect.x;
            let ly = ny - win.rect.y;
            let mods = self.keyboard.mods();
            self.outgoing_events.push((win.id, UiEvent::PointerMove { x: lx, y: ly, mods }));
        }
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
        let (px, py) = (self.cursor_x, self.cursor_y);
        let mods = self.keyboard.mods();

        if button == BTN_LEFT && !pressed {
            if self.pressed_dock.take().is_some()
                && let Some(dock_rect) = self.dock_damage_rect()
            {
                self.mark_desktop_damage(dock_rect);
            }
            if let Some((wid, _)) = self.pressed_win_ctrl.take()
                && let Some(w) = self.window(wid)
            {
                let hr = w.chrome_rects().header;
                self.mark_desktop_damage(hr);
            }
            if let Some(drag) = self.dragging.take() {
                if let Some(tile) = drag.snap_preview {
                    let pr = self.snap_preview_rect(tile);
                    self.mark_desktop_damage(pr.inset(-6));
                    self.tile_window(drag.window_id, tile, now_ns);
                } else if let Some(w) = self.window(drag.window_id) {
                    let dmg = Self::window_damage_rect(w);
                    self.mark_desktop_damage(dmg);
                }
                return ShellAction::default();
            }
        }

        if !self.locked && button == BTN_LEFT && pressed {
            // 1. Command Prism overlay hit-testing.
            if self.prism_open {
                if !self.last_prism_rect.contains(px, py) {
                    self.prism_open = false;
                    self.prism_query.clear();
                    self.prism_selected = 0;
                    self.mark_all_outputs_dirty();
                } else {
                    // Clicking any visible result row executes that exact item.
                    if let Some(row_idx) = self.last_prism_rows.iter().position(|r| r.contains(px, py)) {
                        self.prism_selected = row_idx;
                        return self.execute_prism_selection(now_ns);
                    }
                    let list_top = self.last_prism_rect.y + 60;
                    if py >= list_top && py < self.last_prism_rect.bottom() - 32 {
                        return self.execute_prism_selection(now_ns);
                    }
                    return ShellAction::default();
                }
            }

            // 2. Capability Shield popover hit-testing.
            if self.cap_popover_open {
                let revoke_hit =
                    self.last_popover_hits.revoke_buttons.iter().find(|(_, r)| r.contains(px, py)).map(|(grant_id, _)| *grant_id);
                if let Some(grant_id) = revoke_hit {
                    let act = ShellAction { revoke_grant_id: Some(grant_id), ..Default::default() };
                    self.pending_shell_action.merge(act.clone());
                    self.mark_all_outputs_dirty();
                    return act;
                }
                if self.last_popover_hits.bounds.contains(px, py) {
                    return ShellAction::default();
                }
                // Click outside closes popover (fall through unless clicking shield tile below).
                let dock_layout = self.primary_dock_layout();
                if !dock_layout.is_some_and(|dl| dl.shield.contains(px, py)) {
                    self.cap_popover_open = false;
                    self.hovered_revoke = None;
                    self.mark_all_outputs_dirty();
                }
            }

            // 3. Bottom Telemetry Rail hit-testing (with tactile pressed feedback).
            if let Some(dl) = self.primary_dock_layout()
                && dl.dock.contains(px, py)
            {
                self.pressed_dock = self.dock_item_at(px, py);
                if let Some(dock_rect) = self.dock_damage_rect() {
                    self.mark_desktop_damage(dock_rect);
                }
                if dl.apps[0].contains(px, py) {
                    self.toggle_prism(now_ns);
                    return ShellAction::default();
                }
                if dl.apps[1].contains(px, py) {
                    return self.focus_or_launch_app("terminal");
                }
                if dl.apps[2].contains(px, py) {
                    return self.focus_or_launch_app("files");
                }
                if dl.apps[3].contains(px, py) || dl.audio.contains(px, py) || dl.network.contains(px, py) {
                    return self.focus_or_launch_app("settings");
                }
                if !dl.browser.is_empty() && dl.browser.contains(px, py) {
                    return self.focus_or_launch_app("browser");
                }
                if dl.shield.contains(px, py) {
                    self.toggle_cap_popover(now_ns);
                    return ShellAction::default();
                }
                return ShellAction::default();
            }

            // 4. Window hit-testing (front-to-back).
            if let Some((wid, rect, tile, chrome)) = self.window_at(px, py).map(|w| (w.id, w.rect, w.tile, w.chrome_rects())) {
                self.focus_window(wid);
                if chrome.header.contains(px, py) {
                    if chrome.close.contains(px, py) {
                        self.pressed_win_ctrl = Some((wid, WindowCtrl::Close));
                        if let Some(w) = self.windows.iter_mut().find(|w| w.id == wid) {
                            w.pending_close = true;
                        }
                        self.outgoing_events.push((wid, UiEvent::Close));
                        return ShellAction::default();
                    }
                    if chrome.expand.contains(px, py) {
                        self.pressed_win_ctrl = Some((wid, WindowCtrl::Expand));
                        let next_tile = if tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                        self.tile_window(wid, next_tile, now_ns);
                        return ShellAction::default();
                    }
                    if chrome.split.contains(px, py) {
                        self.pressed_win_ctrl = Some((wid, WindowCtrl::Split));
                        let next_tile = match tile {
                            Tile::Left => Tile::Right,
                            Tile::Right => Tile::Floating,
                            _ => Tile::Left,
                        };
                        self.tile_window(wid, next_tile, now_ns);
                        return ShellAction::default();
                    }
                    // Double-clicking the header smoothly toggles Maximize / Restore.
                    if let Some((prev_wid, prev_ns)) = self.last_header_click
                        && prev_wid == wid
                        && now_ns.saturating_sub(prev_ns) <= HEADER_DBLCLICK_NS
                    {
                        self.last_header_click = None;
                        let next_tile = if tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                        self.tile_window(wid, next_tile, now_ns);
                        return ShellAction::default();
                    }
                    self.last_header_click = Some((wid, now_ns));
                    // Header drag handle (lifts shadow + enables smooth border gliding & edge snap).
                    self.dragging = Some(DragState {
                        window_id: wid,
                        offset_x: px - rect.x,
                        offset_y: py - rect.y,
                        start_px: px,
                        start_py: py,
                        started_tiled: tile != Tile::Floating,
                        snap_preview: None,
                    });
                    if let Some(w) = self.window(wid) {
                        let dmg = Self::window_damage_rect(w);
                        self.mark_desktop_damage(dmg);
                    }
                    return ShellAction::default();
                }
                self.outgoing_events.push((wid, UiEvent::PointerButton { button, pressed: true, x: px - rect.x, y: py - rect.y, mods }));
                return ShellAction::default();
            }
            return ShellAction::default();
        }

        // Other buttons, button releases, or locked-mode login clicks forward directly.
        if let Some((wid, rect)) = self.window_at(px, py).map(|w| (w.id, w.rect)) {
            if pressed {
                self.focus_window(wid);
            }
            self.outgoing_events.push((wid, UiEvent::PointerButton { button, pressed, x: px - rect.x, y: py - rect.y, mods }));
        }
        ShellAction::default()
    }

    /// Handle pointer scroll wheel deltas `(dx, dy)`.
    pub fn handle_pointer_wheel(&mut self, dx: i32, dy: i32) {
        if dx == 0 && dy == 0 {
            return;
        }
        let mods = self.keyboard.mods();
        if let Some(win) = self.window_at(self.cursor_x, self.cursor_y) {
            self.outgoing_events.push((win.id, UiEvent::PointerWheel { dx, dy, mods }));
        }
    }

    /// Perform a semantic `silica.ui.A11y` action on a compositor-owned node ID.
    pub fn perform_a11y_action(&mut self, node_id: u32, action: A11yAction, now_ns: u64) -> Result<ShellAction, A11yError> {
        let Some(&(_, target)) = self.a11y_targets.iter().find(|&&(id, _)| id == node_id) else {
            return Err(A11yError::UnknownNode);
        };
        match (target, action) {
            (A11yTarget::DockApp(0), A11yAction::Activate) => {
                self.toggle_prism(now_ns);
                Ok(ShellAction::default())
            }
            (A11yTarget::DockApp(1), A11yAction::Activate) => Ok(self.focus_or_launch_app("terminal")),
            (A11yTarget::DockApp(2), A11yAction::Activate) => Ok(self.focus_or_launch_app("files")),
            (A11yTarget::DockApp(3), A11yAction::Activate) => Ok(self.focus_or_launch_app("settings")),
            (A11yTarget::DockApp(4), A11yAction::Activate) => Ok(self.focus_or_launch_app("browser")),
            (A11yTarget::DockShield, A11yAction::Activate) => {
                self.toggle_cap_popover(now_ns);
                Ok(ShellAction::default())
            }
            (A11yTarget::RevokeGrant(grant_id), A11yAction::Activate) => {
                let act = ShellAction { revoke_grant_id: Some(grant_id), ..Default::default() };
                self.pending_shell_action.merge(act.clone());
                self.mark_all_outputs_dirty();
                Ok(act)
            }
            (A11yTarget::PrismDialog, A11yAction::Dismiss) => {
                self.prism_open = false;
                self.prism_query.clear();
                self.prism_selected = 0;
                self.mark_all_outputs_dirty();
                Ok(ShellAction::default())
            }
            (A11yTarget::PrismItem(idx), A11yAction::Activate) => {
                self.prism_selected = idx;
                Ok(self.execute_prism_selection(now_ns))
            }
            (A11yTarget::Popover, A11yAction::Dismiss) => {
                self.cap_popover_open = false;
                self.hovered_revoke = None;
                self.mark_all_outputs_dirty();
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

    /// Composite all damaged regions of `output_idx` into BGRA8888 framebuffer `fb` (with row
    /// stride `fb_stride` pixels), returning the bounding dirty [`Rect`] that was updated (or
    /// `None` if the output had no pending damage).
    ///
    /// Surface pixels are read strictly through `read_surface_row(surface_id, src_y, src_x0, dst_row)`
    /// so host unit tests can supply `&[u32]` slices and the Silica service binary can read from
    /// `silica_rt::mem::Lent` safely without ever faulting on revoked client frames.
    pub fn compose_output<F>(
        &mut self,
        output_idx: usize,
        fb: &mut [u32],
        fb_stride: u32,
        hw_cursor: bool,
        mut read_surface_row: F,
    ) -> Option<Rect>
    where
        F: FnMut(u32, u32, u32, &mut [u32]) -> bool,
    {
        let out = *self.outputs.get(output_idx)?;
        let damage_union = self.damage.get_mut(output_idx)?.take_union()?;
        let out_bounds = Rect::new(0, 0, out.width, out.height);
        let dirty = damage_union.intersect(out_bounds);
        if dirty.is_empty() {
            return None;
        }

        // 1. Ensure cached wallpaper matches (width, height, theme); NEVER rebuild per frame.
        self.ensure_wallpaper(out.width, out.height);

        // 2. Copy ONLY the damaged rectangle from the cached wallpaper into `fb`.
        let th = theme(self.theme);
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
            // OOM fallback: solid backdrop fill if wallpaper cache could not be allocated.
            let mut full_canvas = Canvas::new(fb, out.width, out.height, fb_stride);
            full_canvas.fill_rect(dirty, th.canvas_bg_mid);
        }

        if out.primary {
            self.a11y.clear();
            self.a11y_targets.clear();
            self.window_a11y_ids.clear();
        }

        let mut base_canvas = Canvas::new(fb, out.width, out.height, fb_stride);
        let mut canvas = base_canvas.with_clip(dirty);

        // 3. Composite visible windows in back-to-front z-order.
        //    When locked, ONLY `SurfaceRole::Login` surfaces are visible.
        if self.row_scratch.len() < out.width as usize {
            self.row_scratch.resize(out.width as usize, 0);
        }
        let drag_snap = self.dragging.and_then(|d| d.snap_preview.map(|t| (d.window_id, t)));
        let drag_snap_rect = drag_snap.map(|(wid, tile)| {
            let r = self.snap_preview_rect(tile);
            (wid, Rect::new(r.x - out.x, r.y - out.y, r.w, r.h))
        });

        for win in &self.windows {
            if !win.visible {
                continue;
            }
            if self.locked && win.role != SurfaceRole::Login {
                continue;
            }

            // Render translucent frosted-glass edge-snap preview card directly beneath the dragged window.
            if let Some((drag_wid, snap_local)) = drag_snap_rect
                && drag_wid == win.id
                && !snap_local.intersect(dirty).is_empty()
            {
                draw_glass_panel(&mut canvas, snap_local, WINDOW_CORNER_RADIUS, th, false);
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
            let is_dragging = self.dragging.is_some_and(|d| d.window_id == win.id);
            let win_radius: u32 = if win.role == SurfaceRole::Login || win.tile == Tile::Maximized { 0 } else { WINDOW_CORNER_RADIUS };

            if out.primary {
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

            let win_outer_dirty = if win_radius > 0 { win_local.inset(-WINDOW_SHADOW_PAD) } else { win_local }.intersect(dirty);
            if win_outer_dirty.is_empty() {
                continue;
            }

            let vis_w = if win.width > 0 { win.width.min(win.rect.w) } else { win.rect.w };
            let vis_h = if win.height > 0 { win.height.min(win.rect.h) } else { win.rect.h };
            let surf_local = Rect::new(wx, wy, vis_w, vis_h);

            // Soft architectural elevation shadow under floating/tiled windows (lifted deeper during drag).
            if win_radius > 0 && win.width > 0 && win.height > 0 {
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
            if win_dirty.is_empty() {
                continue;
            }

            // Apply optical glass backdrop blur strictly to declared `glass_regions`,
            // clipped to the actual attached buffer bounds so a window never shows
            // detached glass chrome during a resize.
            let surf_vis = surf_local.intersect(win_dirty);
            for &gr in &win.glass_regions {
                let g_local = Rect::new(wx.saturating_add(gr.x), wy.saturating_add(gr.y), gr.w, gr.h);
                let g_clip = g_local.intersect(surf_vis);
                if !g_clip.is_empty() {
                    let mut g_canvas = canvas.with_clip(g_clip);
                    let extended = Rect::new(g_local.x, g_local.y, g_local.w, g_local.h.saturating_add(win_radius));
                    draw_glass_panel(&mut g_canvas, extended, win_radius, th, false);
                }
            }

            // Blit client surface pixels over the damaged intersection with an exact
            // analytical SDF rounded-corner clip on all 4 corners (0 overhead on interior pixels).
            if win.width == 0 || win.height == 0 {
                continue;
            }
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

            // Crisp unified rounded outer border rim (accent-highlighted when focused or dragging).
            if win.role != SurfaceRole::Login {
                let border_col = if is_dragging {
                    th.accent_primary
                } else if win.focused {
                    th.accent_primary.with_alpha(150)
                } else {
                    th.glass_border
                };
                stroke_rounded_rect(&mut canvas, surf_local, win_radius as f32, if is_dragging { 1.5 } else { 1.0 }, border_col);

                // Instant zero-IPC hover & press feedback on window header controls `[split] [expand] [x]`.
                let active_ctrl = self
                    .pressed_win_ctrl
                    .filter(|&(wid, _)| wid == win.id)
                    .map(|(_, c)| (c, true))
                    .or_else(|| self.hovered_win_ctrl.filter(|&(wid, _)| wid == win.id).map(|(_, c)| (c, false)));
                if let Some((ctrl, pressed)) = active_ctrl {
                    let chrome = win.chrome_rects();
                    let (btn_world, icon) = match ctrl {
                        WindowCtrl::Split => (chrome.split, Icon::Split),
                        WindowCtrl::Expand => (chrome.expand, Icon::Expand),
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

        // 4. Unlocked desktop chrome on primary output: Telemetry Rail, Capability Shield Popover, Command Prism.
        if out.primary && !self.locked {
            let (date_month, date_day) = self.telemetry.date_parts();
            let dock_state = build_dock_state_from(
                &self.windows,
                &self.telemetry,
                self.grants.len(),
                self.prism_open,
                self.cap_popover_open,
                self.hovered_dock,
                self.pressed_dock,
                date_month,
                date_day,
            );
            let dock_layout = layout_dock(out.width, out.height, &dock_state);

            let dock_a11y_start = self.a11y.nodes().len();
            draw_dock(&mut canvas, &mut self.atlas, th, &dock_layout, &dock_state, &mut self.a11y);
            // Bind dock A11y nodes to semantic action targets (order matches `draw_dock`:
            // +0 Dock, +1..=4 apps[0..4], [+5 Browser if available], then Clock, Network, Audio, Shield).
            let nodes = self.a11y.nodes();
            for i in 0..4 {
                if let Some(n) = nodes.get(dock_a11y_start + 1 + i) {
                    self.a11y_targets.push((n.id, A11yTarget::DockApp(i)));
                }
            }
            if dock_state.browser_available
                && let Some(n) = nodes.get(dock_a11y_start + 5)
            {
                self.a11y_targets.push((n.id, A11yTarget::DockApp(4)));
            }
            let shield_idx = dock_a11y_start + if dock_state.browser_available { 9 } else { 8 };
            if let Some(n) = nodes.get(shield_idx) {
                self.a11y_targets.push((n.id, A11yTarget::DockShield));
            }

            if self.cap_popover_open {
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
                let pop_a11y_start = self.a11y.nodes().len();
                let hits = draw_cap_popover(
                    &mut canvas,
                    &mut self.atlas,
                    th,
                    dock_layout.shield.x,
                    dock_layout.dock.y,
                    &grant_views,
                    self.hovered_revoke,
                    &mut self.a11y,
                );
                let nodes = self.a11y.nodes();
                if let Some(n) = nodes.get(pop_a11y_start) {
                    self.a11y_targets.push((n.id, A11yTarget::Popover));
                }
                let mut rev_idx = 0usize;
                for n in &nodes[pop_a11y_start + 1..] {
                    if n.role == Role::Button
                        && let Some(&(grant_id, _)) = hits.revoke_buttons.get(rev_idx)
                    {
                        self.a11y_targets.push((n.id, A11yTarget::RevokeGrant(grant_id)));
                        rev_idx += 1;
                    }
                }
                self.last_popover_hits = hits;
            } else {
                self.last_popover_hits = PopoverHits::default();
            }

            if self.prism_open {
                let entries = self.filtered_prism_entries();
                let items: Vec<PrismItem<'_>> = entries
                    .iter()
                    .map(|e| PrismItem { category: e.category, title: e.title, subtitle: e.subtitle, icon: e.icon })
                    .collect();
                let sel = if items.is_empty() { 0 } else { self.prism_selected.min(items.len() - 1) };
                let prism_a11y_start = self.a11y.nodes().len();
                let prism_hits = draw_command_prism_hits(
                    &mut canvas,
                    &mut self.atlas,
                    th,
                    out.width,
                    out.height,
                    &self.prism_query,
                    &items,
                    sel,
                    &mut self.a11y,
                );
                self.last_prism_rect = prism_hits.card;
                self.last_prism_rows = prism_hits.rows;
                let nodes = self.a11y.nodes();
                if let Some(n) = nodes.get(prism_a11y_start) {
                    self.a11y_targets.push((n.id, A11yTarget::PrismDialog));
                }
                let mut item_idx = 0usize;
                for n in &nodes[prism_a11y_start + 1..] {
                    if n.role == Role::ListItem {
                        self.a11y_targets.push((n.id, A11yTarget::PrismItem(item_idx)));
                        item_idx += 1;
                    }
                }
            } else {
                self.last_prism_rect = Rect::EMPTY;
                self.last_prism_rows.clear();
            }
        } else if out.primary && self.locked {
            // Ensure lock-mode A11y tree never exposes dock/overlays.
            self.last_popover_hits = PopoverHits::default();
            self.last_prism_rect = Rect::EMPTY;
            self.last_prism_rows.clear();
        }

        // 5. Software pointer cursor when hardware cursor plane is unavailable.
        if !hw_cursor && self.cursor_visible {
            let cx = self.cursor_x - out.x;
            let cy = self.cursor_y - out.y;
            draw_software_cursor(&mut canvas, cx, cy);
        }

        self.stats.frames_rendered = self.stats.frames_rendered.saturating_add(1);
        self.stats.damage_pixels = self.stats.damage_pixels.saturating_add(u64::from(dirty.w) * u64::from(dirty.h));
        Some(dirty)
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
        let state = build_dock_state_from(
            &self.windows,
            &self.telemetry,
            self.grants.len(),
            self.prism_open,
            self.cap_popover_open,
            self.hovered_dock,
            self.pressed_dock,
            mo,
            day,
        );
        let mut dl = layout_dock(p.width, p.height, &state);
        // Translate into virtual desktop coordinates if primary output has non-zero origin.
        if p.x != 0 || p.y != 0 {
            dl.dock.x += p.x;
            dl.dock.y += p.y;
            for r in &mut dl.apps {
                r.x += p.x;
                r.y += p.y;
            }
            if !dl.browser.is_empty() {
                dl.browser.x += p.x;
                dl.browser.y += p.y;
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
        self.windows.iter().rev().find(|w| w.visible && (!self.locked || w.role == SurfaceRole::Login) && w.rect.contains(px, py))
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
const fn py_for_dock(y: i32) -> i32 {
    y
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
) -> DockState<'a> {
    let mut running = [prism_open, false, false, false];
    let mut focused_app = if prism_open { Some(0) } else { None };
    let mut browser_running = false;
    let mut browser_focused = false;
    for w in windows {
        if !w.visible || w.role == SurfaceRole::Login {
            continue;
        }
        if w.app_id.eq_ignore_ascii_case("browser") {
            browser_running = true;
            if w.focused && !prism_open {
                browser_focused = true;
                focused_app = None;
            }
        } else if let Some(idx) = dock_slot_for_app(&w.app_id) {
            running[idx] = true;
            if w.focused && !prism_open {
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
        browser_available: true,
        browser_running,
        browser_focused,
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

/// Crisp 14x18 monochrome pointer cursor bitmap (`.` transparent, `#` dark outline, `@` white fill).
const CURSOR_BITMAP: [&[u8; 14]; 18] = [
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

/// Draw the software pointer cursor onto `canvas` with hotspot at `(cx, cy)`.
pub fn draw_software_cursor(canvas: &mut Canvas<'_>, cx: i32, cy: i32) {
    let outline = Color::rgb(20, 24, 28);
    let fill = Color::rgb(252, 252, 252);
    for (dy, row) in CURSOR_BITMAP.iter().enumerate() {
        for (dx, &ch) in row.iter().enumerate() {
            match ch {
                b'#' => canvas.put_pixel_aa(cx + dx as i32, cy + dy as i32, outline, 255),
                b'@' => canvas.put_pixel_aa(cx + dx as i32, cy + dy as i32, fill, 255),
                _ => {}
            }
        }
    }
}

/// Rasterize the same pointer cursor into a 64x64 RGBA8888 hardware cursor buffer (`16384` bytes).
pub fn render_hw_cursor_rgba(out: &mut [u8]) {
    if out.len() < 64 * 64 * 4 {
        return;
    }
    out[..64 * 64 * 4].fill(0);
    for (dy, row) in CURSOR_BITMAP.iter().enumerate() {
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
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use silica_ui::png::fnv1a_bgra;

    fn test_core() -> CompositorCore {
        let mut c = CompositorCore::new();
        c.set_outputs(vec![OutputGeometry { id: 0, x: 0, y: 0, width: 1280, height: 800, refresh_mhz: 60_000, primary: true }]);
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

    #[test]
    fn damage_tracker_clamps_coalesces_and_bounds_hostile_rects() {
        let mut dt = DamageTracker::new(1280, 800);
        assert!(!dt.is_dirty());

        // Hostile / out-of-bounds rectangles are clamped or ignored cleanly.
        dt.add(Rect::new(-500, -500, 100, 100));
        assert!(!dt.is_dirty());
        dt.add(Rect::new(2000, 2000, 400, 400));
        assert!(!dt.is_dirty());
        dt.add(Rect::new(-20, -10, 60, 50));
        assert_eq!(dt.rects(), &[Rect::new(0, 0, 40, 40)]);

        // Adjacent / overlapping rects coalesce into one.
        dt.add(Rect::new(40, 0, 20, 40));
        assert_eq!(dt.rects(), &[Rect::new(0, 0, 60, 40)]);
        dt.add(Rect::new(50, 20, 30, 30));
        assert_eq!(dt.rects(), &[Rect::new(0, 0, 80, 50)]);

        // More than 8 disjoint rects collapse to a single bounding union.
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
    fn pointer_header_drag_chrome_buttons_and_surface_event_forwarding() {
        let mut c = test_core();
        let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 340).unwrap();
        c.attach_surface(w1, 500, 340, 500);
        c.commit_surface(w1, &[]);
        let _ = c.drain_surface_events();

        let orig = c.window(w1).unwrap().rect;
        // Drag top 34 px header by (+40, +30).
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
        c.handle_pointer_wheel(0, -3);
        let evs = c.drain_surface_events();
        assert!(
            evs.iter().any(|(id, e)| *id == w1 && matches!(e, UiEvent::PointerButton { button: 1, pressed: true, x: 100, y: 100, .. }))
        );
        assert!(evs.iter().any(|(id, e)| *id == w1 && matches!(e, UiEvent::PointerWheel { dx: 0, dy: -3, .. })));

        // Clicking top-right [split], [expand], and [x] triggers tile/maximize/close.
        let chrome = c.window(w1).unwrap().chrome_rects();
        c.handle_pointer_move(chrome.split.x + 4, chrome.split.y + 4, true);
        c.handle_pointer_button(BTN_LEFT, true, 4_000);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Left);

        let chrome = c.window(w1).unwrap().chrome_rects();
        c.handle_pointer_move(chrome.expand.x + 4, chrome.expand.y + 4, true);
        c.handle_pointer_button(BTN_LEFT, true, 5_000);
        assert_eq!(c.window(w1).unwrap().tile, Tile::Maximized);

        let _ = c.drain_surface_events();
        let chrome = c.window(w1).unwrap().chrome_rects();
        c.handle_pointer_move(chrome.close.x + 4, chrome.close.y + 4, true);
        c.handle_pointer_button(BTN_LEFT, true, 6_000);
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
    fn keyboard_shortcuts_tiling_prism_shield_lock_and_focus_cycle() {
        let mut c = test_core();
        let w1 = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 500, 360).unwrap();
        c.attach_surface(w1, 500, 360, 500);
        c.commit_surface(w1, &[]);
        let w2 = c.create_surface("Files", "files", SurfaceRole::Normal, 540, 400).unwrap();
        c.attach_surface(w2, 540, 400, 540);
        c.commit_surface(w2, &[]);
        assert_eq!(c.focused_window_id(), Some(w2));

        // Super+Left / Super+Right / Super+Up / Super+Down tile respecting dock reserve (800 - 80 = 720).
        c.handle_key(hid::KEY_LSUPER, true, 1_000);
        c.handle_key(hid::KEY_LEFT, true, 1_000);
        let win = c.window(w2).unwrap();
        assert_eq!(win.tile, Tile::Left);
        assert_eq!(win.rect, Rect::new(0, 0, 640, 720));

        c.handle_key(hid::KEY_RIGHT, true, 2_000);
        let win = c.window(w2).unwrap();
        assert_eq!(win.tile, Tile::Right);
        assert_eq!(win.rect, Rect::new(640, 0, 640, 720));

        c.handle_key(hid::KEY_UP, true, 3_000);
        let win = c.window(w2).unwrap();
        assert_eq!(win.tile, Tile::Maximized);
        assert_eq!(win.rect, Rect::new(0, 0, 1280, 720));

        c.handle_key(hid::KEY_DOWN, true, 4_000);
        let win = c.window(w2).unwrap();
        assert_eq!(win.tile, Tile::Floating);
        assert_eq!(win.rect.w, 540);
        assert_eq!(win.rect.h, 400);
        c.handle_key(hid::KEY_LSUPER, false, 5_000);

        // Alt+Tab cycles focus from w2 -> w1 -> w2.
        c.handle_key(hid::KEY_LALT, true, 6_000);
        c.handle_key(hid::KEY_TAB, true, 6_000);
        assert_eq!(c.focused_window_id(), Some(w1));
        c.handle_key(hid::KEY_TAB, true, 7_000);
        assert_eq!(c.focused_window_id(), Some(w2));
        c.handle_key(hid::KEY_LALT, false, 8_000);

        // Alt+Space opens Command Prism; typing "set" filters to Settings; Enter launches it.
        c.handle_key(hid::KEY_LALT, true, 9_000);
        c.handle_key(hid::KEY_SPACE, true, 9_000);
        c.handle_key(hid::KEY_LALT, false, 9_500);
        assert!(c.is_prism_open());
        c.handle_key(hid::KEY_S, true, 10_000); // 's'
        c.handle_key(hid::KEY_A + 4, true, 10_100); // 'e'
        c.handle_key(hid::KEY_A + 19, true, 10_200); // 't'
        assert_eq!(c.prism_query(), "set");
        let act = c.handle_key(hid::KEY_ENTER, true, 10_300);
        assert!(!c.is_prism_open());
        assert_eq!(act.launch_app.as_deref(), Some("settings"));
        assert_eq!(c.take_shell_action().launch_app.as_deref(), Some("settings"));

        // Super+S toggles Capability Shield popover; clicking Revoke emits revoke_grant_id.
        c.handle_key(hid::KEY_LSUPER, true, 20_000);
        c.handle_key(hid::KEY_S, true, 20_000);
        c.handle_key(hid::KEY_LSUPER, false, 20_100);
        assert!(c.is_cap_popover_open());

        let mut fb = vec![0u32; 1280 * 800];
        let _ = c.compose_output(0, &mut fb, 1280, true, |_, _, _, _| false);
        assert!(!c.last_popover_hits.revoke_buttons.is_empty());
        let (gid, btn_rect) = c.last_popover_hits.revoke_buttons[0];
        assert_eq!(gid, 42);
        c.handle_pointer_move(btn_rect.x + 10, btn_rect.y + 10, true);
        let rev_act = c.handle_pointer_button(BTN_LEFT, true, 21_000);
        assert_eq!(rev_act.revoke_grant_id, Some(42));
        assert_eq!(c.take_shell_action().revoke_grant_id, Some(42));

        // Super+L queues lock_requested.
        c.handle_key(hid::KEY_LSUPER, true, 30_000);
        c.handle_key(hid::KEY_L, true, 30_000);
        c.handle_key(hid::KEY_LSUPER, false, 30_100);
        assert!(c.take_shell_action().lock_requested);
    }

    #[test]
    fn locked_mode_strictly_hides_non_login_windows() {
        let mut c = test_core();
        let user_win = c.create_surface("Secrets", "files", SurfaceRole::Normal, 400, 300).unwrap();
        c.attach_surface(user_win, 400, 300, 400);
        c.commit_surface(user_win, &[]);

        let login_win = c.create_surface("Login", "login", SurfaceRole::Login, 1280, 800).unwrap();
        c.attach_surface(login_win, 1280, 800, 1280);
        c.commit_surface(login_win, &[]);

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
        // A11y tree in locked mode contains only Login window and no dock/user windows.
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
            c.attach_surface(w1, 480, 320, 480);
            c.set_surface_glass_regions(w1, &[Rect::new(0, 0, 480, 36)]);
            c.commit_surface(w1, &[]);
            c.handle_pointer_move(200, 180, false);

            let mut surf = vec![Color::rgb(0x1E, 0x20, 0x22).to_bgra_u32(); 480 * 320];
            // Leave top 36 px header translucent so optical glass blur shows through.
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

            // Second frame with no damage does zero work and never rebuilds wallpaper.
            assert_eq!(c.compose_output(0, &mut fb, 1280, false, |_, _, _, _| true), None);
            // Partial damage frame still reuses cached wallpaper (builds stays 1).
            c.commit_surface(w1, &[Rect::new(10, 40, 64, 32)]);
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

            // Complete A11y tree includes window + dock items with live telemetry values.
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
}
