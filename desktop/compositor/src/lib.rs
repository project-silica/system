//! Pure `#![no_std]` Silica OS desktop compositor engine.
//!
//! Manages multi-output virtual desktop geometry, per-rect damage accumulation
//! and coalescing, z-ordered layered windows (`Normal`, `Dialog`, `Overlay`,
//! `Login`) with 8-edge resizing, drag hysteresis, minimize/restore, and tiling,
//! true pointer capture & `PointerLeave` semantics, multi-shape cursors,
//! focus-gated system clipboard, interactive Dock popovers (`Audio`, `Clock`,
//! `Network`, scrollable `Capability Shield`), Command Prism, cached
//! Silica Glass wallpaper, reusable `BlurScratch`, and cached root
//! `silica.ui.A11y` tree construction and dispatch.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use silica_input::BTN_LEFT;
use silica_protocols::ui::MAX_SURFACE_DIM;
use silica_protocols::ui::compositor::{Anchor, Error as CompError, ShellHotkey, SurfaceRole, Theme as WireTheme, WindowAction};
use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, SurfaceState, UiEvent};
use silica_protocols::ui::surface::{Cursor, Error as SurfaceError, Tile};
use silica_ui::a11y::{A11yError, A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_FOCUS, Action as A11yAction, Role, STATE_FOCUSED};
use silica_ui::brand;
use silica_ui::chrome::{WINDOW_HEADER_H as CHROME_WINDOW_HEADER_H, render_wallpaper};
use silica_ui::draw::{Icon, draw_icon, fill_rounded_rect, stroke_rounded_rect};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::keymap::KeymapId;
use silica_ui::tokens::{AccentColor, Color, Elevation, MaterialKind, Radii, Theme, ThemeKind};

pub mod buffers;
pub mod dst;
pub mod input;
pub mod layout;
pub mod material;
pub mod render;
pub mod window;

pub use input::Grab;
pub use layout::{DamageTracker, MAX_DAMAGE_RECTS, OutputGeometry, ResizeEdge, default_output_scale_pct};
pub use material::MaterialService;
pub use window::{
    AppIdentities, CONFIGURE_HISTORY, Configure, CustomCursor, GrantError, ImePayload, MAX_CLIENT_REGIONS, MaterialRegionSpec, PanelConfig,
    PopupConfig, TextInputState, WindowChromeRects, WindowPhase, WindowRegions, WindowState, scale_px, wire_to_material_kind,
};

/// Maximum concurrent client surfaces accepted globally across the desktop.
pub const MAX_SURFACES: usize = 256;
/// Maximum concurrent client surfaces accepted per application identity (holder-paid).
pub const MAX_SURFACES_PER_APP: usize = 64;
/// Maximum simultaneous display outputs tracked by the compositor.
pub const MAX_OUTPUTS: usize = 4;
/// Maximum glass backdrop regions accepted per surface.
pub const MAX_GLASS_REGIONS: usize = MAX_CLIENT_REGIONS;
/// Number of 16-byte `UiEvent` records per 4 KiB client event ring (`64 + 128 * 16 = 2112 <= 4096`).
pub const EVENT_RING_CAPACITY: u32 = 128;
/// Top window header strip height (in pixels) matching `silica_ui::chrome::WINDOW_HEADER_H`.
pub const WINDOW_HEADER_H: i32 = CHROME_WINDOW_HEADER_H as i32;
/// Minimum floating window width during interactive resize.
pub const MIN_WIN_W: u32 = 280;
/// Minimum floating window height during interactive resize.
pub const MIN_WIN_H: u32 = 200;
/// Maximum UTF-8 byte length stored in legacy `clipboard_set` / `clipboard_get`.
pub const MAX_CLIPBOARD_BYTES: usize = 4096;
/// Maximum byte length stored in a typed `clipboard_offer` or `start_drag` payload (1 MiB).
pub const MAX_CLIPBOARD_OFFER_BYTES: usize = 1 << 20;
/// Maximum total byte length across all MIME entries in `clipboard_offer_mime` (64 MiB).
pub const MAX_CLIPBOARD_TOTAL_BYTES: usize = 64 << 20;
/// Maximum distinct MIME types stored concurrently in the system clipboard.
pub const MAX_CLIPBOARD_MIMES: usize = 16;
/// Outer corner radius (in pixels) applied to Silica Glass windows.
const WINDOW_CORNER_RADIUS: u32 = Radii::WINDOW;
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
/// Maximum queued global shell hotkeys preserved in FIFO order.
const MAX_PENDING_HOTKEYS: usize = 16;
/// Maximum remembered floating window geometries cached per `app_id`.
const MAX_REMEMBERED_GEOMETRY: usize = 32;

/// USB HID keyboard usage codes (Page 7) re-exported from [`silica_ui::keys`].
pub use silica_ui::keys as hid;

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
fn effective_layer(win: &WindowState) -> u8 {
    // Fullscreen app/dialog windows sit strictly above anchored shell Panels (Dock)
    // while staying below Overlays, Popups, and Login.
    if win.tile == Tile::Fullscreen
        && !matches!(win.role, SurfaceRole::Login | SurfaceRole::Popup | SurfaceRole::Overlay | SurfaceRole::Panel)
    {
        return 3;
    }
    match win.role {
        SurfaceRole::Dialog => 1,
        SurfaceRole::Panel => 2,
        SurfaceRole::Overlay => 4,
        SurfaceRole::Popup => 5,
        SurfaceRole::Login => 6,
        _ => 0,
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

/// Active drag-and-drop offer created by `Surface::start_drag @20`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DragOffer {
    pub source_surface: u32,
    pub mime_types: Vec<String>,
    pub payload: Vec<u8>,
    /// Surface currently hovered during the drag (may equal `source_surface` for intra-window drags).
    pub target_surface: Option<u32>,
    /// Whether the current target surface accepted the drag via `Surface::drag_accept @25`.
    pub accepted: bool,
}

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

    /// Translate USB HID usage using `layout`, Shift, AltGr (Right-Alt), and Caps Lock.
    pub fn translate_char_with(&self, usage: u16, layout: KeymapId) -> Option<char> {
        let shift = self.left_shift || self.right_shift;
        layout.translate(usage, shift, self.right_alt, self.caps_lock)
    }

    /// Translate USB HID usage under the default US layout (backward-compatible helper).
    pub fn translate_char(&self, usage: u16) -> Option<char> {
        self.translate_char_with(usage, KeymapId::Us)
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

/// Target binding for a compositor-owned or client-pushed A11y node so `perform_a11y_action` dispatches semantically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A11yTarget {
    Window(u32),
    /// Non-blocking client-pushed a11y node `(window_id, client_node_id)` dispatched via `UiEvent::A11yPerform`.
    ClientNode(u32, u32),
}

/// Pure `#![no_std]` compositor core holding windows, cached wallpaper, damage trackers,
/// unified `Grab` input state, keymap, typed clipboard/DnD, material service, and root A11y tree.
pub struct CompositorCore {
    outputs: Vec<OutputGeometry>,
    damage: Vec<DamageTracker>,
    theme: ThemeKind,
    accent: u8,
    reduce_transparency: bool,
    locked: bool,
    wallpaper: Vec<u32>,
    wallpaper_w: u32,
    wallpaper_h: u32,
    wallpaper_theme: Option<ThemeKind>,
    wallpaper_builds: u64,
    windows: Vec<WindowState>,
    remembered_geometry: Vec<(String, Rect)>,
    next_surface_id: u32,
    // Window chrome interaction state
    hovered_win_ctrl: Option<(u32, WindowCtrl)>,
    pressed_win_ctrl: Option<(u32, WindowCtrl)>,
    hovered_resize_edge: Option<(u32, ResizeEdge)>,
    last_header_click: Option<(u32, u64, i32, i32)>,
    // Unified grab & hover tracking
    grab: Grab,
    dismiss_swallow_buttons: u8,
    hovered_surface: Option<u32>,
    active_cursor: Cursor,
    custom_cursor_gen: u64,
    // Pointer, keyboard, international layout, focus-gated typed clipboard & DnD
    cursor_x: i32,
    cursor_y: i32,
    cursor_visible: bool,
    tab_cycle: Option<TabCycleState>,
    keyboard: KeyboardState,
    keymap: KeymapId,
    held_key: Option<HeldKey>,
    clipboard: String,
    clipboard_types: Vec<String>,
    clipboard_mimes: BTreeMap<String, Vec<u8>>,
    clipboard_lazy_owner: Option<u32>,
    pointer_locked_surface: Option<u32>,
    privacy_camera: bool,
    privacy_mic: bool,
    privacy_screen: bool,
    drag_offer: Option<DragOffer>,
    dropped_offer: Option<(u32, DragOffer)>,
    // Optional explicit animation state (0 idle wakeups when settled)
    animation: Option<AnimationState>,
    startup: bool,
    stats: CompositorStats,
    materials: MaterialService,
    /// What a repaint puts back around its damage after recomposing out to
    /// the glass halo (see `compose_output_rects`): at most one output.
    ring_scratch: Vec<u32>,
    // Cached A11y tree (rebuilt only on structural state changes)
    a11y: A11yTree,
    a11y_dirty: bool,
    a11y_targets: Vec<(u32, A11yTarget)>,
    window_a11y_ids: Vec<(u32, u32)>,
    // Shell hotkey queue, window-watch dirty bit, & client UI events
    pending_hotkeys: Vec<ShellHotkey>,
    windows_changed: bool,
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
            accent: 0,
            reduce_transparency: false,
            locked: false,
            wallpaper: Vec::new(),
            wallpaper_w: 0,
            wallpaper_h: 0,
            wallpaper_theme: None,
            wallpaper_builds: 0,
            windows: Vec::new(),
            remembered_geometry: Vec::new(),
            next_surface_id: 1,
            hovered_win_ctrl: None,
            pressed_win_ctrl: None,
            hovered_resize_edge: None,
            last_header_click: None,
            grab: Grab::None,
            dismiss_swallow_buttons: 0,
            hovered_surface: None,
            active_cursor: Cursor::Default,
            custom_cursor_gen: 0,
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: false,
            tab_cycle: None,
            keyboard: KeyboardState::default(),
            keymap: KeymapId::Us,
            held_key: None,
            clipboard: String::new(),
            clipboard_types: Vec::new(),
            clipboard_mimes: BTreeMap::new(),
            clipboard_lazy_owner: None,
            pointer_locked_surface: None,
            privacy_camera: false,
            privacy_mic: false,
            privacy_screen: false,
            drag_offer: None,
            dropped_offer: None,
            animation: None,
            startup: false,
            stats: CompositorStats::default(),
            materials: MaterialService::new(),
            ring_scratch: Vec::new(),
            a11y: A11yTree::new(),
            a11y_dirty: true,
            a11y_targets: Vec::new(),
            window_a11y_ids: Vec::new(),
            pending_hotkeys: Vec::new(),
            windows_changed: false,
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
        self.wallpaper_theme = None;
        if let Some(primary) = self.primary_output() {
            // The client keeps its old buffer until it acknowledges this
            // configure. Recompute geometry without remapping minimized tabs.
            let dark = self.theme.is_dark();
            for i in 0..self.windows.len() {
                let w = &self.windows[i];
                let old = w.rect;
                let work = self.work_area_for_rect(old);
                let output = self
                    .outputs
                    .iter()
                    .find(|o| o.desktop_rect().contains(old.x.saturating_add((old.w / 2) as i32), old.y.saturating_add((old.h / 2) as i32)))
                    .copied()
                    .unwrap_or(primary);
                let fit = |mut r: Rect| {
                    r.w = r.w.min(work.w).max(1);
                    r.h = r.h.min(work.h).max(1);
                    r.x = r.x.clamp(work.x, (work.right() - r.w as i32).max(work.x));
                    r.y = r.y.clamp(work.y, (work.bottom() - r.h as i32).max(work.y));
                    r
                };
                let rect = if let Some(cfg) = w.panel {
                    layout::panel_rect_on_output(primary, cfg, old.w, old.h)
                } else if w.role == SurfaceRole::Login {
                    primary.desktop_rect()
                } else {
                    match w.tile {
                        Tile::Left => Rect::new(work.x, work.y, work.w / 2, work.h),
                        Tile::Right => Rect::new(work.x + (work.w / 2) as i32, work.y, work.w - work.w / 2, work.h),
                        Tile::Fullscreen => output.desktop_rect(),
                        Tile::Maximized => work,
                        _ => fit(old),
                    }
                };
                let scale = self.scale_for_rect(rect);
                let w = &mut self.windows[i];
                w.restore_rect = fit(w.restore_rect);
                w.rect = rect;
                if w.width == 0 || (w.width == rect.w && w.height == rect.h) {
                    w.drawn_pos = (rect.x, rect.y);
                }
                w.scale_pct = scale;
                w.reconfigure();
                let (id, event) = (w.id, w.configure_event(dark));
                self.push_surface_event(id, event);
            }
            self.windows_changed = true;
        }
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

    /// Active panels currently registered across outputs.
    fn active_panels(&self) -> Vec<PanelConfig> {
        self.windows.iter().filter_map(|w| if !w.phase.is_dead() { w.panel } else { None }).collect()
    }

    /// Usable tiling work area for a specific output (subtracts shell `Panel` exclusive zones).
    fn work_area_for_output(&self, o: OutputGeometry) -> Rect {
        let panels = self.active_panels();
        let w = layout::work_area_with_panels(o, &panels, 0);
        let min_h = 120.min(o.height.max(1));
        Rect::new(w.x, w.y, w.w, w.h.max(min_h).min(o.height.max(1)))
    }

    /// Usable tiling work area on the primary output.
    pub fn work_area(&self) -> Rect {
        match self.primary_output() {
            Some(p) => self.work_area_for_output(p),
            None => Rect::new(0, 0, 1280, 720),
        }
    }

    /// Usable work area for the output containing `(px, py)` (falling back to primary output).
    pub fn work_area_for_point(&self, px: i32, py: i32) -> Rect {
        if let Some(o) = self.outputs.iter().copied().find(|o| o.desktop_rect().contains(px, py)) {
            self.work_area_for_output(o)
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
        self.windows_changed = true;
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

    /// Current system accent palette index (`0..=7`).
    #[inline]
    pub const fn accent(&self) -> u8 {
        self.accent
    }

    /// Update the live system accent palette index (`0..=7`) and reconfigure all open surfaces.
    pub fn set_accent(&mut self, accent: u8) {
        let clamped = accent.min(7);
        if self.accent == clamped {
            return;
        }
        self.accent = clamped;
        self.windows_changed = true;
        self.mark_all_outputs_dirty();
        let dark = self.theme.is_dark();
        for i in 0..self.windows.len() {
            self.windows[i].reconfigure();
            let (wid, ev) = (self.windows[i].id, self.windows[i].configure_event(dark));
            self.push_surface_event(wid, ev);
        }
    }

    /// Current active input grab owned by the compositor.
    #[inline]
    pub fn active_grab(&self) -> &Grab {
        &self.grab
    }

    /// Currently hovered client surface ID, if any.
    #[inline]
    pub const fn hovered_window_id(&self) -> Option<u32> {
        self.hovered_surface
    }

    /// Latest level-triggered [`SurfaceState`] for surface `id` (published via the seqlock slot).
    pub fn latest_surface_state(&self, id: u32) -> Option<SurfaceState> {
        self.configure_for(id).map(Configure::to_surface_state)
    }

    /// Whether accessibility "Reduce Transparency" is enabled (opaque glass fallback).
    #[inline]
    pub const fn reduce_transparency(&self) -> bool {
        self.reduce_transparency
    }

    /// Toggle accessibility "Reduce Transparency" across all compositor glass regions.
    pub fn set_reduce_transparency(&mut self, enabled: bool) {
        if self.reduce_transparency != enabled {
            self.reduce_transparency = enabled;
            self.mark_all_outputs_dirty();
        }
    }

    /// Active international keyboard layout table.
    #[inline]
    pub const fn keyboard_layout(&self) -> KeymapId {
        self.keymap
    }

    /// Switch the active international keyboard layout table by ID (`"us"`, `"uk"`, `"de"`, `"fr"`, `"es"`, `"jp"`, `"ar"`).
    pub fn set_keyboard_layout(&mut self, layout_id: &str) {
        let keymap = KeymapId::from_id(layout_id);
        self.keyboard.pending_dead = None;
        if self.keymap == keymap {
            return;
        }
        self.keymap = keymap;
        let dark = self.theme.is_dark();
        for i in 0..self.windows.len() {
            self.windows[i].reconfigure();
            let (wid, ev) = (self.windows[i].id, self.windows[i].configure_event(dark));
            self.push_surface_event(wid, ev);
        }
    }

    /// Whether the session is currently locked (hides all non-Login user windows).
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Set lock state; locking dismisses popups/drag/resize/capture, hides user windows,
    /// and focuses Login surface.
    pub fn set_locked(&mut self, locked: bool) {
        if self.locked == locked {
            return;
        }
        self.locked = locked;
        self.held_key = None;
        // Queued commands and partially entered chords belong to the
        // previous input context. Preserve only the latched Caps Lock.
        self.pending_hotkeys.clear();
        self.keyboard = KeyboardState { caps_lock: self.keyboard.caps_lock, ..KeyboardState::default() };
        self.grab.clear();
        self.drag_offer = None;
        self.dropped_offer = None;
        self.tab_cycle = None;
        self.dismiss_swallow_buttons = 0;
        self.set_hovered_surface(None);
        self.hovered_win_ctrl = None;
        self.pressed_win_ctrl = None;
        self.hovered_resize_edge = None;
        self.last_header_click = None;
        self.a11y_dirty = true;
        self.windows_changed = true;
        if locked {
            let popup_ids: Vec<u32> = self.windows.iter().filter(|w| w.role == SurfaceRole::Popup).map(|w| w.id).collect();
            for pid in popup_ids {
                self.remove_surface(pid);
            }
        }
        self.apply_focus(self.next_focus());
        self.mark_all_outputs_dirty();
    }

    /// Read current z-ordered windows (back-to-front, layered by [`SurfaceRole`]).
    #[inline]
    pub fn windows(&self) -> &[WindowState] {
        &self.windows
    }

    /// Open application windows for the Dock and switcher, front to back.
    pub fn application_windows(&self) -> impl Iterator<Item = &WindowState> {
        // show_surface establishes focus order on first presentation. A
        // configured surface can still arrive behind a later launch. The
        // visible flag survives minimization so the shell can restore it.
        self.windows.iter().rev().filter(|w| w.visible && matches!(w.role, SurfaceRole::Normal | SurfaceRole::Dialog))
    }

    /// Look up a window by ID.
    pub fn window(&self, id: u32) -> Option<&WindowState> {
        self.windows.iter().find(|w| w.id == id)
    }

    /// Currently focused window ID, if any.
    pub fn focused_window_id(&self) -> Option<u32> {
        self.windows.iter().find(|w| w.focused).map(|w| w.id)
    }

    /// Return and clear whether the window list, focus, titles, tiles, theme, or lock state changed.
    pub fn take_windows_changed(&mut self) -> bool {
        core::mem::take(&mut self.windows_changed)
    }

    /// Execute a shell-initiated window management action (`Compositor::control_window @22`).
    pub fn control_window(&mut self, surface_id: u32, action: WindowAction, now_ns: u64) -> Result<(), CompError> {
        let exists = self.windows.iter().any(|w| w.id == surface_id && !w.phase.is_dead());
        if !exists {
            return Err(CompError::UnknownSurface);
        }
        match action {
            WindowAction::Focus | WindowAction::Restore => {
                if !self.focus_window(surface_id) {
                    return Err(CompError::UnknownSurface);
                }
                if action == WindowAction::Restore && self.window(surface_id).is_some_and(|w| w.tile != Tile::Floating) {
                    let _ = self.tile_window(surface_id, Tile::Floating, now_ns);
                }
            }
            WindowAction::Minimize => {
                let _ = self.tile_window(surface_id, Tile::Minimized, now_ns);
            }
            WindowAction::Close => {
                if let Some(w) = self.windows.iter_mut().find(|w| w.id == surface_id) {
                    w.pending_close = true;
                }
                self.push_surface_event(surface_id, UiEvent::Close);
            }
            WindowAction::TileLeft => {
                let _ = self.tile_window(surface_id, Tile::Left, now_ns);
            }
            WindowAction::TileRight => {
                let _ = self.tile_window(surface_id, Tile::Right, now_ns);
            }
            WindowAction::Maximize => {
                let _ = self.tile_window(surface_id, Tile::Maximized, now_ns);
            }
            WindowAction::Unknown(_) => return Err(CompError::Unsupported),
        }
        Ok(())
    }

    /// Current pointer coordinates in virtual desktop space and visibility flag.
    #[inline]
    pub const fn cursor(&self) -> (i32, i32, bool) {
        (self.cursor_x, self.cursor_y, self.cursor_visible)
    }

    /// Effective pointer cursor shape considering resize edges, drags, chrome hover,
    /// captured surface, and hovered client surface.
    pub fn effective_cursor(&self) -> Cursor {
        match &self.grab {
            Grab::Resize { edge, .. } => return edge.cursor(),
            Grab::Move { moved: true, .. } => return Cursor::Grabbing,
            _ => {}
        }
        if let Some(ref offer) = self.drag_offer {
            return if offer.accepted || offer.target_surface.is_none() || offer.target_surface == Some(offer.source_surface) {
                Cursor::Grabbing
            } else {
                Cursor::NoDrop
            };
        }
        if let Some((_, edge)) = self.hovered_resize_edge {
            return edge.cursor();
        }
        if !self.locked && (self.hovered_win_ctrl.is_some() || self.pressed_win_ctrl.is_some()) {
            return Cursor::Pointer;
        }
        if let Grab::Implicit { window_id, .. } = self.grab
            && let Some(w) = self.window(window_id)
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

    /// Active custom RGBA8888 cursor bitmap for the current cursor surface, if `effective_cursor() == Cursor::Custom`.
    pub fn effective_custom_cursor(&self) -> Option<&CustomCursor> {
        if self.effective_cursor() != Cursor::Custom {
            return None;
        }
        let wid = match self.grab {
            Grab::Implicit { window_id, .. } => Some(window_id),
            _ => self.hovered_surface,
        }?;
        self.window(wid).and_then(|w| w.custom_cursor.as_ref())
    }

    /// Monotonic generation bumped whenever any client updates a custom cursor bitmap.
    #[inline]
    pub const fn custom_cursor_generation(&self) -> u64 {
        self.custom_cursor_gen
    }

    /// HiDPI scale percentage (`100..=400`) of the output containing `(x, y)` (default `100`).
    pub fn cursor_scale_pct_at(&self, x: i32, y: i32) -> u32 {
        self.outputs
            .iter()
            .find(|o| o.desktop_rect().contains(x, y))
            .or_else(|| self.outputs.iter().find(|o| o.primary))
            .or_else(|| self.outputs.first())
            .map_or(100, |o| o.effective_scale_pct())
    }

    /// Update the pointer cursor shape requested by client surface `id`.
    pub fn set_surface_cursor(&mut self, id: u32, cursor: Cursor, hw_cursor: bool) -> bool {
        let old_rect = self.current_cursor_damage_rect();
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        if win.requested_cursor == cursor {
            return true;
        }
        win.requested_cursor = cursor;
        self.sync_cursor_shape(hw_cursor, old_rect, false);
        true
    }

    /// Upload a client-defined RGBA8888 cursor image (1..=64 px) and select `Cursor::Custom`.
    #[allow(clippy::too_many_arguments)]
    pub fn set_surface_custom_cursor(
        &mut self,
        id: u32,
        width: u32,
        height: u32,
        hot_x: u32,
        hot_y: u32,
        rgba: Vec<u8>,
        hw_cursor: bool,
    ) -> Result<(), SurfaceError> {
        if width == 0 || height == 0 || width > 64 || height > 64 || hot_x >= width || hot_y >= height {
            return Err(SurfaceError::InvalidSize);
        }
        let expected = (width as usize).checked_mul(height as usize).and_then(|n| n.checked_mul(4)).ok_or(SurfaceError::InvalidSize)?;
        if rgba.len() != expected {
            return Err(SurfaceError::InvalidSize);
        }
        let old_rect = self.current_cursor_damage_rect();
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return Err(SurfaceError::Closed);
        };
        win.custom_cursor = Some(CustomCursor { width, height, hot_x, hot_y, rgba });
        win.requested_cursor = Cursor::Custom;
        self.custom_cursor_gen = self.custom_cursor_gen.wrapping_add(1);
        self.sync_cursor_shape(hw_cursor, old_rect, true);
        Ok(())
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
        self.clipboard_mimes.clear();
        self.clipboard_mimes.insert(String::from("text/plain"), text.as_bytes().to_vec());
        self.clipboard_types.clear();
        self.clipboard_types.push(String::from("text/plain"));
        self.clipboard_lazy_owner = None;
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

    /// Focus-gated typed clipboard offer (`Surface::clipboard_offer @17`).
    pub fn clipboard_offer(&mut self, surface_id: u32, mime_types: Vec<String>, payload: Vec<u8>) -> Result<(), SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        if mime_types.is_empty() || mime_types.len() > 8 || payload.len() > MAX_CLIPBOARD_OFFER_BYTES {
            return Err(SurfaceError::InvalidSize);
        }
        if mime_types.iter().any(|t| t == "text/plain" || t.starts_with("text/plain;"))
            && payload.len() <= MAX_CLIPBOARD_BYTES
            && let Ok(s) = core::str::from_utf8(&payload)
        {
            self.clipboard.clear();
            self.clipboard.push_str(s);
        } else {
            self.clipboard.clear();
        }
        self.clipboard_mimes.clear();
        for t in &mime_types {
            self.clipboard_mimes.insert(t.clone(), payload.clone());
        }
        self.clipboard_types = mime_types;
        self.clipboard_lazy_owner = None;
        Ok(())
    }

    /// Focus-gated per-MIME clipboard offer (`Surface::clipboard_offer_mime @30`).
    /// Preserves existing MIME representations unless `clear_others` is true, up
    /// to [`MAX_CLIPBOARD_TOTAL_BYTES`] (64 MiB) across all active MIME types.
    pub fn clipboard_offer_mime(
        &mut self,
        surface_id: u32,
        mime_type: String,
        payload: Vec<u8>,
        clear_others: bool,
    ) -> Result<(), SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        if mime_type.is_empty() || mime_type.len() > 128 || payload.len() > MAX_CLIPBOARD_TOTAL_BYTES {
            return Err(SurfaceError::InvalidSize);
        }
        if !clear_others {
            let existing_other_bytes: usize =
                self.clipboard_mimes.iter().filter(|(k, _)| k.as_str() != mime_type.as_str()).map(|(_, v)| v.len()).sum();
            let would_count = self.clipboard_mimes.len() + usize::from(!self.clipboard_mimes.contains_key(&mime_type));
            if would_count > MAX_CLIPBOARD_MIMES || existing_other_bytes.saturating_add(payload.len()) > MAX_CLIPBOARD_TOTAL_BYTES {
                return Err(SurfaceError::InvalidSize);
            }
        } else {
            self.clipboard_mimes.clear();
            self.clipboard.clear();
        }
        if (mime_type == "text/plain" || mime_type.starts_with("text/plain;"))
            && payload.len() <= MAX_CLIPBOARD_BYTES
            && let Ok(s) = core::str::from_utf8(&payload)
        {
            self.clipboard.clear();
            self.clipboard.push_str(s);
        }
        self.clipboard_mimes.insert(mime_type, payload);
        self.clipboard_types = self.clipboard_mimes.keys().cloned().collect();
        self.clipboard_lazy_owner = None;
        Ok(())
    }

    /// Focus-gated lazy multi-MIME clipboard offer (`Surface::clipboard_offer_lazy @32`):
    /// records the advertised MIME list without eagerly copying payload bytes into
    /// compositor memory.
    pub fn clipboard_offer_lazy(&mut self, surface_id: u32, mime_types: Vec<String>) -> Result<(), SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        if mime_types.is_empty() || mime_types.len() > MAX_CLIPBOARD_MIMES || mime_types.iter().any(|t| t.is_empty() || t.len() > 128) {
            return Err(SurfaceError::InvalidSize);
        }
        self.clipboard.clear();
        self.clipboard_mimes.clear();
        self.clipboard_types = mime_types;
        self.clipboard_lazy_owner = Some(surface_id);
        Ok(())
    }

    /// Surface currently owning a lazy clipboard offer, if any.
    pub fn clipboard_lazy_owner(&self) -> Option<u32> {
        self.clipboard_lazy_owner
    }

    /// Focus-gated check whether `mime_type` is offered by the active clipboard.
    pub fn clipboard_has_mime(&self, surface_id: u32, mime_type: &str) -> Result<bool, SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        Ok(self.clipboard_types.iter().any(|t| t == mime_type))
    }

    /// Query MIME types currently offered by the clipboard (`Surface::clipboard_types @18`).
    pub fn clipboard_types(&self, surface_id: u32) -> Result<&[String], SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        Ok(&self.clipboard_types)
    }

    /// Focus-gated typed clipboard read (`Surface::clipboard_read @19`).
    pub fn clipboard_read(&self, surface_id: u32, mime_type: &str) -> Result<&[u8], SurfaceError> {
        if self.focused_window_id() != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        self.clipboard_mimes.get(mime_type).map(Vec::as_slice).ok_or(SurfaceError::Denied)
    }

    /// Focus-gated pointer lock (`Surface::lock_pointer @29`).
    /// Released unconditionally on Escape, focus change, or surface removal.
    pub fn lock_pointer(&mut self, surface_id: u32, locked: bool) -> Result<(), SurfaceError> {
        if locked {
            if self.focused_window_id() != Some(surface_id) {
                return Err(SurfaceError::Denied);
            }
            self.pointer_locked_surface = Some(surface_id);
        } else if self.pointer_locked_surface == Some(surface_id) {
            self.pointer_locked_surface = None;
        }
        Ok(())
    }

    /// Currently pointer-locked surface id, if any.
    pub fn pointer_locked_surface(&self) -> Option<u32> {
        self.pointer_locked_surface
    }

    /// Route relative pointer motion when a surface holds pointer lock.
    /// Returns `true` if consumed by a pointer-locked surface.
    pub fn handle_locked_pointer_rel(&mut self, dx: i32, dy: i32) -> bool {
        let Some(sid) = self.pointer_locked_surface else {
            return false;
        };
        if self.focused_window_id() != Some(sid) {
            self.pointer_locked_surface = None;
            return false;
        }
        let mods = self.keyboard.mods();
        self.push_surface_event(sid, UiEvent::PointerMove { x: dx, y: dy, mods });
        true
    }

    /// Start a drag-and-drop session carrying typed payload (`Surface::start_drag @20`).
    /// Requires an active implicit pointer grab on `surface_id`. Supports both inter-window
    /// and intra-window drags without ever touching the system clipboard.
    pub fn start_drag(&mut self, surface_id: u32, mime_types: Vec<String>, payload: Vec<u8>) -> Result<(), SurfaceError> {
        let has_grab = matches!(self.grab, Grab::Implicit { window_id, buttons } if window_id == surface_id && buttons != 0);
        if !has_grab {
            return Err(SurfaceError::Denied);
        }
        if mime_types.is_empty() || mime_types.len() > 8 || payload.len() > MAX_CLIPBOARD_OFFER_BYTES {
            return Err(SurfaceError::InvalidSize);
        }
        let mods = self.keyboard.mods();
        let under = self.window_at(self.cursor_x, self.cursor_y).map(|w| (w.id, w.drawn_rect()));
        let target_surface = under.map(|(tid, _)| tid);
        self.dropped_offer = None;
        self.drag_offer = Some(DragOffer { source_surface: surface_id, mime_types, payload, target_surface, accepted: false });
        if let Some((tid, trect)) = under {
            self.push_surface_event(tid, UiEvent::DragEnter { x: self.cursor_x - trect.x, y: self.cursor_y - trect.y, mods });
        }
        Ok(())
    }

    /// Active drag-and-drop offer, if any.
    #[inline]
    pub fn active_drag(&self) -> Option<&DragOffer> {
        self.drag_offer.as_ref()
    }

    /// Query MIME types offered to `surface_id` by the active drag hover or latest drop (`Surface::drag_types @23`).
    pub fn drag_types(&self, surface_id: u32) -> Result<&[String], SurfaceError> {
        if let Some(ref offer) = self.drag_offer
            && offer.target_surface == Some(surface_id)
        {
            return Ok(&offer.mime_types);
        }
        if let Some((target_id, ref offer)) = self.dropped_offer
            && target_id == surface_id
        {
            return Ok(&offer.mime_types);
        }
        Err(SurfaceError::Denied)
    }

    /// Read drag-and-drop payload bytes for `mime_type` (`Surface::drag_read @24`).
    /// Only readable by the hovered target during a drag or the receiving target after drop.
    pub fn drag_read(&self, surface_id: u32, mime_type: &str) -> Result<&[u8], SurfaceError> {
        if let Some(ref offer) = self.drag_offer
            && offer.target_surface == Some(surface_id)
        {
            if offer.mime_types.iter().any(|t| t == mime_type) {
                return Ok(&offer.payload);
            }
            return Err(SurfaceError::Denied);
        }
        if let Some((target_id, ref offer)) = self.dropped_offer
            && target_id == surface_id
        {
            if offer.mime_types.iter().any(|t| t == mime_type) {
                return Ok(&offer.payload);
            }
            return Err(SurfaceError::Denied);
        }
        Err(SurfaceError::Denied)
    }

    /// Accept or reject the active drag-and-drop offer hovering over `surface_id` (`Surface::drag_accept @25`).
    pub fn drag_accept(&mut self, surface_id: u32, accepted: bool) -> Result<(), SurfaceError> {
        let Some(ref mut offer) = self.drag_offer else {
            return Err(SurfaceError::Denied);
        };
        if offer.target_surface != Some(surface_id) {
            return Err(SurfaceError::Denied);
        }
        offer.accepted = accepted;
        Ok(())
    }

    /// Update IME text-input cursor anchor and surrounding context (`Surface::set_text_input @21`).
    pub fn set_text_input(
        &mut self,
        surface_id: u32,
        enabled: bool,
        cursor_x: i32,
        cursor_y: i32,
        cursor_h: u32,
        surrounding: &str,
    ) -> Result<(), SurfaceError> {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == surface_id) else {
            return Err(SurfaceError::Closed);
        };
        let clean: String = surrounding.chars().take(256).collect();
        win.text_input = TextInputState { enabled, cursor_x, cursor_y, cursor_h, surrounding: clean };
        Ok(())
    }

    /// Inject a structured IME preedit, commit, cancel, or delete-surrounding event into
    /// the focused surface (`Compositor::inject_ime @32`, `kind`: 1 preedit, 2 commit,
    /// 3 cancel, 4 delete_surrounding).
    pub fn inject_ime(
        &mut self,
        kind: u32,
        text: &str,
        cursor_start: u32,
        cursor_end: u32,
        delete_before: u32,
        delete_after: u32,
    ) -> Result<(), CompError> {
        if !(1..=4).contains(&kind) || text.len() > MAX_CLIPBOARD_BYTES {
            return Err(CompError::Unsupported);
        }
        let target_id = self
            .windows
            .iter()
            .rev()
            .find(|w| w.focused && w.visible && w.tile != Tile::Minimized && (!self.locked || w.role == SurfaceRole::Login))
            .or_else(|| if self.locked { self.windows.iter().rev().find(|w| w.visible && w.role == SurfaceRole::Login) } else { None })
            .map(|w| w.id)
            .ok_or(CompError::UnknownSurface)?;
        let Some(win) = self.windows.iter_mut().find(|w| w.id == target_id) else {
            return Err(CompError::UnknownSurface);
        };
        let ev = match kind {
            1 => {
                win.ime_payload =
                    ImePayload { kind: 1, text: String::from(text), cursor_start, cursor_end, delete_before: 0, delete_after: 0 };
                UiEvent::ImePreedit { cursor_start, cursor_end, len: text.len() as u32 }
            }
            2 => {
                win.ime_payload = ImePayload {
                    kind: 2,
                    text: String::from(text),
                    cursor_start: text.len() as u32,
                    cursor_end: text.len() as u32,
                    delete_before: 0,
                    delete_after: 0,
                };
                UiEvent::ImeCommit { len: text.len() as u32 }
            }
            3 => {
                win.ime_payload = ImePayload { kind: 3, ..ImePayload::default() };
                UiEvent::ImeCancel
            }
            4 => {
                win.ime_payload = ImePayload { kind: 4, text: String::new(), cursor_start: 0, cursor_end: 0, delete_before, delete_after };
                UiEvent::ImeDeleteSurrounding { before: delete_before, after: delete_after }
            }
            _ => return Err(CompError::Unsupported),
        };
        self.push_surface_event(target_id, ev);
        Ok(())
    }

    /// Read the latest IME composition/commit payload queued for `surface_id` (`Surface::ime_read @26`).
    pub fn ime_read(&self, surface_id: u32) -> Result<&ImePayload, SurfaceError> {
        let win = self.windows.iter().find(|w| w.id == surface_id).ok_or(SurfaceError::Closed)?;
        Ok(&win.ime_payload)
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
        let allow_altgr = self.keyboard.right_alt && !self.keyboard.left_alt;
        let ch = if (mods & (MOD_CTRL | MOD_SUPER)) == 0 && ((mods & MOD_ALT) == 0 || allow_altgr) {
            self.keyboard.translate_char_with(held.usage, self.keymap).map_or(0, |c| c as u32)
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

    /// The compositor a session manager is to take over: at the machine's
    /// start (`fresh`), or in place of one that ended. Locked until the
    /// session manager says somebody is logged in: until it has spoken, no
    /// program's window is shown or takes the keyboard. (It began unlocked,
    /// so programs could until the first lock came, and again whenever the
    /// compositor ended behind a lock screen.)
    pub fn for_session(fresh: bool) -> Self {
        let mut core = if fresh { Self::starting() } else { Self::new() };
        core.set_locked(true);
        core
    }

    /// Show the prism from the first scanout. Waiting for Login costs no timer wakes.
    fn starting() -> Self {
        Self { startup: true, ..Self::new() }
    }

    /// Only the first mapped Login triggers a transition. A session restored
    /// straight to the desktop should never be covered by a splash screen.
    pub fn update_startup(&mut self, now_ns: u64) {
        if !self.startup {
            return;
        }
        if self.windows.iter().any(|w| w.visible && w.role == SurfaceRole::Login) {
            if self.animation.is_none() {
                self.start_animation(now_ns);
                self.mark_all_outputs_dirty();
            }
        } else if self.animation.is_some() || self.windows.iter().any(|w| w.visible) {
            self.startup = false;
            self.animation = None;
            self.mark_all_outputs_dirty();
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
        if self.startup {
            self.mark_all_outputs_dirty();
        }
        if now_ns >= anim.end_ns {
            self.animation = None;
            self.startup = false;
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

    /// Ensure the root accessibility tree reflects current structural state (including
    /// client-pushed subtrees) and return it without performing any blocking IPC.
    pub fn ensure_a11y_tree(&mut self) -> &A11yTree {
        if self.a11y_dirty {
            self.rebuild_a11y();
        }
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

    /// Return the surface ID eligible for zero-copy direct GPU scanout on
    /// `output_idx` when no lock screen, startup splash, animation, glass blur,
    /// drag preview, or software cursor overlays the output and the topmost
    /// visible surface fills the exact output rectangle.
    /// Update tamper-proof Capability Shield privacy HUD indicators drawn above
    /// all windows whenever Camera, Microphone, or Screen Share is active.
    pub fn set_privacy_indicators(&mut self, camera: bool, mic: bool, screen: bool) {
        if self.privacy_camera == camera && self.privacy_mic == mic && self.privacy_screen == screen {
            return;
        }
        self.privacy_camera = camera;
        self.privacy_mic = mic;
        self.privacy_screen = screen;
        if let Some(out) = self.outputs.iter().find(|o| o.primary).copied().or_else(|| self.outputs.first().copied()) {
            let pill = Rect::new(out.x + out.width as i32 - 84, out.y + 8, 76, 28);
            self.mark_desktop_damage(pill);
        }
    }

    /// True when any tamper-proof Capability Shield privacy indicator must be visible.
    pub fn any_privacy_indicator(&self) -> bool {
        self.privacy_camera || self.privacy_mic || self.privacy_screen
    }

    pub fn direct_scanout_candidate(&self, output_idx: usize, hw_cursor: bool) -> Option<u32> {
        if self.locked
            || self.startup
            || self.animation.is_some()
            || self.any_privacy_indicator()
            || (!hw_cursor && self.pointer_locked_surface.is_none())
        {
            return None;
        }
        if !matches!(self.grab, Grab::None) {
            return None;
        }
        let out = *self.outputs.get(output_idx)?;
        let out_rect = Rect::new(out.x, out.y, out.width, out.height);
        let top =
            self.windows.iter().rev().find(|w| w.visible && w.tile != Tile::Minimized && !w.drawn_rect().intersect(out_rect).is_empty())?;
        if top.tile != Tile::Fullscreen || top.drawn_rect() != out_rect || !top.regions.material.is_empty() {
            return None;
        }
        Some(top.id)
    }

    /// Consume and clamp pending dirty rectangles for `output_idx` after a
    /// direct GPU scanout present bypassed CPU composition.
    pub fn consume_output_damage(&mut self, output_idx: usize) -> Vec<Rect> {
        let Some(&out) = self.outputs.get(output_idx) else {
            return Vec::new();
        };
        let Some(dt) = self.damage.get_mut(output_idx) else {
            return Vec::new();
        };
        let bounds = Rect::new(0, 0, out.width, out.height);
        dt.take_rects().into_iter().map(|r| r.intersect(bounds)).filter(|r| !r.is_empty()).collect()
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

    /// Queue a global [`ShellHotkey`] in FIFO order for delivery via `Compositor::poll_hotkey @24`.
    fn queue_hotkey(&mut self, hk: ShellHotkey) {
        if hk == ShellHotkey::None {
            return;
        }
        if self.pending_hotkeys.len() < MAX_PENDING_HOTKEYS {
            self.pending_hotkeys.push(hk);
        }
    }

    /// Take and remove the next pending [`ShellHotkey`] in FIFO order (`poll_hotkey @24`).
    pub fn take_hotkey(&mut self) -> ShellHotkey {
        if self.pending_hotkeys.is_empty() { ShellHotkey::None } else { self.pending_hotkeys.remove(0) }
    }

    /// Whether a global shell hotkey is waiting to be polled by the shell process.
    #[inline]
    pub fn has_pending_hotkey(&self) -> bool {
        !self.pending_hotkeys.is_empty()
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

    /// Insert `win` at the top of its effective z-layer (keeping `Dialog` above `Normal`,
    /// `Fullscreen` strictly above `Panel`, `Overlay`/`Popup` above `Fullscreen`, and `Login` topmost).
    fn insert_window_in_layer(&mut self, win: WindowState) {
        // An unanchored, non-reserving shell panel is the user's desktop picture.
        // It remains below normal windows, including newly focused ones.
        if win.panel.is_some_and(|p| p.anchor == Anchor::None && p.exclusive_zone == 0) {
            self.windows.insert(0, win);
            return;
        }
        let layer = effective_layer(&win);
        let pos = self
            .windows
            .iter()
            .position(|w| !w.panel.is_some_and(|p| p.anchor == Anchor::None && p.exclusive_zone == 0) && effective_layer(w) > layer)
            .unwrap_or(self.windows.len());
        self.windows.insert(pos, win);
    }

    fn app_surface_count(&self, app_id: &str) -> usize {
        if app_id.is_empty() {
            return 0;
        }
        self.windows.iter().filter(|w| !w.phase.is_dead() && w.app_id.eq_ignore_ascii_case(app_id)).count()
    }

    /// Allocate and register a new window surface; returns its assigned `surface_id`.
    /// Does NOT steal keyboard focus until the surface's first `commit`.
    pub fn create_surface(&mut self, title: &str, app_id: &str, role: SurfaceRole, width: u32, height: u32) -> Option<u32> {
        self.create_surface_with_min(title, app_id, role, width, height, (0, 0))
    }

    /// Convenience wrapper matching `Compositor::create_window`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_window(
        &mut self,
        title: &str,
        app_id: &str,
        role: SurfaceRole,
        width: u32,
        height: u32,
        min_width: u32,
        min_height: u32,
    ) -> Option<u32> {
        self.create_surface_with_min(title, app_id, role, width, height, (min_width, min_height))
    }

    /// [`Self::create_surface`] for a client that lays out no smaller than `min`
    /// (`create_surface` `min_width`, `min_height`; `0` for none): a floating
    /// window starts centered (or at its remembered per-app geometry) and cascades
    /// only on origin collision.
    pub fn create_surface_with_min(
        &mut self,
        title: &str,
        app_id: &str,
        role: SurfaceRole,
        width: u32,
        height: u32,
        min: (u32, u32),
    ) -> Option<u32> {
        if self.windows.len() >= MAX_SURFACES || self.app_surface_count(app_id) >= MAX_SURFACES_PER_APP {
            return None;
        }
        // Reject Panel/Popup via generic create_surface — they require create_panel/create_popup.
        let role = match role {
            SurfaceRole::Panel | SurfaceRole::Popup => SurfaceRole::Normal,
            other => other,
        };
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
                let remembered = if !app_id.is_empty() && role == SurfaceRole::Normal {
                    self.remembered_geometry.iter().find(|(k, _)| k.eq_ignore_ascii_case(app_id)).map(|(_, r)| *r)
                } else {
                    None
                };
                let r = layout::place_centered_with_cascade(work, &self.windows, width, height, min_w, min_h, remembered);
                (r, Tile::Floating)
            }
        };

        let scale_pct = self.scale_for_rect(rect);
        let mut win = WindowState::new(
            id,
            String::from(title),
            String::from(app_id),
            role,
            tile,
            rect,
            (min.0.min(MAX_SURFACE_DIM), min.1.min(MAX_SURFACE_DIM)),
            scale_pct,
            None,
            None,
        );
        win.reconfigure();
        let first = win.configure_event(self.theme.is_dark());
        self.insert_window_in_layer(win);
        self.push_surface_event(id, first);
        self.tab_cycle = None;
        self.a11y_dirty = true;
        Some(id)
    }

    /// Create a shell-only anchored panel surface (`Compositor::create_panel @17`).
    pub fn create_panel(&mut self, anchor: Anchor, exclusive_zone: u32, width: u32, height: u32) -> Option<u32> {
        if self.windows.len() >= MAX_SURFACES {
            return None;
        }
        let out = self.primary_output().unwrap_or(OutputGeometry {
            id: 0,
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
            refresh_mhz: 60_000,
            primary: true,
            scale_pct: 100,
        });
        let clamped_zone = exclusive_zone.min(out.height / 3).min(out.width / 3);
        let cfg = PanelConfig { anchor, exclusive_zone: clamped_zone };
        let rect = layout::panel_rect_on_output(out, cfg, width.max(1), height.max(1));
        let id = self.next_surface_id;
        self.next_surface_id = self.next_surface_id.wrapping_add(1).max(1);
        let scale_pct = out.effective_scale_pct();
        let mut win = WindowState::new(
            id,
            String::from("Panel"),
            String::from("shell"),
            SurfaceRole::Panel,
            Tile::Floating,
            rect,
            (1, 1),
            scale_pct,
            Some(cfg),
            None,
        );
        win.reconfigure();
        let first = win.configure_event(self.theme.is_dark());
        self.insert_window_in_layer(win);
        self.push_surface_event(id, first);
        self.a11y_dirty = true;
        self.mark_all_outputs_dirty();
        Some(id)
    }

    /// Create a parent-anchored popup surface (`Compositor::create_popup @18`).
    /// Refused while the session is locked or if `parent_id` does not exist.
    pub fn create_popup(&mut self, parent_id: u32, anchor_x: i32, anchor_y: i32, width: u32, height: u32) -> Option<u32> {
        self.create_popup_v2(parent_id, anchor_x, anchor_y, 0, 0, width, height, true, true)
    }

    /// Create a parent-anchored popup surface with anchor rectangle, automatic edge-flip positioning,
    /// and explicit `grab`/`activate` semantics (`Compositor::create_popup_v2 @30`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_popup_v2(
        &mut self,
        parent_id: u32,
        anchor_x: i32,
        anchor_y: i32,
        anchor_w: u32,
        anchor_h: u32,
        width: u32,
        height: u32,
        grab: bool,
        activate: bool,
    ) -> Option<u32> {
        if self.locked || self.windows.len() >= MAX_SURFACES {
            return None;
        }
        let parent = self.window(parent_id)?;
        if parent.phase.is_dead() {
            return None;
        }
        let parent_rect = parent.rect;
        let parent_app_id = parent.app_id.clone();
        if self.app_surface_count(&parent_app_id) >= MAX_SURFACES_PER_APP {
            return None;
        }
        let out = self
            .outputs
            .iter()
            .copied()
            .find(|o| o.desktop_rect().contains(parent_rect.x + parent_rect.w as i32 / 2, parent_rect.y + parent_rect.h as i32 / 2))
            .or_else(|| self.primary_output())
            .unwrap_or(OutputGeometry { id: 0, x: 0, y: 0, width: 1280, height: 720, refresh_mhz: 60_000, primary: true, scale_pct: 100 });
        let rect = if anchor_w == 0 && anchor_h == 0 {
            layout::popup_rect_on_output(out, parent_rect, anchor_x, anchor_y, width.max(1), height.max(1))
        } else {
            layout::popup_rect_on_output_v2(out, parent_rect, anchor_x, anchor_y, anchor_w, anchor_h, width.max(1), height.max(1))
        };
        let id = self.next_surface_id;
        self.next_surface_id = self.next_surface_id.wrapping_add(1).max(1);
        let scale_pct = out.effective_scale_pct();
        let cfg = PopupConfig { parent_id, anchor_x, anchor_y, anchor_w, anchor_h, grab, activate };
        let mut win = WindowState::new(
            id,
            String::from("Popup"),
            parent_app_id,
            SurfaceRole::Popup,
            Tile::Floating,
            rect,
            (1, 1),
            scale_pct,
            None,
            Some(cfg),
        );
        win.reconfigure();
        let first = win.configure_event(self.theme.is_dark());
        self.insert_window_in_layer(win);
        self.push_surface_event(id, first);
        self.a11y_dirty = true;
        Some(id)
    }

    /// Damage rectangle for a window including its compositor-owned elevation drop shadow.
    fn window_damage_rect(win: &WindowState) -> Rect {
        let drawn = win.drawn_rect();
        let elev = render::window_elevation(win.role, win.tile, win.focused, false);
        if !matches!(elev, Elevation::Level0) { drawn.inset(-render::window_shadow_outset_scaled(win.scale_pct)) } else { drawn }
    }

    /// Output-local areas where this frame draws glass on `out`: window glass
    /// regions (with the corner the glass is extended under) and the snap preview.
    /// In compositing order, bottom first: the glass helpers rely on it.
    fn glass_areas(&self, out: &OutputGeometry, snap: Option<(u32, Rect)>) -> Vec<Rect> {
        let mut areas = Vec::new();
        for win in &self.windows {
            if !win.visible || win.tile == Tile::Minimized || (self.locked && win.role != SurfaceRole::Login) {
                continue;
            }
            if let Some((_, r)) = snap.filter(|(id, _)| *id == win.id) {
                areas.push(r);
            }
            let drawn = win.drawn_rect();
            let local = Rect::new(drawn.x.saturating_sub(out.x), drawn.y.saturating_sub(out.y), drawn.w, drawn.h);
            for mat in &win.regions.material {
                let g = Rect::new(
                    local.x.saturating_add(mat.rect.x),
                    local.y.saturating_add(mat.rect.y),
                    mat.rect.w,
                    mat.rect.h.saturating_add(WINDOW_CORNER_RADIUS),
                );
                let g = g.intersect(local);
                if !g.is_empty() {
                    areas.push(g);
                }
            }
        }
        areas.retain(|r| !r.is_empty());
        areas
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

    /// Hit-test which window header control (if any) contains `(px, py)` on the topmost window.
    fn win_ctrl_at(&self, px: i32, py: i32) -> Option<(u32, WindowCtrl)> {
        if self.locked {
            return None;
        }
        let win = self.window_at(px, py)?;
        if matches!(win.role, SurfaceRole::Login | SurfaceRole::Panel | SurfaceRole::Popup) || win.has_declared_regions() {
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
        if self.locked {
            return None;
        }
        for win in self.windows.iter().rev() {
            if !win.visible || win.tile == Tile::Minimized || win.width == 0 || win.height == 0 {
                continue;
            }
            // Only what the buffer draws has edges (or blocks the windows behind).
            let r = win.drawn_rect();
            if matches!(win.role, SurfaceRole::Login | SurfaceRole::Panel | SurfaceRole::Popup) || win.tile != Tile::Floating {
                // An opaque non-floating window in front blocks resize bands behind it.
                if r.contains(px, py) {
                    return None;
                }
                continue;
            }
            let scale = win.scale_pct.clamp(100, 400);
            let outer_pad = scale_px(2, scale) as i32;
            let inner_pad = scale_px(4, scale) as i32;
            let corner_pad = scale_px(10, scale) as i32;
            let outer = r.inset(-outer_pad);
            if !outer.contains(px, py) {
                continue;
            }
            // Exclude top-right titlebar control buttons (and any client-declared controls).
            if win.in_client_controls(px - r.x, py - r.y) {
                return None;
            }
            let chrome = win.chrome_rects();
            if chrome.minimize.contains(px, py)
                || chrome.split.contains(px, py)
                || chrome.expand.contains(px, py)
                || chrome.close.contains(px, py)
            {
                return None;
            }
            let inner = r.inset(inner_pad);
            if inner.contains(px, py) {
                // Inside window interior — stop search so occluded windows don't leak through.
                return None;
            }
            let near_l = px < r.x + inner_pad;
            let near_r = px >= r.right() - inner_pad;
            let near_t = py < r.y + inner_pad;
            let near_b = py >= r.bottom() - inner_pad;
            let corner_l = px < r.x + corner_pad;
            let corner_r = px >= r.right() - corner_pad;
            let corner_t = py < r.y + corner_pad;
            let corner_b = py >= r.bottom() - corner_pad;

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
            let captured = matches!(self.grab, Grab::Implicit { window_id, .. } if Some(window_id) == self.hovered_surface);
            if let Some(old_wid) = self.hovered_surface
                && !captured
                && self.windows.iter().any(|w| w.id == old_wid)
            {
                self.push_surface_event(old_wid, UiEvent::PointerLeave);
            }
            self.hovered_surface = next;
        }
    }

    /// Current software cursor bounding rectangle at `(cursor_x, cursor_y)` accounting for HiDPI & custom cursors.
    fn current_cursor_damage_rect(&self) -> Rect {
        let scale = self.cursor_scale_pct_at(self.cursor_x, self.cursor_y);
        if self.active_cursor == Cursor::Custom
            && let Some(cc) = self.effective_custom_cursor()
        {
            return Rect::new(self.cursor_x - cc.hot_x as i32, self.cursor_y - cc.hot_y as i32, cc.width, cc.height);
        }
        cursor_damage_rect_scaled(self.cursor_x, self.cursor_y, self.active_cursor, scale)
    }

    /// Sync cached `active_cursor` with `effective_cursor()` and queue SW cursor damage when needed.
    fn sync_cursor_shape(&mut self, hw_cursor: bool, old_cursor_rect: Rect, pos_changed: bool) {
        let next = self.effective_cursor();
        let shape_changed = next != self.active_cursor;
        self.active_cursor = next;
        if !hw_cursor && self.cursor_visible && (pos_changed || shape_changed) {
            self.mark_desktop_damage(old_cursor_rect);
            let new_rect = self.current_cursor_damage_rect();
            self.mark_desktop_damage(new_rect);
        }
    }

    /// Dismiss all currently active grabbing popups (sending `Close` and removing them from the window list).
    fn dismiss_all_popups(&mut self) {
        let popup_ids: Vec<u32> =
            self.windows.iter().filter(|w| w.role == SurfaceRole::Popup && w.popup.is_none_or(|p| p.grab)).map(|w| w.id).collect();
        for pid in popup_ids {
            self.push_surface_event(pid, UiEvent::Close);
            self.remove_surface(pid);
        }
    }

    /// Save floating geometry for `app_id` so the next window of this app opens where the user left it.
    fn remember_app_geometry(&mut self, app_id: &str, rect: Rect) {
        if app_id.is_empty() || rect.w < MIN_WIN_W || rect.h < MIN_WIN_H {
            return;
        }
        if let Some((_, existing)) = self.remembered_geometry.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(app_id)) {
            *existing = rect;
            return;
        }
        if self.remembered_geometry.len() >= MAX_REMEMBERED_GEOMETRY {
            self.remembered_geometry.remove(0);
        }
        self.remembered_geometry.push((String::from(app_id), rect));
    }

    /// Remove a closed or revoked surface, recursively remove any child popups,
    /// clean up grabs/focus, and damage its former screen rectangle.
    pub fn remove_surface(&mut self, id: u32) -> bool {
        let Some(pos) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        let mut removed = self.windows.remove(pos);
        let was_focused = removed.focused;
        let _ = removed.transition(WindowPhase::Dead);
        if self.pointer_locked_surface == Some(id) {
            self.pointer_locked_surface = None;
        }
        if self.clipboard_lazy_owner == Some(id) {
            self.clipboard_lazy_owner = None;
            self.clipboard_types.clear();
        }

        // Save last floating geometry for Normal apps.
        if removed.role == SurfaceRole::Normal && !removed.app_id.is_empty() {
            let geom = if removed.tile == Tile::Floating { removed.rect } else { removed.restore_rect };
            self.remember_app_geometry(&removed.app_id, geom);
        }

        // Clean up any snap preview damage if this window was being moved.
        if let Grab::Move { window_id, snap_preview: Some(tile), .. } = self.grab
            && window_id == id
        {
            let pr = self.snap_preview_rect_at(tile, self.cursor_x, self.cursor_y);
            self.mark_desktop_damage(pr.inset(-6));
        }
        self.grab.clear_for_window(id);
        if self.drag_offer.as_ref().is_some_and(|d| d.source_surface == id) {
            if let Some(old_tid) = self.drag_offer.take().and_then(|d| d.target_surface)
                && old_tid != id
            {
                self.push_surface_event(old_tid, UiEvent::DragLeave);
            }
        } else if let Some(ref mut offer) = self.drag_offer
            && offer.target_surface == Some(id)
        {
            offer.target_surface = None;
            offer.accepted = false;
        }
        if self.dropped_offer.as_ref().is_some_and(|(tid, _)| *tid == id) {
            self.dropped_offer = None;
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
        if removed.role == SurfaceRole::Panel {
            self.mark_all_outputs_dirty();
        }

        // Recursively remove any popups parented to this window (no orphan popups!).
        let child_popups: Vec<u32> = self.windows.iter().filter(|w| w.popup.is_some_and(|p| p.parent_id == id)).map(|w| w.id).collect();
        for cid in child_popups {
            self.push_surface_event(cid, UiEvent::Close);
            self.remove_surface(cid);
        }

        if was_focused {
            self.apply_focus(self.next_focus());
        }
        self.windows_changed = true;
        true
    }

    /// Record newly attached pixel buffer geometry on surface `id`, if
    /// [`Self::check_attach`] accepts the size; the old geometry stays otherwise.
    pub fn attach_surface(&mut self, id: u32, width: u32, height: u32, stride: u32) -> Result<(), SurfaceError> {
        self.check_attach(id, width, height)?;
        let win = self.windows.iter_mut().find(|w| w.id == id).ok_or(SurfaceError::Closed)?;
        let old_dmg = Self::window_damage_rect(win);
        let moved_or_resized = (win.width, win.height) != (width, height) || win.drawn_pos != (win.rect.x, win.rect.y);
        win.width = width;
        win.height = height;
        win.stride = stride;
        win.drawn_pos = (win.rect.x, win.rect.y);
        if moved_or_resized && win.visible {
            // What the window draws (shown, hit by input, and described to
            // assistive technology) changed with its buffer.
            let new_dmg = Self::window_damage_rect(win);
            self.a11y_dirty = true;
            self.mark_desktop_damage(old_dmg);
            self.mark_desktop_damage(new_dmg);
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
        if matches!(self.grab, Grab::Implicit { window_id, .. } if window_id == id) {
            self.grab.clear();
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
        win.pending_frame_done = true;
        self.show_surface(id, damage_rects);
        Ok(())
    }

    /// Explicitly mark `pending_frame_done` for surface `id`.
    pub fn mark_frame_done_pending(&mut self, id: u32) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        win.pending_frame_done = true;
        true
    }

    /// Drain every window ID that has a pending `frame_done` completion — including occluded
    /// and minimized surfaces — so clients never stall on frame pacing.
    pub fn take_frame_done_windows(&mut self) -> Vec<u32> {
        let mut out = Vec::new();
        for w in &mut self.windows {
            if w.pending_frame_done {
                w.pending_frame_done = false;
                out.push(w.id);
            }
        }
        out
    }

    /// How much of the desktop is still changing: the windows on screen whose
    /// shown frame does not yet reflect their latest state
    /// ([`WindowState::is_settled`]), plus one while an animation runs.
    pub fn unsettled(&self) -> u32 {
        self.windows.iter().filter(|w| !w.is_settled()).count() as u32 + u32::from(self.startup || self.animation.is_some())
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
        if is_minimized {
            self.windows[idx].visible = true;
        } else {
            let _ = self.windows[idx].transition(WindowPhase::Mapped);
        }
        let rect = self.windows[idx].rect;
        let dmg_full = Self::window_damage_rect(&self.windows[idx]);

        if !was_visible {
            self.a11y_dirty = true;
            let popup_grab = self.windows[idx].popup.is_none_or(|p| p.grab);
            let popup_activate = self.windows[idx].popup.is_none_or(|p| p.activate);
            if role == SurfaceRole::Popup && popup_grab && !self.locked {
                self.grab.push_popup(id);
            }
            let should_focus = self.may_focus(role) && (self.locked || !is_minimized) && (role != SurfaceRole::Popup || popup_activate);
            if should_focus {
                let win = self.windows.remove(idx);
                self.insert_window_in_layer(win);
                self.apply_focus(Some(id));
            }
            if !is_minimized {
                self.mark_desktop_damage(dmg_full);
            }
            self.windows_changed = true;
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
        self.windows_changed = true;
        true
    }

    /// Update client-declared `drag`, `controls`, and `material` regions (`Surface::set_regions @15`).
    pub fn set_regions(&mut self, id: u32, drag: Vec<Rect>, controls: Vec<Rect>, material: Vec<MaterialRegionSpec>) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        win.regions.drag = drag.into_iter().filter(|r| !r.is_empty()).take(MAX_CLIENT_REGIONS).collect();
        win.regions.controls = controls.into_iter().filter(|r| !r.is_empty()).take(MAX_CLIENT_REGIONS).collect();
        win.regions.material = material.into_iter().filter(|m| !m.rect.is_empty()).take(MAX_CLIENT_REGIONS).collect();
        win.glass_regions = win.regions.material.iter().map(|m| m.rect).collect();
        let rect = win.rect;
        let minimized = win.tile == Tile::Minimized;
        if !minimized {
            self.mark_desktop_damage(rect);
        }
        true
    }

    /// Update bounded optical glass backdrop regions for surface `id` (convenience wrapper over `set_regions`).
    pub fn set_surface_glass_regions(&mut self, id: u32, regions: &[Rect]) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        win.regions.material.clear();
        win.glass_regions.clear();
        for &r in regions.iter().take(MAX_GLASS_REGIONS) {
            if !r.is_empty() {
                win.regions.material.push(MaterialRegionSpec { rect: r, radius: WINDOW_CORNER_RADIUS, kind: MaterialKind::Toolbar });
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

    /// Store a client's pushed accessibility tree (`Surface::set_a11y_tree @16`, zero blocking pulls).
    pub fn set_pushed_a11y(&mut self, id: u32, nodes: Vec<A11yNode>, generation: u64) -> bool {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return false;
        };
        if generation < win.a11y_generation {
            return false;
        }
        win.a11y_nodes = nodes;
        win.a11y_generation = generation;
        self.a11y_dirty = true;
        true
    }

    /// Apply an incremental accessibility tree delta (`Surface::patch_a11y_tree @31`).
    /// Fails `Outside` if `base_generation` does not match the window's current
    /// generation or `new_generation <= base_generation`.
    pub fn patch_pushed_a11y(
        &mut self,
        id: u32,
        base_generation: u64,
        new_generation: u64,
        upserts: Vec<A11yNode>,
        removals: &[u32],
    ) -> Result<(), SurfaceError> {
        let Some(win) = self.windows.iter_mut().find(|w| w.id == id) else {
            return Err(SurfaceError::Closed);
        };
        if win.a11y_generation != base_generation || new_generation <= base_generation {
            return Err(SurfaceError::Outside);
        }
        if !removals.is_empty() {
            win.a11y_nodes.retain(|n| !removals.contains(&n.id));
        }
        for node in upserts {
            if let Some(existing) = win.a11y_nodes.iter_mut().find(|n| n.id == node.id) {
                *existing = node;
            } else if win.a11y_nodes.len() < 4096 {
                win.a11y_nodes.push(node);
            }
        }
        win.a11y_generation = new_generation;
        self.a11y_dirty = true;
        Ok(())
    }

    /// Enqueue a non-blocking `UiEvent::A11yPerform` record on surface `id`'s event ring.
    pub fn queue_a11y_perform(&mut self, id: u32, client_node_id: u32, action: A11yAction) -> bool {
        if !self.windows.iter().any(|w| w.id == id) {
            return false;
        }
        self.push_surface_event(id, UiEvent::A11yPerform { node_id: client_node_id, action: action.raw() });
        true
    }

    /// Return the current [`Configure`] state for surface `id`.
    pub fn configure_for(&self, id: u32) -> Option<Configure> {
        let dark = self.theme.is_dark();
        let accent = self.accent;
        self.windows.iter().find(|w| w.id == id).map(|w| w.configure(dark, accent, self.keymap))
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
        if self.locked != (self.windows[pos].role == SurfaceRole::Login) {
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
        self.windows_changed = true;
        self.mark_desktop_damage(dmg);
        true
    }

    /// Whether a window of this role may have the keyboard: the login screen
    /// while the session is locked and nothing else then, and never it after.
    fn may_focus(&self, role: SurfaceRole) -> bool {
        if self.locked { role == SurfaceRole::Login } else { !matches!(role, SurfaceRole::Login | SurfaceRole::Panel) }
    }

    /// The uppermost window on the screen that may have the keyboard.
    fn next_focus(&self) -> Option<u32> {
        self.windows.iter().rev().find(|w| w.visible && w.tile != Tile::Minimized && self.may_focus(w.role)).map(|w| w.id)
    }

    /// Apply focus flag changes and send each window whose focus changed a
    /// new `Configure` carrying it.
    fn apply_focus(&mut self, target: Option<u32>) {
        if self.pointer_locked_surface.is_some() && self.pointer_locked_surface != target {
            self.pointer_locked_surface = None;
        }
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

    /// Tile, minimize, fullscreen, or restore window `id`, respecting the work area of the output containing
    /// the window's center.
    pub fn tile_window(&mut self, id: u32, tile: Tile, _now_ns: u64) -> bool {
        let Some(idx) = self.windows.iter().position(|w| w.id == id) else {
            return false;
        };
        if matches!(self.windows[idx].role, SurfaceRole::Panel | SurfaceRole::Popup | SurfaceRole::Login) {
            return false;
        }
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
            let was_focused = self.windows[idx].focused;
            let _ = self.windows[idx].transition(WindowPhase::Unmapped);
            self.windows[idx].reconfigure();
            let wid = self.windows[idx].id;
            let mut ev = self.windows[idx].configure_event(self.theme.is_dark());
            if let UiEvent::Configure { ref mut flags, .. } = ev {
                *flags = encode_configure_flags(false, self.theme.is_dark(), Tile::Minimized);
            }
            self.push_surface_event(wid, ev);

            self.grab.clear_for_window(wid);
            if self.hovered_surface == Some(wid) {
                self.set_hovered_surface(None);
            }
            self.tab_cycle = None;
            self.a11y_dirty = true;
            self.mark_desktop_damage(old_dmg);
            if was_focused {
                self.apply_focus(self.next_focus());
            }
            self.windows_changed = true;
            return true;
        }

        if old_tile == Tile::Floating && tile != Tile::Floating {
            self.windows[idx].restore_rect = old_rect;
        }

        let out_rect =
            self.output_rect_at(old_rect.x.saturating_add((old_rect.w / 2) as i32), old_rect.y.saturating_add((old_rect.h / 2) as i32));
        let new_rect = match tile {
            Tile::Left => Rect::new(work.x, work.y, work.w / 2, work.h),
            Tile::Right => {
                let half = work.w / 2;
                Rect::new(work.x + (half as i32), work.y, work.w - half, work.h)
            }
            Tile::Maximized => work,
            Tile::Fullscreen => {
                if !out_rect.is_empty() {
                    out_rect
                } else {
                    work
                }
            }
            _ => {
                let (min_w, min_h) = self.windows[idx].min_floating_size(work, MIN_WIN_W, MIN_WIN_H);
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
        if win.width == 0 || (win.width == new_rect.w && win.height == new_rect.h) {
            win.drawn_pos = (new_rect.x, new_rect.y);
        }
        win.scale_pct = new_scale;
        if old_tile == Tile::Minimized && win.visible {
            let _ = win.transition(WindowPhase::Mapped);
        }
        win.reconfigure();
        let wid = win.id;
        let ev = win.configure_event(dark);
        let new_dmg = Self::window_damage_rect(win);
        let fs_changed = (old_tile == Tile::Fullscreen) != (tile == Tile::Fullscreen);
        if fs_changed {
            let win = self.windows.remove(idx);
            self.insert_window_in_layer(win);
        }
        self.push_surface_event(wid, ev);
        self.a11y_dirty = true;
        if fs_changed {
            self.mark_all_outputs_dirty();
        } else {
            if old_tile != Tile::Minimized {
                self.mark_desktop_damage(old_dmg);
            }
            self.mark_desktop_damage(new_dmg);
        }
        self.windows_changed = true;
        true
    }

    /// Cycle focus in MRU order across all visible, non-minimized, non-login/panel windows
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
        let order: Vec<u32> = self
            .windows
            .iter()
            .rev()
            .filter(|w| {
                w.visible && w.tile != Tile::Minimized && !matches!(w.role, SurfaceRole::Login | SurfaceRole::Panel | SurfaceRole::Popup)
            })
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

    /// Handle a USB HID keyboard key event (`usage`, `down`) at monotonic `now_ns`.
    /// Returns any immediate [`ShellHotkey`] produced (also queued for `poll_hotkey @24`).
    pub fn handle_key(&mut self, usage: u16, down: bool, now_ns: u64) -> ShellHotkey {
        let super_tapped = self.keyboard.update_modifiers(usage, down);
        let mods = self.keyboard.mods();

        // Release Alt/Super terminates an active MRU Tab cycle session cleanly.
        if !down
            && let Some(ref tc) = self.tab_cycle
            && (mods & tc.mod_mask) == 0
        {
            self.tab_cycle = None;
        }

        // Standalone Super tap toggles Command Prism in the shell process (only when unlocked).
        if super_tapped && !self.locked {
            self.queue_hotkey(ShellHotkey::CommandPrism);
            return ShellHotkey::CommandPrism;
        }

        // Global compositor & shell shortcuts (only when unlocked).
        if !self.locked && down {
            // Alt+Space or Super+Space: toggle Command Prism in the shell process.
            if usage == hid::KEY_SPACE
                && (((mods & MOD_ALT) != 0 && (mods & (MOD_CTRL | MOD_SUPER)) == 0)
                    || ((mods & MOD_SUPER) != 0 && (mods & (MOD_CTRL | MOD_ALT)) == 0))
            {
                self.queue_hotkey(ShellHotkey::CommandPrism);
                return ShellHotkey::CommandPrism;
            }
            // Super+L: request session lock via shell process.
            if usage == hid::KEY_L && (mods & MOD_SUPER) != 0 {
                self.queue_hotkey(ShellHotkey::Lock);
                return ShellHotkey::Lock;
            }
            // Super+Shift+T: toggle Light/Dark theme via shell process.
            if usage == hid::KEY_T && (mods & MOD_SUPER) != 0 && (mods & MOD_SHIFT) != 0 {
                self.queue_hotkey(ShellHotkey::ToggleTheme);
                return ShellHotkey::ToggleTheme;
            }
            // Super+Tab: notify shell App Switcher; Alt+Tab (+ Shift): direct MRU focus cycle.
            if usage == hid::KEY_TAB && (mods & (MOD_SUPER | MOD_ALT)) != 0 {
                let mod_mask = if (mods & MOD_ALT) != 0 { MOD_ALT } else { MOD_SUPER };
                self.cycle_focus_mru((mods & MOD_SHIFT) != 0, mod_mask);
                if (mods & MOD_SUPER) != 0 {
                    self.queue_hotkey(ShellHotkey::AppSwitcher);
                    return ShellHotkey::AppSwitcher;
                }
                return ShellHotkey::None;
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
                    return ShellHotkey::None;
                }
            }
        }

        // Esc unconditionally releases any active pointer lock first.
        if down && usage == hid::KEY_ESC && self.pointer_locked_surface.is_some() {
            self.pointer_locked_surface = None;
        }

        // Esc dismisses active popup grab stack (topmost first).
        if !self.locked
            && down
            && usage == hid::KEY_ESC
            && let Some(pid) = self.grab.popup_top()
        {
            self.push_surface_event(pid, UiEvent::Close);
            self.remove_surface(pid);
            return ShellHotkey::None;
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
            // Right-Alt (AltGr) + accent key arms a dead-key compose sequence on US layout.
            if down && self.keymap == KeymapId::Us && self.keyboard.right_alt && (mods & (MOD_CTRL | MOD_SUPER)) == 0 {
                let dead = match self.keyboard.translate_char_with(usage, self.keymap) {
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
                    return ShellHotkey::None;
                }
            }
            if down
                && let Some(accent) = self.keyboard.pending_dead.take()
                && !is_modifier_usage(usage)
                && (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == 0
                && let Some(base) = self.keyboard.translate_char_with(usage, self.keymap)
                && let Some(composed) = compose_dead_char(accent, base)
            {
                let mut buf = [0u8; 4];
                let s = composed.encode_utf8(&mut buf);
                if let Some(ev) = UiEvent::text(s) {
                    self.push_surface_event(wid, ev);
                    return ShellHotkey::None;
                }
            }

            let allow_altgr = self.keyboard.right_alt && !self.keyboard.left_alt;
            let ch = if (mods & (MOD_CTRL | MOD_SUPER)) == 0 && ((mods & MOD_ALT) == 0 || allow_altgr) {
                self.keyboard.translate_char_with(usage, self.keymap).map_or(0, |c| c as u32)
            } else {
                0
            };
            self.push_surface_event(wid, UiEvent::Key { usage, pressed: down, repeat: false, mods, ch });
            if down && !is_modifier_usage(usage) {
                self.held_key = Some(HeldKey { usage, window_id: wid, next_repeat_ns: now_ns.saturating_add(KEY_REPEAT_DELAY_NS) });
            }
        }
        ShellHotkey::None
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
        let old_cursor_rect = self.current_cursor_damage_rect();
        let pos_changed = !self.cursor_visible || nx != self.cursor_x || ny != self.cursor_y;
        self.cursor_x = nx;
        self.cursor_y = ny;
        self.cursor_visible = true;

        // 1. Active 8-edge floating window resize.
        if let Grab::Resize { window_id, edge, start_px, start_py, orig_rect } = self.grab {
            let work = self.work_area_for_rect(orig_rect);
            if let Some(idx) = self.windows.iter().position(|w| w.id == window_id) {
                let old_dmg = Self::window_damage_rect(&self.windows[idx]);
                let old_rect = self.windows[idx].rect;
                let dx = nx - start_px;
                let dy = ny - start_py;
                let (min_w, min_h) = self.windows[idx].min_floating_size(work, MIN_WIN_W, MIN_WIN_H);
                let (min_w, min_h) = (min_w as i32, min_h as i32);

                let mut left = orig_rect.x;
                let mut top = orig_rect.y;
                let mut right = orig_rect.right();
                let mut bottom = orig_rect.bottom();

                match edge {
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
                match edge {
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
                    if win.width == 0 || (win.width == new_rect.w && win.height == new_rect.h) {
                        win.drawn_pos = (new_rect.x, new_rect.y);
                    }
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
        if let Grab::Move { window_id, mut offset_x, mut offset_y, start_px, start_py, mut started_tiled, mut moved, mut snap_preview } =
            self.grab
        {
            let desktop = self.desktop_bounds();
            let out_rect = self.output_rect_at(nx, ny);
            let work = self.work_area_for_point(nx, ny);
            if let Some(idx) = self.windows.iter().position(|w| w.id == window_id) {
                let thresh = if started_tiled { TILED_DRAG_HYSTERESIS_PX } else { DRAG_HYSTERESIS_PX };
                if !moved {
                    if (nx - start_px).abs() < thresh && (ny - start_py).abs() < thresh {
                        self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
                        return;
                    }
                    moved = true;
                    self.last_header_click = None;
                }

                let old_dmg = Self::window_damage_rect(&self.windows[idx]);
                let old_win_rect = self.windows[idx].rect;

                // Tearing a maximized/tiled window cleanly restores it to `restore_rect` right when drag starts.
                if started_tiled {
                    let (min_w, min_h) = self.windows[idx].min_floating_size(work, MIN_WIN_W, MIN_WIN_H);
                    let mut r = self.windows[idx].restore_rect;
                    r.w = r.w.clamp(min_w, work.w.max(min_w));
                    r.h = r.h.clamp(min_h, work.h.max(min_h));
                    let old_w = old_win_rect.w.max(1) as i64;
                    let scaled_off = ((offset_x as i64) * (r.w as i64)) / old_w;
                    offset_x = scaled_off.clamp(24, (r.w as i64).saturating_sub(96).max(24)) as i32;
                    offset_y = offset_y.clamp(4, WINDOW_HEADER_H - 4);
                    started_tiled = false;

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
                let mut new_x = (nx - offset_x).clamp(min_x, max_x.max(min_x));
                if (new_x - work.x).abs() <= EDGE_MAGNET_PX {
                    new_x = work.x;
                } else if ((new_x + win_w) - work.right()).abs() <= EDGE_MAGNET_PX {
                    new_x = work.right() - win_w;
                }

                let min_y = desktop.y;
                let max_y = (desktop.bottom() - WINDOW_HEADER_H).max(min_y);
                let mut new_y = (ny - offset_y).clamp(min_y, max_y);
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

                if next_preview != snap_preview {
                    if let Some(old_tile) = snap_preview {
                        let r = self.snap_preview_rect_at(old_tile, nx, ny);
                        self.mark_desktop_damage(r.inset(-6));
                    }
                    if let Some(new_tile) = next_preview {
                        let r = self.snap_preview_rect_at(new_tile, nx, ny);
                        self.mark_desktop_damage(r.inset(-6));
                    }
                    snap_preview = next_preview;
                }

                self.grab = Grab::Move { window_id, offset_x, offset_y, start_px, start_py, started_tiled, moved, snap_preview };
                if new_x != old_win_rect.x || new_y != old_win_rect.y || self.windows[idx].rect.w != old_win_rect.w {
                    self.windows[idx].rect.x = new_x;
                    self.windows[idx].rect.y = new_y;
                    self.windows[idx].drawn_pos = (new_x, new_y);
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

        // 2b. Active popup grab with a held button routes motion to the pressed popup.
        if let Grab::Popup { pressed_target: Some((pid, _)), .. } = self.grab
            && let Some(prect) = self.window(pid).filter(|w| w.phase.is_mapped()).map(WindowState::drawn_rect)
        {
            let mods = self.keyboard.mods();
            self.push_surface_event(pid, UiEvent::PointerMove { x: nx - prect.x, y: ny - prect.y, mods });
            self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
            return;
        }

        // 3. Active pointer capture on a client surface (routes ALL motion to `wid`, even outside `win.rect`!).
        // When a drag-and-drop session is active, also drive real inter- and intra-window
        // `DragEnter` / `DragMotion` / `DragLeave` events on the hovered target surface.
        if let Grab::Implicit { window_id: wid, .. } = self.grab {
            if let Some(rect) = self
                .window(wid)
                .filter(|w| w.phase.is_mapped() && (!self.locked || w.role == SurfaceRole::Login))
                .map(WindowState::drawn_rect)
            {
                let mods = self.keyboard.mods();
                if self.drag_offer.is_some() {
                    let under = self.window_at(nx, ny).map(|w| (w.id, w.drawn_rect()));
                    let prev_target = self.drag_offer.as_ref().and_then(|o| o.target_surface);
                    let next_target = under.map(|(tid, _)| tid);
                    if prev_target != next_target {
                        if let Some(old_tid) = prev_target {
                            self.push_surface_event(old_tid, UiEvent::DragLeave);
                        }
                        if let Some(ref mut offer) = self.drag_offer {
                            offer.target_surface = next_target;
                            offer.accepted = false;
                        }
                        if let Some((new_tid, trect)) = under {
                            self.push_surface_event(new_tid, UiEvent::DragEnter { x: nx - trect.x, y: ny - trect.y, mods });
                        }
                    } else if let Some((tid, trect)) = under {
                        self.push_surface_event(tid, UiEvent::DragMotion { x: nx - trect.x, y: ny - trect.y, mods });
                    }
                }
                self.push_surface_event(wid, UiEvent::PointerMove { x: nx - rect.x, y: ny - rect.y, mods });
                self.sync_cursor_shape(hw_cursor, old_cursor_rect, pos_changed);
                return;
            } else {
                self.grab.clear();
                if let Some(old_tid) = self.drag_offer.take().and_then(|o| o.target_surface) {
                    self.push_surface_event(old_tid, UiEvent::DragLeave);
                }
            }
        }

        // 4. Armed chrome press capture (window header control or post-dismiss swallow).
        if self.dismiss_swallow_buttons != 0 {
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

        // 5. Window header controls & 8-edge resize band hover.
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
        if let Some((wid, rect)) = self.window_at(nx, ny).map(|w| (w.id, w.drawn_rect())) {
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
    pub fn handle_pointer_button(&mut self, button: u16, pressed: bool, now_ns: u64) {
        let (px, py) = (self.cursor_x, self.cursor_y);
        let mods = self.keyboard.mods();
        let old_cursor_rect = self.current_cursor_damage_rect();

        // 0. Swallow matching release for any button that dismissed a popup grab.
        if !pressed && (self.dismiss_swallow_buttons & button_bit(button)) != 0 {
            self.dismiss_swallow_buttons &= !button_bit(button);
            return;
        }

        // 1. Active window resize release/consumption.
        if let Grab::Resize { window_id, .. } = self.grab {
            if button == BTN_LEFT && !pressed {
                self.grab.clear();
                if let Some(w) = self.window(window_id) {
                    let dmg = Self::window_damage_rect(w);
                    self.mark_desktop_damage(dmg);
                }
                self.sync_cursor_shape(true, old_cursor_rect, false);
            }
            return;
        }

        // 2. Active window drag release/consumption.
        if let Grab::Move { window_id, moved, snap_preview, .. } = self.grab {
            if button == BTN_LEFT && !pressed {
                self.grab.clear();
                if let Some(tile) = snap_preview {
                    let pr = self.snap_preview_rect_at(tile, px, py);
                    self.mark_desktop_damage(pr.inset(-6));
                    self.tile_window(window_id, tile, now_ns);
                } else if moved && let Some(w) = self.window(window_id) {
                    let dmg = Self::window_damage_rect(w);
                    self.mark_desktop_damage(dmg);
                }
                self.sync_cursor_shape(true, old_cursor_rect, false);
            }
            return;
        }

        // 2b. Active popup grab stack: click outside every popup in the stack dismisses grabbing popups;
        // button releases route back to the exact nested popup that received the press.
        if let Grab::Popup { ref stack, pressed_target } = self.grab {
            let bit = button_bit(button);
            if pressed {
                let hit_popup = stack
                    .iter()
                    .rev()
                    .find_map(|&pid| self.window(pid).filter(|w| w.drawn_rect().contains(px, py)).map(|w| (w.id, w.drawn_rect())));
                if let Some((pid, prect)) = hit_popup {
                    if let Grab::Popup { ref mut pressed_target, .. } = self.grab {
                        *pressed_target = match *pressed_target {
                            Some((cur_pid, bits)) if cur_pid == pid => Some((pid, bits | bit)),
                            _ => Some((pid, bit)),
                        };
                    }
                    self.push_surface_event(pid, UiEvent::PointerButton { button, pressed: true, x: px - prect.x, y: py - prect.y, mods });
                } else {
                    self.dismiss_swallow_buttons |= bit;
                    self.dismiss_all_popups();
                }
            } else {
                let release_pid = if let Some((pid, bits)) = pressed_target {
                    let rem = bits & !bit;
                    if let Grab::Popup { ref mut pressed_target, .. } = self.grab {
                        *pressed_target = if rem == 0 { None } else { Some((pid, rem)) };
                    }
                    Some(pid)
                } else {
                    stack
                        .iter()
                        .rev()
                        .copied()
                        .find(|&pid| self.window(pid).is_some_and(|w| w.drawn_rect().contains(px, py)))
                        .or_else(|| stack.last().copied())
                };
                if let Some(pid) = release_pid
                    && let Some(prect) = self.window(pid).map(WindowState::drawn_rect)
                {
                    self.push_surface_event(pid, UiEvent::PointerButton { button, pressed: false, x: px - prect.x, y: py - prect.y, mods });
                }
            }
            return;
        }

        // 3. Active pointer capture on a client surface (delivers ALL presses/releases until all buttons up).
        if let Grab::Implicit { window_id: wid, mut buttons } = self.grab {
            if let Some(rect) = self
                .window(wid)
                .filter(|w| w.phase.is_mapped() && (!self.locked || w.role == SurfaceRole::Login))
                .map(WindowState::drawn_rect)
            {
                let bit = button_bit(button);
                if pressed {
                    buttons |= bit;
                    self.grab = Grab::Implicit { window_id: wid, buttons };
                    self.push_surface_event(wid, UiEvent::PointerButton { button, pressed: true, x: px - rect.x, y: py - rect.y, mods });
                } else {
                    buttons &= !bit;
                    self.push_surface_event(wid, UiEvent::PointerButton { button, pressed: false, x: px - rect.x, y: py - rect.y, mods });
                    if buttons == 0 {
                        self.grab.clear();
                        let under = self.window_at(px, py).map(|w| (w.id, w.drawn_rect()));
                        // Complete active drag-and-drop cleanly via `UiEvent::Drop` + `dropped_offer`
                        // (supporting both inter- and intra-window drags, NEVER overwriting the clipboard!).
                        if let Some(offer) = self.drag_offer.take() {
                            if let Some((dst_id, drect)) = under {
                                if let Some(prev_tid) = offer.target_surface
                                    && prev_tid != dst_id
                                {
                                    self.push_surface_event(prev_tid, UiEvent::DragLeave);
                                }
                                self.dropped_offer = Some((dst_id, offer));
                                self.push_surface_event(dst_id, UiEvent::Drop { x: px - drect.x, y: py - drect.y, mods });
                            } else if let Some(prev_tid) = offer.target_surface {
                                self.push_surface_event(prev_tid, UiEvent::DragLeave);
                            }
                        }
                        let under_id = under.map(|(id, _)| id);
                        if under_id != Some(wid) {
                            self.push_surface_event(wid, UiEvent::PointerLeave);
                        }
                        self.hovered_surface = under_id;
                    } else {
                        self.grab = Grab::Implicit { window_id: wid, buttons };
                    }
                }
                return;
            } else {
                self.grab.clear();
                if let Some(old_tid) = self.drag_offer.take().and_then(|o| o.target_surface) {
                    self.push_surface_event(old_tid, UiEvent::DragLeave);
                }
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
            return;
        }

        // 5. Unlocked left-click: 8-edge resize, window header controls (press-capture), header drag, or body click.
        if !self.locked && button == BTN_LEFT && pressed {
            self.tab_cycle = None;
            if let Some((wid, edge)) = self.resize_edge_at(px, py) {
                self.focus_window(wid);
                if let Some(rect) = self.window(wid).map(|w| w.rect) {
                    self.grab = Grab::Resize { window_id: wid, edge, start_px: px, start_py: py, orig_rect: rect };
                    self.set_hovered_surface(None);
                }
                return;
            }

            if let Some((wid, role, rect, tile, chrome, has_declared, in_controls, in_drag)) = self.window_at(px, py).map(|w| {
                let drawn = w.drawn_rect();
                let lx = px - drawn.x;
                let ly = py - drawn.y;
                (
                    w.id,
                    w.role,
                    drawn,
                    w.tile,
                    w.chrome_rects(),
                    w.has_declared_regions(),
                    w.in_client_controls(lx, ly),
                    input::is_drag_region(w, lx, ly, scale_px(CHROME_WINDOW_HEADER_H, w.scale_pct) as i32),
                )
            }) {
                if role != SurfaceRole::Panel {
                    self.focus_window(wid);
                }
                if role != SurfaceRole::Panel && role != SurfaceRole::Popup && role != SurfaceRole::Login && !in_controls {
                    if !has_declared && chrome.header.contains(px, py) {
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
                            return;
                        }
                    }
                    if in_drag {
                        if let Some((prev_wid, prev_ns, prev_x, prev_y)) = self.last_header_click
                            && prev_wid == wid
                            && now_ns.saturating_sub(prev_ns) <= HEADER_DBLCLICK_NS
                            && (px - prev_x).abs() <= HEADER_DBLCLICK_DIST_PX
                            && (py - prev_y).abs() <= HEADER_DBLCLICK_DIST_PX
                        {
                            self.last_header_click = None;
                            let next_tile = if tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                            self.tile_window(wid, next_tile, now_ns);
                            return;
                        }
                        self.last_header_click = Some((wid, now_ns, px, py));
                        self.grab = Grab::Move {
                            window_id: wid,
                            offset_x: px - rect.x,
                            offset_y: py - rect.y,
                            start_px: px,
                            start_py: py,
                            started_tiled: tile != Tile::Floating,
                            moved: false,
                            snap_preview: None,
                        };
                        return;
                    }
                }

                self.grab = Grab::Implicit { window_id: wid, buttons: button_bit(button) };
                self.hovered_surface = Some(wid);
                self.push_surface_event(wid, UiEvent::PointerButton { button, pressed: true, x: px - rect.x, y: py - rect.y, mods });
                return;
            }
            return;
        }

        // 6. Non-left buttons (right/middle) or locked-mode login clicks.
        if let Some((wid, role, rect)) = self.window_at(px, py).map(|w| (w.id, w.role, w.drawn_rect())) {
            if pressed {
                if role != SurfaceRole::Panel {
                    self.focus_window(wid);
                }
                self.grab = Grab::Implicit { window_id: wid, buttons: button_bit(button) };
                self.hovered_surface = Some(wid);
            }
            self.push_surface_event(wid, UiEvent::PointerButton { button, pressed, x: px - rect.x, y: py - rect.y, mods });
        }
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
        let mods = self.keyboard.mods();
        if let Some(wid) = self.window_at(self.cursor_x, self.cursor_y).map(|w| w.id) {
            self.push_surface_event(wid, UiEvent::PointerWheel { dx, dy, dx_120, dy_120, mods });
        }
    }

    /// Perform a semantic `silica.ui.A11y::perform_value @4` action on a client-pushed node,
    /// delivering `Action::SetValue` plus the UTF-8 value payload without blocking.
    pub fn perform_a11y_value(&mut self, node_id: u32, value: &str, _now_ns: u64) -> Result<(), A11yError> {
        if self.a11y_dirty {
            self.rebuild_a11y();
        }
        let Some(&(_, target)) = self.a11y_targets.iter().find(|&&(id, _)| id == node_id) else {
            return Err(A11yError::UnknownNode);
        };
        match target {
            A11yTarget::ClientNode(wid, client_nid) => {
                if let Some(win) = self.windows.iter_mut().find(|w| w.id == wid) {
                    win.ime_payload = ImePayload {
                        kind: 2,
                        text: String::from(value),
                        cursor_start: value.len() as u32,
                        cursor_end: value.len() as u32,
                        delete_before: 0,
                        delete_after: 0,
                    };
                } else {
                    return Err(A11yError::UnknownNode);
                }
                self.push_surface_event(wid, UiEvent::A11yPerform { node_id: client_nid, action: A11yAction::SetValue.raw() });
                let mut rest = value;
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
                Ok(())
            }
            A11yTarget::Window(_) => Err(A11yError::UnsupportedAction),
        }
    }

    /// Perform a semantic `silica.ui.A11y` action on a compositor-owned or client-pushed node ID.
    pub fn perform_a11y_action(&mut self, node_id: u32, action: A11yAction, _now_ns: u64) -> Result<(), A11yError> {
        if self.a11y_dirty {
            self.rebuild_a11y();
        }
        let Some(&(_, target)) = self.a11y_targets.iter().find(|&&(id, _)| id == node_id) else {
            return Err(A11yError::UnknownNode);
        };
        match (target, action) {
            (A11yTarget::Window(wid), A11yAction::Focus | A11yAction::Activate) => {
                self.focus_window(wid);
                Ok(())
            }
            (A11yTarget::ClientNode(wid, client_nid), act) => {
                if self.queue_a11y_perform(wid, client_nid, act) {
                    Ok(())
                } else {
                    Err(A11yError::UnknownNode)
                }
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
        if !self.startup || self.animation.is_some() {
            self.ensure_wallpaper(out.width, out.height);
        }
        if self.row_scratch.len() < out.width as usize {
            self.row_scratch.resize(out.width as usize, 0);
        }

        let th = Theme::with_accent(self.theme, AccentColor::from_u8(self.accent));
        let th = &th;
        let drag_snap = match self.grab {
            Grab::Move { window_id, moved: true, snap_preview: Some(t), .. } => Some((window_id, t)),
            _ => None,
        };
        let drag_snap_rect = drag_snap.map(|(wid, tile)| {
            let r = self.snap_preview_rect_at(tile, self.cursor_x, self.cursor_y);
            (wid, Rect::new(r.x - out.x, r.y - out.y, r.w, r.h))
        });
        let cursor_shape = self.effective_cursor();
        self.active_cursor = cursor_shape;

        let glass = self.glass_areas(&out, drag_snap_rect);
        let mut halo = MaterialService::max_halo(&[], self.theme);
        for win in &self.windows {
            if win.phase.is_mapped() {
                halo = halo.max(MaterialService::max_halo(&win.regions.material, self.theme));
            }
        }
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
                        self.materials.scratch_mut().draw_glass_panel(&mut canvas, snap_local, WINDOW_CORNER_RADIUS, th, false);
                        fill_rounded_rect(
                            &mut canvas,
                            snap_local,
                            WINDOW_CORNER_RADIUS as f32,
                            th.accent_primary.with_alpha(if th.kind.is_dark() { 38 } else { 28 }),
                        );
                        stroke_rounded_rect(&mut canvas, snap_local, WINDOW_CORNER_RADIUS as f32, 1.5, th.accent_primary);
                    }

                    let drawn = win.drawn_rect();
                    let wx = drawn.x - out.x;
                    let wy = drawn.y - out.y;
                    let is_dragging = matches!(self.grab, Grab::Move { window_id, moved: true, .. } if window_id == win.id);

                    render::composite_window(
                        &mut canvas,
                        &mut self.materials,
                        &mut self.row_scratch,
                        win,
                        wx,
                        wy,
                        dirty,
                        th,
                        is_dragging,
                        self.reduce_transparency,
                        &mut read_surface_row,
                    );

                    // Instant zero-IPC hover & press feedback on legacy window header controls `[min] [split] [expand] [x]`.
                    if !matches!(win.role, SurfaceRole::Login | SurfaceRole::Panel | SurfaceRole::Popup) && !win.has_declared_regions() {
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

                if self.startup {
                    let opacity = self.animation.map_or(255, |a| ((1000 - a.progress_milli) * 255 / 1000) as u8);
                    canvas.blend_rect(dirty, brand::BACKGROUND.with_alpha(opacity));
                    brand::draw(&mut canvas.with_clip(dirty), out.width as i32 / 2, (out.height as i32 - brand::SIZE as i32) / 2, opacity);
                }

                // 3b. Tamper-proof Capability Shield privacy HUD indicators (Camera / Mic / Screen Share).
                if out.primary && self.any_privacy_indicator() && out.width >= 96 && out.height >= 40 {
                    let count = u32::from(self.privacy_camera) + u32::from(self.privacy_mic) + u32::from(self.privacy_screen);
                    let pill_w = 14 + count * 16;
                    let pill = Rect::new(out.width as i32 - pill_w as i32 - 12, 12, pill_w, 20);
                    fill_rounded_rect(&mut canvas, pill, 10.0, Color::rgba(18, 22, 28, 224));
                    let mut dx = pill.x + 8;
                    if self.privacy_camera {
                        fill_rounded_rect(&mut canvas, Rect::new(dx, pill.y + 5, 10, 10), 5.0, Color::rgb(34, 197, 94));
                        dx += 16;
                    }
                    if self.privacy_mic {
                        fill_rounded_rect(&mut canvas, Rect::new(dx, pill.y + 5, 10, 10), 5.0, Color::rgb(245, 158, 11));
                        dx += 16;
                    }
                    if self.privacy_screen {
                        fill_rounded_rect(&mut canvas, Rect::new(dx, pill.y + 5, 10, 10), 5.0, Color::rgb(239, 68, 68));
                    }
                }

                // 4. Software pointer cursor when hardware cursor plane is unavailable.
                if !hw_cursor && self.cursor_visible && cursor_shape != Cursor::None {
                    let cx = self.cursor_x - out.x;
                    let cy = self.cursor_y - out.y;
                    let scale = out.effective_scale_pct();
                    if cursor_shape == Cursor::Custom
                        && let Some(cc) = self.effective_custom_cursor()
                    {
                        draw_software_custom_cursor(&mut canvas, cx, cy, cc);
                    } else {
                        draw_software_cursor_shape_scaled(&mut canvas, cx, cy, cursor_shape, scale);
                    }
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

    /// Rebuild the cached root accessibility tree and semantic target map from structural state
    /// across ALL connected display outputs (not just the primary output).
    fn rebuild_a11y(&mut self) {
        self.a11y.clear();
        self.a11y_targets.clear();
        self.window_a11y_ids.clear();
        self.a11y_dirty = false;

        if self.outputs.is_empty() {
            return;
        }
        let primary = self.primary_output().unwrap_or(self.outputs[0]);
        let single_output = self.outputs.len() == 1;

        // 1. Visible non-minimized windows across every connected output.
        for win in &self.windows {
            if !win.visible || win.tile == Tile::Minimized {
                continue;
            }
            if self.locked && win.role != SurfaceRole::Login {
                continue;
            }
            // What the buffer draws (as for input), not the layout rect.
            let drawn = win.drawn_rect();
            let mut vis_bounds = Rect::EMPTY;
            for out in &self.outputs {
                let hit = drawn.intersect(out.desktop_rect());
                if !hit.is_empty() {
                    vis_bounds = vis_bounds.union(hit);
                }
            }
            if vis_bounds.is_empty() {
                continue;
            }
            // Preserve primary-output-local coordinates on single-output setups; use unified desktop
            // coordinates when spanning multiple outputs (zero offset when primary is at (0,0)).
            let (ox, oy) = if single_output { (primary.x, primary.y) } else { (0, 0) };
            let win_origin = Rect::new(drawn.x - ox, drawn.y - oy, drawn.w, drawn.h);
            let vis_shifted = Rect::new(vis_bounds.x - ox, vis_bounds.y - oy, vis_bounds.w, vis_bounds.h);
            let node_id = self.a11y.push(
                A11yNode::new(0, Role::Window, win.title.clone(), win.app_id.clone(), vis_shifted)
                    .with_state(if win.focused { STATE_FOCUSED } else { 0 })
                    .with_actions(ACTION_FOCUS | ACTION_ACTIVATE),
            );
            self.a11y_targets.push((node_id, A11yTarget::Window(win.id)));
            self.window_a11y_ids.push((win.id, node_id));

            // Splice client-pushed accessibility subtree (zero blocking IPC pulls!).
            if !win.a11y_nodes.is_empty() {
                let mut id_map: Vec<(u32, u32)> = Vec::with_capacity(win.a11y_nodes.len());
                for cn in &win.a11y_nodes {
                    let mapped_parent = if cn.parent == 0 {
                        node_id
                    } else {
                        id_map.iter().find(|&&(old, _)| old == cn.parent).map_or(node_id, |&(_, new)| new)
                    };
                    let world_bounds = Rect::new(
                        win_origin.x.saturating_add(cn.bounds.x),
                        win_origin.y.saturating_add(cn.bounds.y),
                        cn.bounds.w,
                        cn.bounds.h,
                    )
                    .intersect(vis_shifted);
                    let mut spliced = A11yNode::new(mapped_parent, cn.role, cn.name.clone(), cn.value.clone(), world_bounds);
                    spliced.state_flags = cn.state_flags;
                    spliced.actions = cn.actions;
                    let new_id = self.a11y.push(spliced);
                    id_map.push((cn.id, new_id));
                    self.a11y_targets.push((new_id, A11yTarget::ClientNode(win.id, cn.id)));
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

const CURSOR_CONTEXT_MENU: &[&[u8]] = &[
    b"#...............",
    b"##..............",
    b"#@#.............",
    b"#@@#............",
    b"#@@@#...........",
    b"#@@@@#..........",
    b"#@@@@@#.........",
    b"#@@@@@@#........",
    b"#@@@@@@@#.......",
    b"#@@@@#####......",
    b"#@@##@@@@@@@@#..",
    b"#@##@#@@@@@@#@#.",
    b"##.#@#@@@@@@#@#.",
    b"...#@########@#.",
    b"...#@#@@@@@@#@#.",
    b"...#@########@#.",
    b"...#@@@@@@@@@@#.",
    b"....##########..",
];

const CURSOR_HELP: &[&[u8]] = &[
    b"#...............",
    b"##..............",
    b"#@#.............",
    b"#@@#............",
    b"#@@@#...........",
    b"#@@@@#..........",
    b"#@@@@@#.........",
    b"#@@@@@@#........",
    b"#@@@@#####......",
    b"#@@##@@@@@##....",
    b"#@##@#..##@@#...",
    b"##.#@#....#@#...",
    b"....##...#@#....",
    b"........#@#.....",
    b"........#@#.....",
    b"........###.....",
    b"........#@#.....",
    b"........###.....",
];

const CURSOR_WAIT: &[&[u8]] = &[
    b".###########.",
    b".#@@@@@@@@@#.",
    b"..#@@@@@@@#..",
    b"..##@@@@@##..",
    b"...##@@@##...",
    b"....##@##....",
    b".....###.....",
    b"....##@##....",
    b"...##@@@##...",
    b"..##@@@@@##..",
    b"..#@@@@@@@#..",
    b".#@@@@@@@@@#.",
    b".###########.",
];

const CURSOR_PROGRESS: &[&[u8]] = &[
    b"#...............",
    b"##..............",
    b"#@#.............",
    b"#@@#............",
    b"#@@@#...........",
    b"#@@@@#..........",
    b"#@@@@@#.........",
    b"#@@@@@@#........",
    b"#@@@@#####......",
    b"#@@##@@@@@#.....",
    b"#@##@#@@@#@#....",
    b"##.#@##@##@#....",
    b"....##@@@##.....",
    b"....#@@@@@#.....",
    b".....#####......",
];

const CURSOR_CELL: &[&[u8]] = &[
    b".....#####.....",
    b".....#@@@#.....",
    b".....#@@@#.....",
    b".....#@@@#.....",
    b".....#@@@#.....",
    b"######@@@######",
    b"#@@@@@@@@@@@@@#",
    b"#@@@@@@@@@@@@@#",
    b"#@@@@@@@@@@@@@#",
    b"######@@@######",
    b".....#@@@#.....",
    b".....#@@@#.....",
    b".....#@@@#.....",
    b".....#@@@#.....",
    b".....#####.....",
];

const CURSOR_CROSSHAIR: &[&[u8]] = &[
    b"......###......",
    b"......#@#......",
    b"......#@#......",
    b"......#@#......",
    b"......#@#......",
    b"......#@#......",
    b"#######@#######",
    b"#@@@@@@@@@@@@@#",
    b"#######@#######",
    b"......#@#......",
    b"......#@#......",
    b"......#@#......",
    b"......#@#......",
    b"......#@#......",
    b"......###......",
];

const CURSOR_VERTICAL_TEXT: &[&[u8]] = &[
    b"###...........###",
    b"#@#...........#@#",
    b"#@##.........##@#",
    b".#@@#########@@#.",
    b"..#@@@@@@@@@@@#..",
    b".#@@#########@@#.",
    b"#@##.........##@#",
    b"#@#...........#@#",
    b"###...........###",
];

const CURSOR_ALIAS: &[&[u8]] = &[
    b"#...............",
    b"##..............",
    b"#@#.............",
    b"#@@#............",
    b"#@@@#...........",
    b"#@@@@#..........",
    b"#@@@@@#.........",
    b"#@@@@@@#........",
    b"#@@@@#####......",
    b"#@@##@@@@@@@#...",
    b"#@##@###@@@#@#..",
    b"##.#@##@@@@#@#..",
    b"...#@#@@##@#@#..",
    b"...#@#@@@##@#...",
    b"...#@@@@@@@@#...",
    b"....########....",
];

const CURSOR_COPY: &[&[u8]] = &[
    b"#...............",
    b"##..............",
    b"#@#.............",
    b"#@@#............",
    b"#@@@#...........",
    b"#@@@@#..........",
    b"#@@@@@#.........",
    b"#@@@@@@#........",
    b"#@@@@#####......",
    b"#@@##@@@@@#.....",
    b"#@##@##@##@#....",
    b"##.#@#@@@#@#....",
    b"...#@##@##@#....",
    b"...#@@@@@@@#....",
    b"....#######.....",
];

const CURSOR_ALL_SCROLL: &[&[u8]] = &[
    b".......#.......",
    b"......#@#......",
    b".....#@@@#.....",
    b"....##@@@##....",
    b"......#@#......",
    b"..#...#@#...#..",
    b".#@####@####@#.",
    b"#@@@@@@@@@@@@@#",
    b".#@####@####@#.",
    b"..#...#@#...#..",
    b"......#@#......",
    b"....##@@@##....",
    b".....#@@@#.....",
    b"......#@#......",
    b".......#.......",
];

const CURSOR_COL_RESIZE: &[&[u8]] = &[
    b".......###.......",
    b".......#@#.......",
    b"...#...#@#...#...",
    b"..#@#..#@#..#@#..",
    b".#@@####@####@@#.",
    b"#@@@@@@@@@@@@@@@#",
    b".#@@####@####@@#.",
    b"..#@#..#@#..#@#..",
    b"...#...#@#...#...",
    b".......#@#.......",
    b".......###.......",
];

const CURSOR_ROW_RESIZE: &[&[u8]] = &[
    b".....#.....",
    b"....#@#....",
    b"...#@@@#...",
    b"..##@@@##..",
    b"....#@#....",
    b"#####@#####",
    b"#@@@@@@@@@#",
    b"#####@#####",
    b"....#@#....",
    b"..##@@@##..",
    b"...#@@@#...",
    b"....#@#....",
    b".....#.....",
];

const CURSOR_N_RESIZE: &[&[u8]] = &[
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
    b"...#####...",
];

const CURSOR_S_RESIZE: &[&[u8]] = &[
    b"...#####...",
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

const CURSOR_W_RESIZE: &[&[u8]] = &[
    b"....#......",
    b"...##......",
    b"..#@#......",
    b".#@@#######",
    b"#@@@@@@@@@#",
    b"#@@@@@@@@@#",
    b"#@@@@@@@@@#",
    b".#@@#######",
    b"..#@#......",
    b"...##......",
    b"....#......",
];

const CURSOR_E_RESIZE: &[&[u8]] = &[
    b"......#....",
    b"......##...",
    b"......#@#..",
    b"#######@@#.",
    b"#@@@@@@@@@#",
    b"#@@@@@@@@@#",
    b"#@@@@@@@@@#",
    b"#######@@#.",
    b"......#@#..",
    b"......##...",
    b"......#....",
];

const CURSOR_NW_RESIZE: &[&[u8]] = &[
    b"#######....",
    b"#@@@@@#....",
    b"#@@@@#.....",
    b"#@@@@@#....",
    b"#@@#@@@#...",
    b"#@@##@@@#..",
    b"##...#@@@#.",
    b"......#@@#.",
    b".......##..",
];

const CURSOR_SE_RESIZE: &[&[u8]] = &[
    b"..##.......",
    b".#@@#......",
    b".#@@@#...##",
    b"..#@@@##@@#",
    b"...#@@@#@@#",
    b"....#@@@@@#",
    b".....#@@@@#",
    b"....#@@@@@#",
    b"....#######",
];

const CURSOR_NE_RESIZE: &[&[u8]] = &[
    b"....#######",
    b"....#@@@@@#",
    b".....#@@@@#",
    b"....#@@@@@#",
    b"...#@@@#@@#",
    b"..#@@@##@@#",
    b".#@@@#...##",
    b".#@@#......",
    b"..##.......",
];

const CURSOR_SW_RESIZE: &[&[u8]] = &[
    b".......##..",
    b"......#@@#.",
    b"##...#@@@#.",
    b"#@@##@@@#..",
    b"#@@#@@@#...",
    b"#@@@@@#....",
    b"#@@@@#.....",
    b"#@@@@@#....",
    b"#######....",
];

const CURSOR_ZOOM_IN: &[&[u8]] = &[
    b"...#####......",
    b"..#@@@@@#.....",
    b".#@@#@#@@#....",
    b"#@@@#@#@@@#...",
    b"#@#######@#...",
    b"#@@@#@#@@@#...",
    b".#@@#@#@@#....",
    b"..#@@@@@#.....",
    b"...#####@@#...",
    b"........#@@#..",
    b".........#@@#.",
    b"..........##..",
];

const CURSOR_ZOOM_OUT: &[&[u8]] = &[
    b"...#####......",
    b"..#@@@@@#.....",
    b".#@@@@@@@#....",
    b"#@@@@@@@@@#...",
    b"#@#######@#...",
    b"#@@@@@@@@@#...",
    b".#@@@@@@@#....",
    b"..#@@@@@#.....",
    b"...#####@@#...",
    b"........#@@#..",
    b".........#@@#.",
    b"..........##..",
];

const CURSOR_EMPTY: &[&[u8]] = &[];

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
        Cursor::NotAllowed | Cursor::NoDrop => (CURSOR_NOT_ALLOWED, 8, 8),
        Cursor::ContextMenu => (CURSOR_CONTEXT_MENU, 0, 0),
        Cursor::Help => (CURSOR_HELP, 0, 0),
        Cursor::Progress => (CURSOR_PROGRESS, 0, 0),
        Cursor::Wait => (CURSOR_WAIT, 6, 6),
        Cursor::Cell => (CURSOR_CELL, 7, 7),
        Cursor::Crosshair => (CURSOR_CROSSHAIR, 7, 7),
        Cursor::VerticalText => (CURSOR_VERTICAL_TEXT, 8, 4),
        Cursor::Alias => (CURSOR_ALIAS, 0, 0),
        Cursor::Copy => (CURSOR_COPY, 0, 0),
        Cursor::MoveCursor | Cursor::AllScroll => (CURSOR_ALL_SCROLL, 7, 7),
        Cursor::ColResize => (CURSOR_COL_RESIZE, 8, 5),
        Cursor::RowResize => (CURSOR_ROW_RESIZE, 5, 6),
        Cursor::NResize => (CURSOR_N_RESIZE, 5, 0),
        Cursor::SResize => (CURSOR_S_RESIZE, 5, 10),
        Cursor::WResize => (CURSOR_W_RESIZE, 0, 5),
        Cursor::EResize => (CURSOR_E_RESIZE, 10, 5),
        Cursor::NwResize => (CURSOR_NW_RESIZE, 0, 0),
        Cursor::SeResize => (CURSOR_SE_RESIZE, 10, 8),
        Cursor::NeResize => (CURSOR_NE_RESIZE, 10, 0),
        Cursor::SwResize => (CURSOR_SW_RESIZE, 0, 8),
        Cursor::ZoomIn => (CURSOR_ZOOM_IN, 5, 4),
        Cursor::ZoomOut => (CURSOR_ZOOM_OUT, 5, 4),
        Cursor::None => (CURSOR_EMPTY, 0, 0),
        _ => (CURSOR_DEFAULT, 0, 0),
    }
}

/// Exact `(hot_x, hot_y)` hotspot offset for `shape` at 1x scale.
#[inline]
pub fn cursor_hotspot(shape: Cursor) -> (i32, i32) {
    let (_, hx, hy) = cursor_bitmap(shape);
    (hx, hy)
}

/// HiDPI-scaled `(hot_x, hot_y)` hotspot offset for `shape` at `scale_pct` (`100..=400`).
#[inline]
pub fn cursor_hotspot_scaled(shape: Cursor, scale_pct: u32) -> (i32, i32) {
    let (_, hx, hy) = cursor_bitmap(shape);
    if scale_pct <= 100 {
        return (hx, hy);
    }
    (scale_px(hx.max(0) as u32, scale_pct) as i32, scale_px(hy.max(0) as u32, scale_pct) as i32)
}

fn cursor_damage_rect_scaled(cx: i32, cy: i32, shape: Cursor, scale_pct: u32) -> Rect {
    let (bmp, hx, hy) = cursor_bitmap(shape);
    if bmp.is_empty() {
        return Rect::EMPTY;
    }
    let base_h = bmp.len() as u32;
    let base_w = bmp.first().map_or(0, |r| r.len()) as u32;
    if scale_pct <= 100 {
        return Rect::new(cx - hx, cy - hy, base_w, base_h);
    }
    let w = scale_px(base_w, scale_pct).min(64);
    let h = scale_px(base_h, scale_pct).min(64);
    let shx = scale_px(hx.max(0) as u32, scale_pct).min(w.saturating_sub(1)) as i32;
    let shy = scale_px(hy.max(0) as u32, scale_pct).min(h.saturating_sub(1)) as i32;
    Rect::new(cx - shx, cy - shy, w, h)
}

/// Draw a client-provided custom RGBA8888 software cursor onto `canvas` with hotspot at `(cx, cy)`.
pub fn draw_software_custom_cursor(canvas: &mut Canvas<'_>, cx: i32, cy: i32, custom: &CustomCursor) {
    let ox = cx - custom.hot_x as i32;
    let oy = cy - custom.hot_y as i32;
    for dy in 0..custom.height {
        for dx in 0..custom.width {
            let off = ((dy as usize) * (custom.width as usize) + (dx as usize)) * 4;
            if off + 4 > custom.rgba.len() {
                continue;
            }
            let a = custom.rgba[off + 3];
            if a == 0 {
                continue;
            }
            let col = Color::rgba(custom.rgba[off], custom.rgba[off + 1], custom.rgba[off + 2], a);
            canvas.put_pixel_aa(ox + dx as i32, oy + dy as i32, col, 255);
        }
    }
}

/// Draw software cursor `shape` onto `canvas` with its hotspot at `(cx, cy)`, scaled by `scale_pct`.
pub fn draw_software_cursor_shape_scaled(canvas: &mut Canvas<'_>, cx: i32, cy: i32, shape: Cursor, scale_pct: u32) {
    let (bmp, hx, hy) = cursor_bitmap(shape);
    if bmp.is_empty() {
        return;
    }
    let outline = Color::rgb(20, 24, 28);
    let fill = Color::rgb(252, 252, 252);
    if scale_pct <= 100 {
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
        return;
    }
    let base_h = bmp.len() as u32;
    let base_w = bmp.first().map_or(0, |r| r.len()) as u32;
    let out_w = scale_px(base_w, scale_pct).min(64);
    let out_h = scale_px(base_h, scale_pct).min(64);
    let shx = scale_px(hx.max(0) as u32, scale_pct).min(out_w.saturating_sub(1)) as i32;
    let shy = scale_px(hy.max(0) as u32, scale_pct).min(out_h.saturating_sub(1)) as i32;
    let ox = cx - shx;
    let oy = cy - shy;
    for dy in 0..out_h {
        let sy = ((dy * base_h) / out_h.max(1)).min(base_h - 1) as usize;
        let row = bmp[sy];
        for dx in 0..out_w {
            let sx = ((dx * base_w) / out_w.max(1)).min(base_w - 1) as usize;
            match row.get(sx).copied() {
                Some(b'#') => canvas.put_pixel_aa(ox + dx as i32, oy + dy as i32, outline, 255),
                Some(b'@') => canvas.put_pixel_aa(ox + dx as i32, oy + dy as i32, fill, 255),
                _ => {}
            }
        }
    }
}

/// Draw software cursor `shape` onto `canvas` with its hotspot at `(cx, cy)` (1x scale).
pub fn draw_software_cursor_shape(canvas: &mut Canvas<'_>, cx: i32, cy: i32, shape: Cursor) {
    draw_software_cursor_shape_scaled(canvas, cx, cy, shape, 100);
}

/// Draw the default software pointer cursor onto `canvas` with hotspot at `(cx, cy)`.
pub fn draw_software_cursor(canvas: &mut Canvas<'_>, cx: i32, cy: i32) {
    draw_software_cursor_shape(canvas, cx, cy, Cursor::Default);
}

/// Rasterize cursor `shape` (or `custom` when `shape == Cursor::Custom`) into a 64x64 RGBA8888
/// hardware cursor buffer (`16384` bytes), scaled by `scale_pct` (`100..=400`), returning its
/// exact `(hot_x, hot_y)` hotspot coordinates.
pub fn render_hw_cursor_shape_rgba_scaled(shape: Cursor, custom: Option<&CustomCursor>, scale_pct: u32, out: &mut [u8]) -> (u32, u32) {
    if out.len() < 64 * 64 * 4 {
        return (0, 0);
    }
    out[..64 * 64 * 4].fill(0);
    if shape == Cursor::None {
        return (0, 0);
    }
    if shape == Cursor::Custom
        && let Some(cc) = custom
    {
        let w = cc.width.min(64) as usize;
        let h = cc.height.min(64) as usize;
        for dy in 0..h {
            let src_off = dy * (cc.width as usize) * 4;
            let dst_off = dy * 64 * 4;
            let row_bytes = w * 4;
            if src_off + row_bytes <= cc.rgba.len() {
                out[dst_off..dst_off + row_bytes].copy_from_slice(&cc.rgba[src_off..src_off + row_bytes]);
            }
        }
        return (cc.hot_x.min(63), cc.hot_y.min(63));
    }
    let (bmp, hx, hy) = cursor_bitmap(shape);
    if bmp.is_empty() {
        return (0, 0);
    }
    if scale_pct <= 100 {
        for (dy, row) in bmp.iter().enumerate().take(64) {
            for (dx, &ch) in row.iter().enumerate().take(64) {
                let px = match ch {
                    b'#' => [20u8, 24, 28, 255],
                    b'@' => [252u8, 252, 252, 255],
                    _ => continue,
                };
                let off = (dy * 64 + dx) * 4;
                out[off..off + 4].copy_from_slice(&px);
            }
        }
        return (hx.max(0) as u32, hy.max(0) as u32);
    }
    let base_h = bmp.len() as u32;
    let base_w = bmp.first().map_or(0, |r| r.len()) as u32;
    let out_w = scale_px(base_w, scale_pct).min(64);
    let out_h = scale_px(base_h, scale_pct).min(64);
    for dy in 0..out_h {
        let sy = ((dy * base_h) / out_h.max(1)).min(base_h - 1) as usize;
        let row = bmp[sy];
        for dx in 0..out_w {
            let sx = ((dx * base_w) / out_w.max(1)).min(base_w - 1) as usize;
            let px = match row.get(sx).copied() {
                Some(b'#') => [20u8, 24, 28, 255],
                Some(b'@') => [252u8, 252, 252, 255],
                _ => continue,
            };
            let off = ((dy as usize) * 64 + (dx as usize)) * 4;
            out[off..off + 4].copy_from_slice(&px);
        }
    }
    let shx = scale_px(hx.max(0) as u32, scale_pct).min(out_w.saturating_sub(1));
    let shy = scale_px(hy.max(0) as u32, scale_pct).min(out_h.saturating_sub(1));
    (shx, shy)
}

/// Rasterize cursor `shape` into a 64x64 RGBA8888 hardware cursor buffer (`16384` bytes),
/// returning its exact `(hot_x, hot_y)` hotspot coordinates.
pub fn render_hw_cursor_shape_rgba(shape: Cursor, out: &mut [u8]) -> (u32, u32) {
    render_hw_cursor_shape_rgba_scaled(shape, None, 100, out)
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
        c
    }

    fn click_left(c: &mut CompositorCore, x: i32, y: i32, now_ns: u64) {
        c.handle_pointer_move(x, y, true);
        c.handle_pointer_button(BTN_LEFT, true, now_ns);
        c.handle_pointer_button(BTN_LEFT, false, now_ns + 10_000);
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
    fn shell_lists_a_window_on_first_show_and_keeps_it_while_minimized() {
        let mut c = test_core();
        let list = |c: &CompositorCore| c.application_windows().map(|w| w.id).collect::<Vec<_>>();
        let shown = c.create_surface("Editor", "editor", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, shown);
        c.show_surface(shown, &[]);
        let waiting = c.create_surface("Files", "files", SurfaceRole::Normal, 400, 300).unwrap();
        assert_eq!(list(&c), [shown], "a configure is not a first frame");
        attach_configured(&mut c, waiting);
        assert_eq!(list(&c), [shown], "the client has not presented its buffer");
        let _ = c.take_windows_changed();
        c.show_surface(waiting, &[]);
        assert!(c.take_windows_changed());
        assert_eq!(list(&c), [waiting, shown]);
        assert_eq!(c.focused_window_id(), Some(waiting));
        assert!(c.tile_window(waiting, Tile::Minimized, 0));
        assert!(c.application_windows().any(|w| w.id == waiting && w.tile == Tile::Minimized));
        let dialog = c.create_surface("Save", "editor", SurfaceRole::Dialog, 300, 200).unwrap();
        let panel = c.create_panel(Anchor::Bottom, 64, 500, 64).unwrap();
        for id in [dialog, panel] {
            attach_configured(&mut c, id);
            c.show_surface(id, &[]);
        }
        assert_eq!(list(&c).first(), Some(&dialog));
        assert!(!list(&c).contains(&panel));
        c.remove_surface(waiting);
        assert_eq!(list(&c), [dialog, shown]);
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
    fn wave4c_multi_mime_clipboard_pointer_lock_and_incremental_a11y() {
        let mut c = test_core();
        let a = c.create_surface("Browser", "browser", SurfaceRole::Normal, 800, 600).unwrap();
        attach_configured(&mut c, a);
        c.show_surface(a, &[]);
        let b = c.create_surface("Editor", "editor", SurfaceRole::Normal, 600, 400).unwrap();
        attach_configured(&mut c, b);
        c.show_surface(b, &[]);
        c.focus_window(a);

        // Multi-MIME clipboard keeps distinct payloads for text/plain and text/html.
        assert_eq!(c.clipboard_offer_mime(a, String::from("text/plain"), b"hello".to_vec(), true), Ok(()));
        assert_eq!(c.clipboard_offer_mime(a, String::from("text/html"), b"<b>hello</b>".to_vec(), false), Ok(()));
        assert_eq!(c.clipboard_read(a, "text/plain"), Ok(&b"hello"[..]));
        assert_eq!(c.clipboard_read(a, "text/html"), Ok(&b"<b>hello</b>"[..]));
        assert_eq!(c.clipboard_get(a), Ok("hello"));
        // Unfocused surface b is denied.
        assert_eq!(c.clipboard_read(b, "text/html"), Err(SurfaceError::Denied));
        assert_eq!(c.clipboard_offer_mime(b, String::from("text/plain"), b"steal".to_vec(), false), Err(SurfaceError::Denied));

        // Pointer lock is focus-gated and Esc unlocks unconditionally.
        assert_eq!(c.lock_pointer(b, true), Err(SurfaceError::Denied));
        assert_eq!(c.lock_pointer(a, true), Ok(()));
        assert_eq!(c.pointer_locked_surface(), Some(a));
        assert!(c.handle_locked_pointer_rel(12, -7));
        c.handle_key(hid::KEY_ESC, true, 100);
        assert_eq!(c.pointer_locked_surface(), None);
        // Focus switch also releases pointer lock.
        assert_eq!(c.lock_pointer(a, true), Ok(()));
        c.focus_window(b);
        assert_eq!(c.pointer_locked_surface(), None);

        // Incremental A11y patch updates generation & nodes without full tree re-upload.
        let n1 = A11yNode {
            id: 1,
            parent: 0,
            role: Role::Button,
            state_flags: 0,
            actions: ACTION_ACTIVATE,
            bounds: Rect::new(0, 0, 100, 32),
            name: String::from("OK"),
            value: String::new(),
        };
        assert!(c.set_pushed_a11y(a, alloc::vec![n1.clone()], 1));
        // Stale base_generation rejected.
        assert_eq!(c.patch_pushed_a11y(a, 0, 2, Vec::new(), &[]), Err(SurfaceError::Outside));
        // Valid delta updates node 1 and adds node 2.
        let n1_upd = A11yNode { name: String::from("Submit"), ..n1 };
        let n2 = A11yNode {
            id: 2,
            parent: 0,
            role: Role::Label,
            state_flags: 0,
            actions: 0,
            bounds: Rect::new(0, 40, 200, 20),
            name: String::from("Status"),
            value: String::from("Ready"),
        };
        assert_eq!(c.patch_pushed_a11y(a, 1, 2, alloc::vec![n1_upd, n2], &[]), Ok(()));
        assert_eq!(c.patch_pushed_a11y(a, 2, 3, Vec::new(), &[1]), Ok(()));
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
        let (px, py) = ((r.x + a.w as i32 + 20).max(v.x + 20), v.y + 40);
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
    fn maximize_keeps_drawn_position_until_new_buffer_attaches() {
        let mut c = test_core();
        let w = c.create_surface("Terminal", "terminal", SurfaceRole::Normal, 640, 420).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        let before = c.window(w).unwrap().drawn_rect();
        assert!(before.x > 0 && before.y > 0, "floating window starts centered, not at corner");

        // Request maximize: before the client attaches the maximized buffer, the
        // drawn window must stay in place rather than snapping to (0, 0).
        assert!(c.request_surface_action(w, Tile::Maximized, false, 0));
        assert_eq!(c.window(w).unwrap().drawn_rect(), before);

        // Once the client acknowledges and attaches the maximized buffer, both
        // origin and size move atomically.
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        let after = c.window(w).unwrap().drawn_rect();
        assert_eq!((after.x, after.y), (0, 0));
        assert_eq!(after.w, 1280);
    }

    #[test]
    fn set_accent_updates_surface_state_and_focused_border_pixels() {
        let mut c = test_core();
        let w = c.create_surface("App", "files", SurfaceRole::Normal, 320, 220).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        let mut teal_fb = vec![0u32; 1280 * 800];
        let _ = c.compose_output_rects(0, &mut teal_fb, 1280, true, |_id, _y, _x0, dst| {
            dst.fill(0xFF22_2222);
            true
        });

        c.set_accent(AccentColor::Rose as u8);
        assert_eq!(c.latest_surface_state(w).expect("state").accent, AccentColor::Rose as u8);
        let mut rose_fb = vec![0u32; 1280 * 800];
        let _ = c.compose_output_rects(0, &mut rose_fb, 1280, true, |_id, _y, _x0, dst| {
            dst.fill(0xFF22_2222);
            true
        });
        assert_ne!(teal_fb, rose_fb, "compositor focused window rim must reflect live accent color");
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
    fn eight_edge_resize_and_minimize_restore_via_control_window() {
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

        // Shell restores & focuses via `control_window(Restore)`, then minimizes via `control_window(Minimize)`.
        c.control_window(w1, WindowAction::Restore, 6_000).unwrap();
        assert_eq!(c.window(w1).unwrap().tile, Tile::Floating);
        assert_eq!(c.focused_window_id(), Some(w1));

        c.control_window(w1, WindowAction::Minimize, 7_000).unwrap();
        assert_eq!(c.window(w1).unwrap().tile, Tile::Minimized);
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

        // Standalone Super tap queues ShellHotkey::CommandPrism for the separate shell process.
        c.handle_key(hid::KEY_LSUPER, true, 7_000);
        assert_eq!(c.handle_key(hid::KEY_LSUPER, false, 7_100), ShellHotkey::CommandPrism);
        assert_eq!(c.take_hotkey(), ShellHotkey::CommandPrism);
        assert_eq!(c.take_hotkey(), ShellHotkey::None);
    }

    #[test]
    fn keyboard_shortcuts_tiling_hotkeys_and_mru_focus_cycle() {
        let mut c = test_core();
        // Register a bottom panel reserving 80 px (matching the desktop Dock panel).
        let panel = c.create_panel(Anchor::Bottom, 80, 960, 76).unwrap();
        attach_configured(&mut c, panel);
        c.show_surface(panel, &[]);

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

        // Super+Left / Super+Right / Super+Up / Super+Down tile respecting panel exclusive zone (800 - 80 = 720).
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
        c.handle_key(hid::KEY_LSHIFT, true, 7_800);
        c.handle_key(hid::KEY_TAB, true, 7_900);
        assert_eq!(c.focused_window_id(), Some(w1));
        c.handle_key(hid::KEY_LSHIFT, false, 7_950);
        c.handle_key(hid::KEY_LALT, false, 8_000);

        // Alt+Space -> CommandPrism, Super+L -> Lock, Super+Shift+T -> ToggleTheme, Super+Tab -> AppSwitcher.
        c.handle_key(hid::KEY_LALT, true, 9_000);
        assert_eq!(c.handle_key(hid::KEY_SPACE, true, 9_000), ShellHotkey::CommandPrism);
        c.handle_key(hid::KEY_LALT, false, 9_500);

        c.handle_key(hid::KEY_LSUPER, true, 10_000);
        assert_eq!(c.handle_key(hid::KEY_L, true, 10_000), ShellHotkey::Lock);
        c.handle_key(hid::KEY_LSHIFT, true, 10_500);
        assert_eq!(c.handle_key(hid::KEY_T, true, 10_500), ShellHotkey::ToggleTheme);
        c.handle_key(hid::KEY_LSHIFT, false, 10_600);
        assert_eq!(c.handle_key(hid::KEY_TAB, true, 11_000), ShellHotkey::AppSwitcher);
        c.handle_key(hid::KEY_LSUPER, false, 11_100);

        assert_eq!(c.take_hotkey(), ShellHotkey::CommandPrism);
        assert_eq!(c.take_hotkey(), ShellHotkey::Lock);
        assert_eq!(c.take_hotkey(), ShellHotkey::ToggleTheme);
        assert_eq!(c.take_hotkey(), ShellHotkey::AppSwitcher);
        assert_eq!(c.take_hotkey(), ShellHotkey::None);
    }

    #[test]
    fn lock_transition_discards_queued_shell_commands() {
        let mut c = test_core();
        c.handle_key(hid::KEY_LSUPER, true, 1);
        assert_eq!(c.handle_key(hid::KEY_LSUPER, false, 2), ShellHotkey::CommandPrism);
        assert!(c.has_pending_hotkey());
        c.set_locked(true);
        assert_eq!(c.take_hotkey(), ShellHotkey::None);
        c.set_locked(false);
        assert_eq!(c.take_hotkey(), ShellHotkey::None);
    }

    #[test]
    fn lock_transition_cannot_complete_a_shortcut_started_on_the_login_screen() {
        let mut c = test_core();
        c.set_locked(true);
        c.handle_key(hid::KEY_LSUPER, true, 1);
        c.set_locked(false);
        assert_eq!(c.handle_key(hid::KEY_LSUPER, false, 2), ShellHotkey::None);
        assert_eq!(c.take_hotkey(), ShellHotkey::None);
        c.handle_key(hid::KEY_LSUPER, true, 3);
        assert_eq!(c.handle_key(hid::KEY_LSUPER, false, 4), ShellHotkey::CommandPrism);
    }

    #[test]
    fn a_compositor_is_locked_until_the_session_manager_has_spoken() {
        for fresh in [true, false] {
            let mut c = CompositorCore::for_session(fresh);
            c.set_outputs(test_core().outputs().to_vec());
            let win = c.create_surface("Early", "app", SurfaceRole::Normal, 400, 300).unwrap();
            attach_configured(&mut c, win);
            c.show_surface(win, &[]);
            assert!(c.is_locked());
            assert!(!c.focus_window(win), "a window took the keyboard before anybody logged in");
            assert_eq!(c.focused_window_id(), None);
            c.set_locked(false);
            assert!(c.focus_window(win));
        }
    }

    #[test]
    fn a_login_screen_has_the_keyboard_only_while_locked() {
        let mut c = test_core();
        c.set_locked(true);
        // Its first frame comes after the session was unlocked another way.
        let login = c.create_surface("Login", "login", SurfaceRole::Login, 1280, 800).unwrap();
        attach_configured(&mut c, login);
        c.set_locked(false);
        let below = c.create_surface("Below", "app", SurfaceRole::Normal, 400, 300).unwrap();
        attach_configured(&mut c, below);
        c.show_surface(below, &[]);
        let app = c.create_surface("App", "app", SurfaceRole::Normal, 400, 300).unwrap();
        attach_configured(&mut c, app);
        c.show_surface(app, &[]);
        assert_eq!(c.focused_window_id(), Some(app));
        c.show_surface(login, &[]);
        assert_eq!(c.focused_window_id(), Some(app), "a late login screen took the keyboard from an application");
        assert!(!c.focus_window(login));
        // Nor is it next in line when the window before it goes.
        c.remove_surface(app);
        assert_eq!(c.focused_window_id(), Some(below));
        c.tile_window(below, Tile::Minimized, 0);
        assert_eq!(c.focused_window_id(), None);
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
            let files = c.create_surface("Files", "files", SurfaceRole::Normal, 640, 420).unwrap();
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
    fn phase5_v8_keymap_typed_clipboard_dnd_ime_and_reduce_transparency() {
        let mut c = test_core();
        let w1 = c.create_surface("App1", "app1", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, w1);
        c.show_surface(w1, &[]);
        let w2 = c.create_surface("App2", "app2", SurfaceRole::Normal, 500, 340).unwrap();
        attach_configured(&mut c, w2);
        c.show_surface(w2, &[]);
        assert_eq!(c.focused_window_id(), Some(w2));
        assert!(c.take_windows_changed());

        // Keyboard layout switching (German QWERTZ swaps Y and Z).
        let before = c.latest_surface_state(w2).unwrap();
        c.set_keyboard_layout("de");
        let after = c.latest_surface_state(w2).unwrap();
        assert_eq!((before.keymap, KeymapId::from_index(after.keymap)), (0, KeymapId::De), "clients learn the layout");
        assert!(after.serial > before.serial);
        let _ = c.drain_surface_events();
        c.handle_key(hid::KEY_Z, true, 1_000);
        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|(id, e)| *id == w2 && matches!(e, UiEvent::Key { ch, .. } if *ch == 'y' as u32)));

        // Focus-gated typed clipboard offer & read.
        assert_eq!(c.clipboard_offer(w1, vec![String::from("text/plain")], b"hijack".to_vec()), Err(SurfaceError::Denied));
        c.clipboard_offer(w2, vec![String::from("text/uri-list"), String::from("text/plain")], b"file:///home/a".to_vec()).unwrap();
        assert_eq!(c.clipboard_types(w2).unwrap(), &["text/uri-list", "text/plain"]);
        assert_eq!(c.clipboard_read(w2, "text/uri-list").unwrap(), b"file:///home/a");
        assert_eq!(c.clipboard_read(w1, "text/uri-list"), Err(SurfaceError::Denied));

        // IME text-input state stored per window.
        c.set_text_input(w2, true, 40, 80, 18, "hello").unwrap();
        assert!(c.window(w2).unwrap().text_input.enabled);
        assert_eq!(c.window(w2).unwrap().text_input.surrounding, "hello");

        // Reduce transparency toggles and marks outputs dirty.
        c.set_reduce_transparency(true);
        assert!(c.reduce_transparency());
        assert!(c.any_dirty());
    }

    #[test]
    fn shell_scoped_v8_calls_reject_surface_only_caller_at_dispatch_scoped() {
        use silica_idl_rt::{Array, Caller, CapList, Header, NoCap, Status, encode_request};
        use silica_protocols::ui::compositor::{
            self as comp_proto, AppGrantReply, CaptureFrameReply, ControlWindowReply, ControlWindowRequest, CreateWindowReply,
            DisplaysReply, Error as CompError, InjectInputReply, OpenA11yReply, PollHotkeyReply, SetKeyboardLayoutReply, SetLockedReply,
            SetReduceTransparencyReply, SetThemeReply, SettledReply, SettledRequest, Stats as WireStats, StatsReply, Theme as WireTheme,
            WatchSettledReply, WatchWindowsReply, WindowsReply,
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
            fn inject_input(&mut self, _kind: u32, _code: u32, _a: i32, _b: i32) -> Result<InjectInputReply, CompError> {
                Ok(InjectInputReply {})
            }
            fn settled(&mut self) -> SettledReply {
                self.called += 1;
                SettledReply { unsettled: 0 }
            }
            fn watch_settled(&mut self, _note: NoCap) -> Result<WatchSettledReply, CompError> {
                self.called += 1;
                Ok(WatchSettledReply {})
            }
            fn create_panel(
                &mut self,
                _anchor: Anchor,
                _exclusive_zone: u32,
                _width: u32,
                _height: u32,
                _event_ring: NoCap,
                _events: NoCap,
                _ring_version: u32,
            ) -> Result<comp_proto::CreatePanelReply<NoCap>, CompError> {
                Err(CompError::Unsupported)
            }
            fn create_popup(
                &mut self,
                _parent_id: u32,
                _anchor_x: i32,
                _anchor_y: i32,
                _width: u32,
                _height: u32,
                _event_ring: NoCap,
                _events: NoCap,
                _ring_version: u32,
            ) -> Result<comp_proto::CreatePopupReply<NoCap>, CompError> {
                Err(CompError::Unsupported)
            }
            fn set_accent(&mut self, _accent: u32) -> Result<comp_proto::SetAccentReply, CompError> {
                Ok(comp_proto::SetAccentReply {})
            }
            fn windows<'a>(&'a mut self) -> WindowsReply<'a> {
                WindowsReply { windows: Array::new(&[]) }
            }
            fn watch_windows(&mut self, _note: NoCap) -> Result<WatchWindowsReply, CompError> {
                Ok(WatchWindowsReply {})
            }
            fn control_window(&mut self, _surface_id: u32, _action: WindowAction) -> Result<ControlWindowReply, CompError> {
                self.called += 1;
                Ok(ControlWindowReply {})
            }
            fn set_keyboard_layout<'a>(&'a mut self, _layout_id: &'a str) -> Result<SetKeyboardLayoutReply, CompError> {
                Ok(SetKeyboardLayoutReply {})
            }
            fn poll_hotkey(&mut self, _note: Option<NoCap>) -> PollHotkeyReply {
                PollHotkeyReply { hotkey: ShellHotkey::None }
            }
            fn variable_mode(&mut self, _: u32) -> comp_proto::VariableModeReply {
                comp_proto::VariableModeReply { supported: false }
            }
            fn select_mode(&mut self, _: u32, _: u32, _: u32) -> Result<comp_proto::SelectModeReply, comp_proto::Error> {
                Err(comp_proto::Error::Unsupported)
            }
            fn set_scale(&mut self, _: u32) -> Result<comp_proto::SetScaleReply, comp_proto::Error> {
                Err(comp_proto::Error::Unsupported)
            }
            fn set_reduce_transparency(&mut self, _enabled: bool) -> Result<SetReduceTransparencyReply, CompError> {
                Ok(SetReduceTransparencyReply {})
            }
            fn set_privacy_indicators(&mut self, _c: bool, _m: bool, _s: bool) -> Result<comp_proto::SetPrivacyIndicatorsReply, CompError> {
                Ok(comp_proto::SetPrivacyIndicatorsReply {})
            }
            fn displays_v2<'a>(&'a mut self) -> comp_proto::DisplaysV2Reply<'a> {
                comp_proto::DisplaysV2Reply { displays: Array::new(&[]), theme: WireTheme::DaylightQuartz }
            }
            fn create_popup_v2(
                &mut self,
                _parent_id: u32,
                _anchor_x: i32,
                _anchor_y: i32,
                _anchor_w: u32,
                _anchor_h: u32,
                _width: u32,
                _height: u32,
                _grab: bool,
                _activate: bool,
                _event_ring: NoCap,
                _events: NoCap,
                _ring_version: u32,
            ) -> Result<comp_proto::CreatePopupV2Reply<NoCap>, CompError> {
                Err(CompError::Unsupported)
            }
            fn open_screencast(
                &mut self,
                _target_kind: u32,
                _target_id: u32,
                _watch: NoCap,
            ) -> Result<comp_proto::OpenScreencastReply<NoCap>, CompError> {
                self.called += 1;
                Err(CompError::Unsupported)
            }
            fn inject_ime<'a>(
                &'a mut self,
                _kind: u32,
                _text: &'a str,
                _cursor_start: u32,
                _cursor_end: u32,
                _delete_before: u32,
                _delete_after: u32,
            ) -> Result<comp_proto::InjectImeReply, CompError> {
                self.called += 1;
                Ok(comp_proto::InjectImeReply {})
            }
        }

        let req = ControlWindowRequest { surface_id: 1, action: WindowAction::Close };
        let mut req_buf = [0u8; 256];
        let mut req_caps = CapList::<NoCap>::new();
        let req_len = encode_request(&mut req_buf, &mut req_caps, ControlWindowRequest::ORDINAL, comp_proto::VERSION, req).unwrap();

        let mut srv = DummyServer { called: 0 };
        let mut reply_buf = [0u8; 256];

        // Attack: a `surface`-only client attempts `control_window` -> must fail closed.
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
        assert_eq!(srv.called, 0, "surface-only caller must never reach control_window");

        // Authorized: a `shell`-scoped caller succeeds.
        let mut reply_caps = CapList::<NoCap>::new();
        let n = comp_proto::dispatch_scoped(
            &mut srv,
            Caller::new(comp_proto::scope::SHELL),
            &req_buf[..req_len],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        assert_eq!(Header::decode(&reply_buf[..n]).expect("reply header").status, Status::Ok);
        assert_eq!(srv.called, 1);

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

        // Attack: a `surface`-only caller attempts `open_screencast` or `inject_ime` -> must fail closed!
        let mut sc_buf = [0u8; 64];
        let sc_hdr = Header {
            ordinal: comp_proto::OpenScreencastRequest::<NoCap>::ORDINAL,
            reply: false,
            status: Status::Ok,
            version: comp_proto::VERSION,
            payload_len: 8,
        };
        sc_hdr.write((&mut sc_buf[..silica_idl_rt::HEADER_LEN]).try_into().unwrap());
        let mut reply_caps = CapList::<NoCap>::new();
        let n = comp_proto::dispatch_scoped(
            &mut srv,
            Caller::new(comp_proto::scope::SURFACE),
            &sc_buf[..silica_idl_rt::HEADER_LEN + 8],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        assert_eq!(Header::decode(&reply_buf[..n]).expect("reply header").status, Status::PermissionDenied);
        assert_eq!(srv.called, 1, "surface-only caller must never reach open_screencast");

        let ime_req =
            comp_proto::InjectImeRequest { kind: 1, text: "pwn", cursor_start: 0, cursor_end: 0, delete_before: 0, delete_after: 0 };
        let req_len =
            encode_request(&mut req_buf, &mut req_caps, comp_proto::InjectImeRequest::ORDINAL, comp_proto::VERSION, ime_req).unwrap();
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
        assert_eq!(srv.called, 1, "surface-only caller must never reach inject_ime");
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
    fn live_resize_refits_surfaces_and_preserves_minimized_state() {
        let mut c = test_core();
        let w = c.create_surface("Test", "test", SurfaceRole::Normal, 910, 640).unwrap();
        let hidden = c.create_surface("Hidden", "test", SurfaceRole::Normal, 640, 480).unwrap();
        assert!(c.tile_window(w, Tile::Maximized, 0));
        assert!(c.tile_window(hidden, Tile::Minimized, 0));
        let old = c.configure_for(w).unwrap();
        let primary = c.primary_output().unwrap();
        c.set_outputs(vec![OutputGeometry { width: 800, height: 600, scale_pct: 150, ..primary }]);
        let new = c.configure_for(w).unwrap();
        assert!(new.serial > old.serial);
        assert_eq!((new.width, new.height, new.scale_pct), (800, c.work_area().h, 150));
        assert_eq!(c.windows.iter().find(|s| s.id == hidden).unwrap().tile, Tile::Minimized);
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

    #[test]
    fn dst_compositor_sequence_invariants() {
        // 32 deterministic seeds x 200 steps = 6,400 randomized state-machine transitions.
        for seed in 0..32u64 {
            crate::dst::run_seeded_sequence(seed, 200);
        }
    }

    #[test]
    fn desktop_picture_stays_behind_apps_and_preserves_work_area() {
        let mut c = test_core();
        let dock = c.create_panel(Anchor::Bottom, 70, 1280, 96).unwrap();
        let a = c.create_window("Files", "files", SurfaceRole::Normal, 500, 340, 0, 0).unwrap();
        let work = c.work_area();
        let bg = c.create_panel(Anchor::None, 0, 1280, 800).unwrap();
        let b = c.create_window("Text", "text", SurfaceRole::Normal, 460, 340, 0, 0).unwrap();
        c.focus_window(a);
        assert_eq!(c.work_area(), work);
        assert_eq!(c.windows.iter().map(|w| w.id).collect::<Vec<_>>(), vec![bg, b, a, dock]);
    }

    #[test]
    fn phase3_regions_panel_popup_pushed_a11y_and_fullscreen() {
        let mut c = test_core();

        // 1. Panel exclusive zone shrinks work area.
        let base_work = c.work_area();
        let panel = c.create_panel(Anchor::Top, 40, 1280, 40).unwrap();
        let work_with_top = c.work_area();
        assert_eq!(work_with_top.y, base_work.y + 40);
        assert_eq!(work_with_top.h, base_work.h - 40);

        // 2. Normal window declares regions: controls route to client, drag moves window.
        let w = c.create_window("App", "files", SurfaceRole::Normal, 500, 340, 0, 0).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        c.set_regions(
            w,
            vec![Rect::new(0, 0, 500, 36)],
            vec![Rect::new(440, 4, 52, 28)],
            vec![MaterialRegionSpec { rect: Rect::new(0, 0, 500, 36), radius: 16, kind: MaterialKind::Toolbar }],
        );
        let r = c.window(w).unwrap().rect;
        let _ = c.drain_surface_events();
        // Clicking inside declared control delivers button to client (Grab::Implicit, NOT Move).
        c.handle_pointer_move(r.x + 460, r.y + 16, true);
        c.handle_pointer_button(BTN_LEFT, true, 100);
        assert!(matches!(c.active_grab(), Grab::Implicit { window_id, .. } if *window_id == w));
        c.handle_pointer_button(BTN_LEFT, false, 110);
        // Clicking inside declared drag outside control starts Grab::Move.
        c.handle_pointer_move(r.x + 120, r.y + 16, true);
        c.handle_pointer_button(BTN_LEFT, true, 200);
        assert!(matches!(c.active_grab(), Grab::Move { window_id, .. } if *window_id == w));
        c.handle_pointer_button(BTN_LEFT, false, 210);

        // 3. Popup grab: Escape dismisses popup cleanly.
        let pop = c.create_popup(w, 20, 40, 180, 120).unwrap();
        attach_configured(&mut c, pop);
        c.show_surface(pop, &[]);
        assert!(c.active_grab().is_popup());
        c.handle_key(hid::KEY_ESC, true, 300);
        assert!(c.window(pop).is_none());
        assert!(c.active_grab().is_none());

        // 4. Pushed a11y tree splices into root tree and dispatches non-blocking UiEvent::A11yPerform.
        let mut client_node = A11yNode::new(0, Role::Button, "Open", "", Rect::new(12, 48, 80, 28)).with_actions(ACTION_ACTIVATE);
        client_node.id = 42;
        assert!(c.set_pushed_a11y(w, vec![client_node], 1));
        c.rebuild_a11y();
        let btn_id = c.a11y_tree().nodes().iter().find(|n| n.name == "Open").expect("spliced button").id;
        let _ = c.drain_surface_events();
        assert!(c.perform_a11y_action(btn_id, A11yAction::Activate, 400).is_ok());
        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::A11yPerform { node_id: 42, .. })));

        // 5. Fullscreen covers entire output (ignores panel/dock reserve).
        assert!(c.tile_window(w, Tile::Fullscreen, 500));
        assert_eq!(c.window(w).unwrap().rect, Rect::new(0, 0, 1280, 800));

        // 6. Removing panel restores work area.
        assert!(c.remove_surface(panel));
        assert_eq!(c.work_area(), base_work);
    }

    #[test]
    fn phase4_dynamic_surfaces_beyond_16_and_per_app_isolation() {
        let mut c = test_core();
        // Create 40 surfaces across two apps (well past the old 16-surface global cap).
        let mut ids_a = Vec::new();
        let mut ids_b = Vec::new();
        for i in 0..20 {
            ids_a.push(c.create_surface(&alloc::format!("A-{i}"), "app-a", SurfaceRole::Normal, 320, 220).expect("app-a"));
            ids_b.push(c.create_surface(&alloc::format!("B-{i}"), "app-b", SurfaceRole::Normal, 320, 220).expect("app-b"));
        }
        assert_eq!(c.windows().len(), 40);

        // Filling app-a to MAX_SURFACES_PER_APP must refuse app-a's 65th surface WITHOUT starving app-b.
        for i in 20..MAX_SURFACES_PER_APP {
            assert!(c.create_surface(&alloc::format!("A-{i}"), "app-a", SurfaceRole::Normal, 320, 220).is_some());
        }
        assert!(c.create_surface("A-overflow", "app-a", SurfaceRole::Normal, 320, 220).is_none());
        assert!(c.create_surface("B-still-allowed", "app-b", SurfaceRole::Normal, 320, 220).is_some());
    }

    #[test]
    fn phase4_fullscreen_z_order_strictly_above_panel() {
        let mut c = test_core();
        let dock = c.create_panel(Anchor::Bottom, 84, 1280, 112).unwrap();
        let w = c.create_surface("Browser", "servo", SurfaceRole::Normal, 800, 600).unwrap();
        attach_configured(&mut c, dock);
        c.show_surface(dock, &[]);
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);

        // Normally, Panel (Dock) sits above Normal windows.
        let pos_of = |c: &CompositorCore, id: u32| c.windows().iter().position(|x| x.id == id).unwrap();
        assert!(pos_of(&c, dock) > pos_of(&c, w), "Dock must sit above floating windows");

        // Entering Tile::Fullscreen raises the window strictly above Panel (Dock).
        assert!(c.tile_window(w, Tile::Fullscreen, 100));
        assert!(pos_of(&c, w) > pos_of(&c, dock), "Fullscreen window must sit strictly above Panel");

        // Restoring to Floating returns the window below Panel (Dock).
        assert!(c.tile_window(w, Tile::Floating, 200));
        assert!(pos_of(&c, dock) > pos_of(&c, w), "Restored floating window must return below Panel");
    }

    #[test]
    fn phase4_popups_v2_edge_flip_non_grab_non_activate_and_nested_release() {
        let mut c = test_core();
        let parent = c.create_surface("Browser", "servo", SurfaceRole::Normal, 1280, 800).unwrap();
        assert!(c.tile_window(parent, Tile::Maximized, 0));
        attach_configured(&mut c, parent);
        c.show_surface(parent, &[]);
        assert_eq!(c.focused_window_id(), Some(parent));

        // 1. Anchor near bottom-right edge flips popup above and left of anchor rect.
        let flipped = c.create_popup_v2(parent, 1180, 740, 80, 30, 200, 140, false, false).unwrap();
        let fr = c.window(flipped).unwrap().rect;
        assert!(fr.bottom() <= 740, "popup near bottom edge must flip above anchor_y=740, got {fr:?}");
        assert!(fr.right() <= 1280 && fr.x < 1180, "popup near right edge must flip left, got {fr:?}");

        // 2. Non-grabbing, non-activating popup does NOT grab input or steal keyboard focus.
        attach_configured(&mut c, flipped);
        c.show_surface(flipped, &[]);
        assert!(c.active_grab().is_none(), "non-grabbing popup must not enter Grab::Popup");
        assert_eq!(c.focused_window_id(), Some(parent), "non-activating popup must not steal focus");
        assert!(c.remove_surface(flipped));

        // 3. Nested grabbing popups: pressing in p1 and releasing over p2 routes release back to p1.
        let p1 = c.create_popup_v2(parent, 100, 100, 40, 24, 200, 200, true, true).unwrap();
        attach_configured(&mut c, p1);
        c.show_surface(p1, &[]);
        let p2 = c.create_popup_v2(p1, 180, 20, 20, 20, 160, 120, true, true).unwrap();
        attach_configured(&mut c, p2);
        c.show_surface(p2, &[]);
        let r1 = c.window(p1).unwrap().drawn_rect();
        let r2 = c.window(p2).unwrap().drawn_rect();
        let _ = c.drain_surface_events();

        // Press inside p1 (non-overlapping area), move into p2, release -> p1 MUST get release!
        c.handle_pointer_move(r1.x + 20, r1.y + 20, true);
        c.handle_pointer_button(BTN_LEFT, true, 1000);
        c.handle_pointer_move(r2.x + 20, r2.y + 20, true);
        c.handle_pointer_button(BTN_LEFT, false, 1010);
        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|&(id, e)| id == p1 && matches!(e, UiEvent::PointerButton { pressed: true, .. })));
        assert!(evs.iter().any(|&(id, e)| id == p1 && matches!(e, UiEvent::PointerButton { pressed: false, .. })));
        assert!(!evs.iter().any(|&(id, e)| id == p2 && matches!(e, UiEvent::PointerButton { pressed: false, .. })));
    }

    #[test]
    fn phase4_real_dnd_inter_and_intra_window_never_mutates_clipboard() {
        let mut c = test_core();
        let w1 = c.create_surface("Left", "files", SurfaceRole::Normal, 500, 400).unwrap();
        let w2 = c.create_surface("Right", "text", SurfaceRole::Normal, 500, 400).unwrap();
        let w3 = c.create_surface("Observer", "terminal", SurfaceRole::Normal, 300, 200).unwrap();
        assert!(c.tile_window(w1, Tile::Left, 0));
        assert!(c.tile_window(w2, Tile::Right, 0));
        assert!(c.tile_window(w3, Tile::Minimized, 0));
        for w in [w1, w2] {
            attach_configured(&mut c, w);
            c.show_surface(w, &[]);
        }
        c.focus_window(w1);
        assert_eq!(c.clipboard_set(w1, "preserved-clipboard-secret"), Ok(()));

        let r1 = c.window(w1).unwrap().drawn_rect();
        let r2 = c.window(w2).unwrap().drawn_rect();
        let _ = c.drain_surface_events();

        // Press inside w1 body, start drag, drag into w2, accept, move, drop.
        c.handle_pointer_move(r1.x + 100, r1.y + 100, true);
        c.handle_pointer_button(BTN_LEFT, true, 100);
        assert_eq!(c.start_drag(w1, vec![String::from("text/uri-list")], b"file:///doc.txt".to_vec()), Ok(()));
        // Unrelated observer w3 cannot inspect or read drag payload.
        assert_eq!(c.drag_types(w3), Err(SurfaceError::Denied));
        assert_eq!(c.drag_read(w3, "text/uri-list"), Err(SurfaceError::Denied));

        c.handle_pointer_move(r2.x + 100, r2.y + 100, true);
        assert_eq!(c.drag_types(w2), Ok(&[String::from("text/uri-list")][..]));
        assert_eq!(c.drag_accept(w2, true), Ok(()));
        c.handle_pointer_move(r2.x + 120, r2.y + 110, true);
        c.handle_pointer_button(BTN_LEFT, false, 200);

        let evs = c.drain_surface_events();
        assert!(evs.iter().any(|&(id, e)| id == w1 && matches!(e, UiEvent::DragLeave)));
        assert!(evs.iter().any(|&(id, e)| id == w2 && matches!(e, UiEvent::DragEnter { .. })));
        assert!(evs.iter().any(|&(id, e)| id == w2 && matches!(e, UiEvent::DragMotion { .. })));
        assert!(evs.iter().any(|&(id, e)| id == w2 && matches!(e, UiEvent::Drop { .. })));
        assert_eq!(c.drag_read(w2, "text/uri-list"), Ok(b"file:///doc.txt".as_slice()));

        // Clipboard MUST remain completely untouched!
        c.focus_window(w1);
        assert_eq!(c.clipboard_get(w1), Ok("preserved-clipboard-secret"));

        // Intra-window drag (e.g. tab/bookmark reorder inside w1):
        let _ = c.drain_surface_events();
        c.handle_pointer_move(r1.x + 80, r1.y + 80, true);
        c.handle_pointer_button(BTN_LEFT, true, 300);
        assert_eq!(c.start_drag(w1, vec![String::from("application/x-tab")], b"tab-3".to_vec()), Ok(()));
        c.handle_pointer_move(r1.x + 200, r1.y + 80, true);
        c.handle_pointer_button(BTN_LEFT, false, 350);
        let intra = c.drain_surface_events();
        assert!(intra.iter().any(|&(id, e)| id == w1 && matches!(e, UiEvent::Drop { .. })));
        assert_eq!(c.drag_read(w1, "application/x-tab"), Ok(b"tab-3".as_slice()));
    }

    #[test]
    fn phase4_key_repeat_uses_active_keymap_and_real_ime_delivers_payloads() {
        let mut c = test_core();
        let w = c.create_surface("Editor", "text", SurfaceRole::Normal, 640, 480).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        let _ = c.drain_surface_events();

        // German QWERTZ layout: HID KEY_Z (0x1D) maps to 'y', KEY_Y (0x1C) maps to 'z'.
        c.set_keyboard_layout("de");
        c.handle_key(hid::KEY_Z, true, 1_000_000);
        let initial = c.drain_surface_events();
        assert!(initial.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::Key { ch, repeat: false, .. } if ch == 'y' as u32)));

        let d1 = c.next_deadline().expect("repeat armed");
        assert!(c.tick_key_repeat(d1));
        let repeated = c.drain_surface_events();
        assert!(
            repeated.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::Key { ch, repeat: true, .. } if ch == 'y' as u32)),
            "tick_key_repeat must translate using active German keymap, not hardcoded US"
        );
        c.handle_key(hid::KEY_Z, false, d1 + 1000);
        let _ = c.drain_surface_events();

        // Real IME preedit (1), commit (2), cancel (3), delete_surrounding (4).
        assert_eq!(c.inject_ime(1, "にほん", 0, 9, 0, 0), Ok(()));
        let p = c.ime_read(w).unwrap();
        assert_eq!((p.kind, p.text.as_str(), p.cursor_start, p.cursor_end), (1, "にほん", 0, 9));
        assert_eq!(c.inject_ime(2, "日本", 0, 0, 0, 0), Ok(()));
        assert_eq!(c.ime_read(w).unwrap().text, "日本");
        assert_eq!(c.inject_ime(3, "", 0, 0, 0, 0), Ok(()));
        assert_eq!(c.ime_read(w).unwrap().kind, 3);
        assert_eq!(c.inject_ime(4, "", 0, 0, 2, 1), Ok(()));
        let del = c.ime_read(w).unwrap();
        assert_eq!((del.kind, del.delete_before, del.delete_after), (4, 2, 1));
        let ime_evs = c.drain_surface_events();
        assert!(ime_evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::ImePreedit { len: 9, .. })));
        assert!(ime_evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::ImeCommit { len: 6 })));
        assert!(ime_evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::ImeCancel)));
        assert!(ime_evs.iter().any(|&(id, e)| id == w && matches!(e, UiEvent::ImeDeleteSurrounding { before: 2, after: 1 })));
    }

    #[test]
    fn phase4_all_36_cursors_custom_cursor_and_hidpi_scaling() {
        let mut buf = vec![0u8; 64 * 64 * 4];
        // Cursor::None must render 0 opaque pixels.
        let _ = render_hw_cursor_shape_rgba_scaled(Cursor::None, None, 100, &mut buf);
        assert!(buf.iter().all(|&b| b == 0), "Cursor::None must be completely transparent");

        // All named CSS cursors (1..=34) must render non-empty crisp bitmaps.
        for raw in 1..=34u32 {
            let cur = Cursor::from_raw(raw);
            let _ = render_hw_cursor_shape_rgba_scaled(cur, None, 100, &mut buf);
            assert!(buf.iter().any(|&b| b != 0), "Cursor {cur:?} rendered empty bitmap");
        }

        // HiDPI 200% scaling must cover strictly more opaque pixels than 100%.
        let mut buf1 = vec![0u8; 64 * 64 * 4];
        let mut buf2 = vec![0u8; 64 * 64 * 4];
        let _ = render_hw_cursor_shape_rgba_scaled(Cursor::Crosshair, None, 100, &mut buf1);
        let _ = render_hw_cursor_shape_rgba_scaled(Cursor::Crosshair, None, 200, &mut buf2);
        let opaque1 = buf1.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count();
        let opaque2 = buf2.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count();
        assert!(opaque2 > opaque1 * 2, "200% HiDPI cursor must scale visibly ({opaque1} -> {opaque2})");

        // Custom cursor upload & bounds validation.
        let mut c = test_core();
        let w = c.create_surface("Canvas", "servo", SurfaceRole::Normal, 640, 480).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        assert_eq!(c.set_surface_custom_cursor(w, 0, 16, 0, 0, vec![], true), Err(SurfaceError::InvalidSize));
        assert_eq!(c.set_surface_custom_cursor(w, 65, 16, 0, 0, vec![0; 65 * 16 * 4], true), Err(SurfaceError::InvalidSize));
        let rgba = vec![0xFFu8; 16 * 16 * 4];
        assert_eq!(c.set_surface_custom_cursor(w, 16, 16, 4, 5, rgba, true), Ok(()));
        let r = c.window(w).unwrap().drawn_rect();
        c.handle_pointer_move(r.x + 50, r.y + 50, true);
        assert_eq!(c.effective_cursor(), Cursor::Custom);
        let cc = c.effective_custom_cursor().expect("custom cursor active");
        assert_eq!((cc.width, cc.height, cc.hot_x, cc.hot_y), (16, 16, 4, 5));
    }

    #[test]
    fn phase4_multi_monitor_and_scalable_a11y_with_perform_value() {
        let mut c = CompositorCore::new();
        c.set_outputs(vec![
            OutputGeometry { id: 0, x: 0, y: 0, width: 1280, height: 800, refresh_mhz: 60_000, primary: true, scale_pct: 100 },
            OutputGeometry { id: 1, x: 1280, y: 0, width: 1280, height: 800, refresh_mhz: 60_000, primary: false, scale_pct: 200 },
        ]);
        let w = c.create_surface("Secondary", "servo", SurfaceRole::Normal, 640, 480).unwrap();
        attach_configured(&mut c, w);
        c.show_surface(w, &[]);
        // Move window onto the secondary monitor (x = 1400).
        if let Some(win) = c.windows.iter_mut().find(|x| x.id == w) {
            win.rect.x = 1400;
            win.drawn_pos = (1400, 100);
        }
        // Push 320 ARIA web nodes (> old 256 limit).
        let mut pushed = Vec::new();
        for i in 1..=320u32 {
            let mut n = A11yNode::new(0, Role::TextInput, alloc::format!("Field {i}"), "", Rect::new(10, 10, 100, 24));
            n.id = i;
            pushed.push(n);
        }
        assert!(c.set_pushed_a11y(w, pushed, 1));
        let tree = c.ensure_a11y_tree();
        assert_eq!(tree.nodes().len(), 321, "secondary monitor window + all 320 nodes must be present");
        let target_id = tree.nodes().iter().find(|n| n.name == "Field 320").expect("node 320").id;
        let _ = c.drain_surface_events();
        assert_eq!(c.perform_a11y_value(target_id, "hello world", 100), Ok(()));
        assert_eq!(c.ime_read(w).unwrap().text, "hello world");
        let evs = c.drain_surface_events();
        assert!(
            evs.iter()
                .any(|&(id, e)| id == w
                    && matches!(e, UiEvent::A11yPerform { node_id: 320, action } if action == A11yAction::SetValue.raw()))
        );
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

    #[test]
    fn direct_scanout_selects_only_unoccluded_fullscreen_surface() {
        use crate::{CompositorCore, OutputGeometry, Rect, SurfaceRole, Tile};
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
        c.startup = false;
        let sid = c.create_surface("browser", "browser", SurfaceRole::Normal, 1280, 800).unwrap();
        let cfg = c.configure_for(sid).unwrap();
        c.ack_configure(sid, cfg.serial).unwrap();
        c.attach_surface(sid, cfg.width, cfg.height, cfg.width).unwrap();
        c.present_surface(sid, &[], cfg.serial).unwrap();
        // Windowed surface is not eligible for direct scanout.
        assert_eq!(c.direct_scanout_candidate(0, true), None);
        // Make it fullscreen covering the exact output rect.
        if let Some(w) = c.windows.iter_mut().find(|w| w.id == sid) {
            w.tile = Tile::Fullscreen;
            w.rect = Rect::new(0, 0, 1280, 800);
        }
        assert_eq!(c.direct_scanout_candidate(0, true), Some(sid));
        // Without hardware cursor (and without pointer lock), CPU cursor overlay disqualifies direct scanout.
        assert_eq!(c.direct_scanout_candidate(0, false), None);
        // Active camera/mic/screen-share privacy HUD must never be bypassed by fullscreen direct scanout.
        c.set_privacy_indicators(true, false, false);
        assert_eq!(c.direct_scanout_candidate(0, true), None);
        c.set_privacy_indicators(false, false, false);
        assert_eq!(c.direct_scanout_candidate(0, true), Some(sid));
        // Locking screen immediately disqualifies direct scanout.
        c.locked = true;
        assert_eq!(c.direct_scanout_candidate(0, true), None);
    }

    #[test]
    fn lazy_clipboard_is_focus_gated_multi_mime_and_clears_on_surface_exit() {
        use crate::{CompositorCore, OutputGeometry, SurfaceError, SurfaceRole};
        use alloc::string::String;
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
        c.startup = false;
        let w1 = c.create_surface("src", "src", SurfaceRole::Normal, 640, 480).unwrap();
        let w2 = c.create_surface("dst", "dst", SurfaceRole::Normal, 640, 480).unwrap();
        // w2 is focused now; w1 cannot offer lazily.
        assert_eq!(c.clipboard_offer_lazy(w1, vec![String::from("text/html")]), Err(SurfaceError::Denied));
        // Focus w1 and offer multi-MIME lazily.
        c.focus_window(w1);
        c.clipboard_offer_lazy(w1, vec![String::from("text/html"), String::from("image/png")]).unwrap();
        assert_eq!(c.clipboard_lazy_owner(), Some(w1));
        c.focus_window(w2);
        assert_eq!(c.clipboard_types(w2).unwrap(), &["text/html", "image/png"]);
        assert_eq!(c.clipboard_has_mime(w2, "image/png"), Ok(true));
        assert_eq!(c.clipboard_has_mime(w2, "application/pdf"), Ok(false));
        // Removing the lazy source clears the offer immediately.
        assert!(c.remove_surface(w1));
        assert_eq!(c.clipboard_lazy_owner(), None);
        assert!(c.clipboard_types(w2).unwrap().is_empty());
    }
}
