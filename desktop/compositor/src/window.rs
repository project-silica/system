//! Unified window record, explicit lifecycle state machine, client-declared regions,
//! panel/popup role descriptors, and persistent kernel-attested [`AppIdentities`].

use alloc::string::String;
use alloc::vec::Vec;
use silica_protocols::ui::MAX_SURFACE_DIM;
use silica_protocols::ui::compositor::{Anchor, SurfaceRole};
use silica_protocols::ui::events::{CONFIGURE_CLOSED, SurfaceState, configure_flags};
use silica_protocols::ui::surface::{Cursor, MaterialKind as WireMaterialKind, Tile};
use silica_ui::a11y::A11yNode;
use silica_ui::gamma::Rect;
use silica_ui::tokens::MaterialKind;

/// How many recent configure serials a window remembers for `ack_configure`.
pub const CONFIGURE_HISTORY: usize = 8;

/// Maximum client-declared regions accepted per category (`drag`, `controls`, `material`).
pub const MAX_CLIENT_REGIONS: usize = 16;

/// Explicit lifecycle phase of a compositor [`WindowState`].
///
/// Every lifecycle mutation passes through [`WindowState::transition`], enforcing valid
/// state transitions:
/// - `Created` -> `Configured(serial)` -> `Mapped` <-> `Unmapped` -> `Dead`
/// - Any live phase -> `Dead` on client death (`cap_notice` / fault).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowPhase {
    /// Newly created; initial configure has not yet been published.
    Created,
    /// Configured with `serial`; waiting for client `ack_configure` + `attach` + `present`.
    Configured(u64),
    /// Buffer attached matching acked size and presented; eligible for compositing & input.
    Mapped,
    /// Temporarily hidden (e.g. minimized or locked behind login screen); retains its buffers.
    Unmapped,
    /// Terminal state after `cap_notice` / explicit close removal.
    Dead,
}

impl WindowPhase {
    #[inline]
    pub const fn is_mapped(self) -> bool {
        matches!(self, Self::Mapped)
    }

    #[inline]
    pub const fn is_dead(self) -> bool {
        matches!(self, Self::Dead)
    }
}

/// Convert wire `silica.ui.Surface::MaterialKind` to `silica_ui::tokens::MaterialKind`.
#[inline]
pub const fn wire_to_material_kind(kind: WireMaterialKind) -> MaterialKind {
    match kind {
        WireMaterialKind::WindowSidebar => MaterialKind::WindowSidebar,
        WireMaterialKind::Toolbar => MaterialKind::Toolbar,
        WireMaterialKind::Panel => MaterialKind::Panel,
        WireMaterialKind::Popover => MaterialKind::Popover,
        WireMaterialKind::Dock => MaterialKind::Dock,
        WireMaterialKind::Hud => MaterialKind::Hud,
        _ => MaterialKind::Toolbar,
    }
}

/// One client-declared glass material region in surface-local logical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaterialRegionSpec {
    pub rect: Rect,
    pub radius: u32,
    pub kind: MaterialKind,
}

/// Single geometry source declared by the client via `Surface::set_regions`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowRegions {
    /// Surface-local drag regions (primary-button drag moves the window unless inside `controls`).
    pub drag: Vec<Rect>,
    /// Surface-local client-owned header controls (compositor routes clicks directly to client).
    pub controls: Vec<Rect>,
    /// Surface-local glass material regions rendered by the compositor material service.
    pub material: Vec<MaterialRegionSpec>,
}

/// Configuration for a shell-only anchored [`SurfaceRole::Panel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanelConfig {
    pub anchor: Anchor,
    pub exclusive_zone: u32,
}

/// Scale a logical pixel measurement by a HiDPI percentage (`100` = 1x, `150` = 1.5x, `200` = 2x).
#[inline]
pub const fn scale_px(px: u32, scale_pct: u32) -> u32 {
    let s = if scale_pct < 100 {
        100
    } else if scale_pct > 400 {
        400
    } else {
        scale_pct
    };
    (px * s + 50) / 100
}

/// Configuration for a parent-anchored [`SurfaceRole::Popup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PopupConfig {
    pub parent_id: u32,
    pub anchor_x: i32,
    pub anchor_y: i32,
    pub anchor_w: u32,
    pub anchor_h: u32,
    /// Whether this popup grabs pointer/keyboard input (dismissed on outside click or Escape).
    pub grab: bool,
    /// Whether mapping this popup steals keyboard focus from its parent.
    pub activate: bool,
}

/// Client-supplied custom RGBA8888 cursor image (`Surface::set_custom_cursor @22`, max 64x64).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomCursor {
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    /// Tightly packed RGBA8888 pixel bytes (`width * height * 4`).
    pub rgba: Vec<u8>,
}

/// Latest IME composition/commit payload queued for `Surface::ime_read @26`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImePayload {
    /// `0` none, `1` preedit, `2` commit, `3` cancel, `4` delete_surrounding.
    pub kind: u32,
    pub text: String,
    pub cursor_start: u32,
    pub cursor_end: u32,
    pub delete_before: u32,
    pub delete_after: u32,
}

/// Why [`AppIdentities::grant`] named no application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// Not an application identifier ([`silica_protocols::ui::valid_app_id`]).
    BadAppId,
    /// A new identity would not fit the kept page.
    Full,
}

/// The applications `silica.ui.Compositor::app_grant` has named, by index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppIdentities {
    ids: Vec<String>,
    page_bytes: usize,
}

impl AppIdentities {
    const MAGIC: &'static [u8] = b"AID1";
    const HEADER: usize = Self::MAGIC.len() + core::mem::size_of::<u16>();

    pub fn empty(page_bytes: usize) -> Self {
        Self { ids: Vec::new(), page_bytes }
    }

    pub fn min_capacity(page_bytes: usize) -> usize {
        page_bytes.saturating_sub(Self::HEADER) / (1 + silica_protocols::ui::MAX_APP_ID_LEN)
    }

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

    pub fn name(&self, i: usize) -> Option<&str> {
        self.ids.get(i).map(String::as_str)
    }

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

/// A window's latest level-triggered state as configured by the compositor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Configure {
    pub serial: u64,
    pub width: u32,
    pub height: u32,
    pub scale_pct: u32,
    pub focused: bool,
    pub dark_theme: bool,
    pub accent: u8,
    pub keymap: silica_ui::keymap::KeymapId,
    pub tile: Tile,
    pub closed: bool,
}

impl Configure {
    /// Convert to the wire seqlock [`SurfaceState`] written in place in the event ring page.
    pub const fn to_surface_state(self) -> SurfaceState {
        let mut flags = configure_flags(self.focused, self.dark_theme, self.tile.raw());
        if self.closed {
            flags |= CONFIGURE_CLOSED;
        }
        SurfaceState {
            width: self.width,
            height: self.height,
            flags,
            serial: self.serial,
            scale_pct: if self.scale_pct > u16::MAX as u32 { u16::MAX } else { self.scale_pct as u16 },
            accent: self.accent,
            keymap: self.keymap.index(),
        }
    }
}

/// Client IME text-input anchor and surrounding context (`Surface::set_text_input @21`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextInputState {
    pub enabled: bool,
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub cursor_h: u32,
    pub surrounding: String,
}

/// Single authoritative compositor record for one client surface.
#[derive(Clone, Debug)]
pub struct WindowState {
    pub id: u32,
    pub phase: WindowPhase,
    pub title: String,
    pub app_id: String,
    pub role: SurfaceRole,
    pub panel: Option<PanelConfig>,
    pub popup: Option<PopupConfig>,
    pub tile: Tile,
    pub restore_tile: Tile,
    pub rect: Rect,
    /// Desktop origin where the currently attached pixel buffer is drawn.
    /// Moves immediately on same-size drags, and atomically on `attach_surface`
    /// after a resize/maximize/tile so a window never jumps to a new corner
    /// before its resized buffer is attached.
    pub drawn_pos: (i32, i32),
    pub restore_rect: Rect,
    /// Attached buffer dimensions (`0, 0` before `attach`).
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    /// Client-declared drag, control, and glass material regions (`Surface::set_regions`).
    pub regions: WindowRegions,
    /// Legacy alias mirrored from `regions.material` rects for callers inspecting glass rects.
    pub glass_regions: Vec<Rect>,
    /// Pushed accessibility tree nodes from `Surface::set_a11y_tree` (zero blocking client pulls).
    pub a11y_nodes: Vec<A11yNode>,
    pub a11y_generation: u64,
    pub requested_cursor: Cursor,
    /// Custom RGBA8888 cursor image set via `Surface::set_custom_cursor @22` (used when `requested_cursor == Cursor::Custom`).
    pub custom_cursor: Option<CustomCursor>,
    pub focused: bool,
    pub visible: bool,
    pub configure_serial: u64,
    pub acked_configure_serial: u64,
    configured: [(u64, u32, u32); CONFIGURE_HISTORY],
    /// Size of the configure last acknowledged: the one `attach` must use.
    pub acked_size: Option<(u32, u32)>,
    /// Smallest size the client lays out in (`create_window` min; `0` none).
    pub min_size: (u32, u32),
    /// Serial the frame shown was drawn for (`present`; `0` before the first).
    pub drawn_for: u64,
    /// Whether the frame last presented has been composited onto its output.
    pub composited: bool,
    /// Whether a `present` requested a `frame_done` delivery (delivered even if occluded/minimized).
    pub pending_frame_done: bool,
    pub scale_pct: u32,
    pub pending_close: bool,
    /// IME text-input cursor anchor and surrounding context (`Surface::set_text_input`).
    pub text_input: TextInputState,
    /// Latest IME preedit/commit payload readable via `Surface::ime_read @26`.
    pub ime_payload: ImePayload,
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
    /// Construct a new window in [`WindowPhase::Created`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u32,
        title: String,
        app_id: String,
        role: SurfaceRole,
        tile: Tile,
        rect: Rect,
        min_size: (u32, u32),
        scale_pct: u32,
        panel: Option<PanelConfig>,
        popup: Option<PopupConfig>,
    ) -> Self {
        Self {
            id,
            phase: WindowPhase::Created,
            title,
            app_id,
            role,
            panel,
            popup,
            tile,
            restore_tile: tile,
            rect,
            drawn_pos: (rect.x, rect.y),
            restore_rect: rect,
            width: 0,
            height: 0,
            stride: 0,
            regions: WindowRegions::default(),
            glass_regions: Vec::new(),
            a11y_nodes: Vec::new(),
            a11y_generation: 0,
            requested_cursor: Cursor::Default,
            custom_cursor: None,
            focused: false,
            visible: false,
            configure_serial: 0,
            acked_configure_serial: 0,
            configured: [(0, 0, 0); CONFIGURE_HISTORY],
            acked_size: None,
            min_size,
            drawn_for: 0,
            composited: false,
            pending_frame_done: false,
            scale_pct: scale_pct.max(100),
            pending_close: false,
            text_input: TextInputState::default(),
            ime_payload: ImePayload::default(),
        }
    }

    /// Execute an explicit lifecycle transition. Returns `false` if the transition is illegal
    /// (e.g., transitioning out of [`WindowPhase::Dead`]).
    pub fn transition(&mut self, next: WindowPhase) -> bool {
        if self.phase == WindowPhase::Dead {
            return false;
        }
        let valid = matches!(
            (self.phase, next),
            (_, WindowPhase::Dead)
                | (WindowPhase::Created, WindowPhase::Configured(_))
                | (WindowPhase::Configured(_), WindowPhase::Configured(_) | WindowPhase::Mapped | WindowPhase::Unmapped)
                | (WindowPhase::Mapped, WindowPhase::Mapped | WindowPhase::Unmapped | WindowPhase::Configured(_))
                | (WindowPhase::Unmapped, WindowPhase::Unmapped | WindowPhase::Mapped | WindowPhase::Configured(_))
        );
        if !valid {
            return false;
        }
        self.phase = next;
        match next {
            WindowPhase::Mapped => self.visible = true,
            WindowPhase::Unmapped => {
                // Keep `self.visible` intact if already shown so Dock running indicators stay live;
                // compositing & input check `phase.is_mapped()` / `tile != Tile::Minimized`.
                self.focused = false;
            }
            WindowPhase::Created | WindowPhase::Configured(_) | WindowPhase::Dead => {
                self.visible = false;
                if matches!(next, WindowPhase::Dead) {
                    self.focused = false;
                }
            }
        }
        true
    }

    /// The size the compositor configures this window to: its layout rect,
    /// bounded by what a surface may lend.
    pub fn configured_size(&self) -> (u32, u32) {
        (self.rect.w.clamp(1, MAX_SURFACE_DIM), self.rect.h.clamp(1, MAX_SURFACE_DIM))
    }

    /// The desktop rectangle the attached buffer currently draws: what is shown,
    /// and the only part that takes input.
    pub fn drawn_rect(&self) -> Rect {
        if self.width > 0 && self.height > 0 { Rect::new(self.drawn_pos.0, self.drawn_pos.1, self.width, self.height) } else { self.rect }
    }

    /// Start a new configure for the current layout: the next serial, with
    /// its size remembered for `ack_configure`.
    pub(crate) fn reconfigure(&mut self) {
        self.configure_serial = self.configure_serial.saturating_add(1).min(u64::from(u32::MAX));
        self.record_configure();
        if matches!(self.phase, WindowPhase::Created | WindowPhase::Configured(_)) {
            let _ = self.transition(WindowPhase::Configured(self.configure_serial));
        }
    }

    /// Remember the size of the configure with the current serial.
    pub(crate) fn record_configure(&mut self) {
        let (w, h) = self.configured_size();
        self.configured[(self.configure_serial % CONFIGURE_HISTORY as u64) as usize] = (self.configure_serial, w, h);
    }

    /// The size configure `serial` carried, while it is still remembered.
    pub fn configured_size_of(&self, serial: u64) -> Option<(u32, u32)> {
        let (s, w, h) = self.configured[(serial % CONFIGURE_HISTORY as u64) as usize];
        (s == serial && serial != 0).then_some((w, h))
    }

    /// Smallest floating size within `work`: the client's minimum, never
    /// below the compositor's, never beyond the work area.
    pub fn min_floating_size(&self, work: Rect, floor_w: u32, floor_h: u32) -> (u32, u32) {
        (self.min_size.0.max(floor_w).min(work.w.max(1)), self.min_size.1.max(floor_h).min(work.h.max(1)))
    }

    /// Compute top-header drag and 4 button rectangles matching `silica_ui::chrome::draw_window_header_v2`,
    /// scaled logically by `self.scale_pct` for HiDPI outputs.
    pub fn chrome_rects(&self) -> WindowChromeRects {
        let drawn = self.drawn_rect();
        let (vis_w, vis_h) = (drawn.w, drawn.h);
        let scale = self.scale_pct.clamp(100, 400);
        let header_h = scale_px(silica_ui::chrome::WINDOW_HEADER_H, scale).min(vis_h);
        let header = Rect::new(drawn.x, drawn.y, vis_w, header_h);
        let ctrl_size: u32 = scale_px(24, scale);
        let ctrl_gap: i32 = scale_px(4, scale) as i32;
        let edge_pad: i32 = scale_px(10, scale) as i32;
        let ctrl_y = drawn.y + ((header_h as i32 - ctrl_size as i32) / 2);
        let close_x = header.right() - edge_pad - (ctrl_size as i32);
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

    /// Whether a client-declared `controls` rect contains surface-local point `(lx, ly)`.
    pub fn in_client_controls(&self, lx: i32, ly: i32) -> bool {
        self.regions.controls.iter().any(|r| r.contains(lx, ly))
    }

    /// Whether a client-declared `drag` rect contains surface-local point `(lx, ly)`
    /// (strictly excluding any overlapping `controls` rect).
    pub fn in_client_drag(&self, lx: i32, ly: i32) -> bool {
        if self.in_client_controls(lx, ly) {
            return false;
        }
        self.regions.drag.iter().any(|r| r.contains(lx, ly))
    }

    /// Whether this window has client-declared regions (`drag` or `controls`).
    pub fn has_declared_regions(&self) -> bool {
        !self.regions.drag.is_empty() || !self.regions.controls.is_empty()
    }

    /// This window's latest state, as published in the seqlock state slot.
    pub fn configure(&self, dark_theme: bool, accent: u8, keymap: silica_ui::keymap::KeymapId) -> Configure {
        let (width, height) = self.configured_size();
        Configure {
            serial: self.configure_serial,
            width,
            height,
            scale_pct: self.scale_pct,
            focused: self.focused,
            dark_theme,
            accent,
            keymap,
            tile: self.tile,
            closed: self.pending_close,
        }
    }

    /// Whether what is shown reflects this window's latest state: its last
    /// `present` was drawn for the latest configure and has been composited.
    pub fn is_settled(&self) -> bool {
        self.tile == Tile::Minimized || (self.drawn_for == self.configure_serial && self.composited)
    }

    /// Build a [`silica_protocols::ui::events::UiEvent::Configure`] record matching this window's latest state.
    pub fn configure_event(&self, dark_theme: bool) -> silica_protocols::ui::events::UiEvent {
        let (width, height) = self.configured_size();
        silica_protocols::ui::events::UiEvent::Configure {
            width,
            height,
            flags: configure_flags(self.focused, dark_theme, self.tile.raw()),
            serial: self.configure_serial as u32,
            scale_pct: self.scale_pct.clamp(100, 400) as u16,
        }
    }
}
