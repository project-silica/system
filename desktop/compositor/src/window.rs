use alloc::string::String;
use alloc::vec::Vec;
use silica_protocols::ui::MAX_SURFACE_DIM;
use silica_protocols::ui::compositor::{Anchor, SurfaceRole};
use silica_protocols::ui::events::{CONFIGURE_CLOSED, SurfaceState, configure_flags};
use silica_protocols::ui::surface::{Cursor, MaterialKind as WireMaterialKind, Tile};
use silica_ui::a11y::A11yNode;
use silica_ui::gamma::Rect;
use silica_ui::tokens::MaterialKind;

pub const CONFIGURE_HISTORY: usize = 8;

pub const MAX_CLIENT_REGIONS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowPhase {
    Created,
    Configured(u64),
    Mapped,
    Unmapped,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaterialRegionSpec {
    pub rect: Rect,
    pub radius: u32,
    pub kind: MaterialKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowRegions {
    pub drag: Vec<Rect>,
    pub controls: Vec<Rect>,
    pub material: Vec<MaterialRegionSpec>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanelConfig {
    pub anchor: Anchor,
    pub exclusive_zone: u32,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PopupConfig {
    pub parent_id: u32,
    pub anchor_x: i32,
    pub anchor_y: i32,
    pub anchor_w: u32,
    pub anchor_h: u32,
    pub grab: bool,
    pub activate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomCursor {
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    pub rgba: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImePayload {
    pub kind: u32,
    pub text: String,
    pub cursor_start: u32,
    pub cursor_end: u32,
    pub delete_before: u32,
    pub delete_after: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    BadAppId,
    Full,
}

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextInputState {
    pub enabled: bool,
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub cursor_h: u32,
    pub surrounding: String,
}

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
    pub drawn_pos: (i32, i32),
    pub restore_rect: Rect,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub regions: WindowRegions,
    pub glass_regions: Vec<Rect>,
    pub a11y_nodes: Vec<A11yNode>,
    pub a11y_generation: u64,
    pub requested_cursor: Cursor,
    pub custom_cursor: Option<CustomCursor>,
    pub focused: bool,
    pub visible: bool,
    pub configure_serial: u64,
    pub acked_configure_serial: u64,
    configured: [(u64, u32, u32); CONFIGURE_HISTORY],
    pub acked_size: Option<(u32, u32)>,
    pub min_size: (u32, u32),
    pub drawn_for: u64,
    pub composited: bool,
    pub pending_frame_done: bool,
    pub scale_pct: u32,
    pub pending_close: bool,
    pub text_input: TextInputState,
    pub ime_payload: ImePayload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowChromeRects {
    pub header: Rect,
    pub minimize: Rect,
    pub split: Rect,
    pub expand: Rect,
    pub close: Rect,
}

impl WindowState {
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

    pub fn configured_size(&self) -> (u32, u32) {
        (self.rect.w.clamp(1, MAX_SURFACE_DIM), self.rect.h.clamp(1, MAX_SURFACE_DIM))
    }

    pub fn drawn_rect(&self) -> Rect {
        if self.width > 0 && self.height > 0 { Rect::new(self.drawn_pos.0, self.drawn_pos.1, self.width, self.height) } else { self.rect }
    }

    pub(crate) fn reconfigure(&mut self) {
        self.configure_serial = self.configure_serial.saturating_add(1).min(u64::from(u32::MAX));
        self.record_configure();
        if matches!(self.phase, WindowPhase::Created | WindowPhase::Configured(_)) {
            let _ = self.transition(WindowPhase::Configured(self.configure_serial));
        }
    }

    pub(crate) fn record_configure(&mut self) {
        let (w, h) = self.configured_size();
        self.configured[(self.configure_serial % CONFIGURE_HISTORY as u64) as usize] = (self.configure_serial, w, h);
    }

    pub fn configured_size_of(&self, serial: u64) -> Option<(u32, u32)> {
        let (s, w, h) = self.configured[(serial % CONFIGURE_HISTORY as u64) as usize];
        (s == serial && serial != 0).then_some((w, h))
    }

    pub fn min_floating_size(&self, work: Rect, floor_w: u32, floor_h: u32) -> (u32, u32) {
        (self.min_size.0.max(floor_w).min(work.w.max(1)), self.min_size.1.max(floor_h).min(work.h.max(1)))
    }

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

    pub fn in_client_controls(&self, lx: i32, ly: i32) -> bool {
        self.regions.controls.iter().any(|r| r.contains(lx, ly))
    }

    pub fn in_client_drag(&self, lx: i32, ly: i32) -> bool {
        if self.in_client_controls(lx, ly) {
            return false;
        }
        self.regions.drag.iter().any(|r| r.contains(lx, ly))
    }

    pub fn has_declared_regions(&self) -> bool {
        !self.regions.drag.is_empty() || !self.regions.controls.is_empty()
    }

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

    pub fn is_settled(&self) -> bool {
        self.tile == Tile::Minimized || (self.drawn_for == self.configure_serial && self.composited)
    }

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
