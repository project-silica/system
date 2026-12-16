//! Unified pointer/keyboard grab state machine (`Grab`) and input hit-testing helpers.

use alloc::vec::Vec;
use silica_protocols::ui::surface::Tile;
use silica_ui::gamma::Rect;

use crate::layout::ResizeEdge;
use crate::window::WindowState;

/// Single mutually-exclusive active input grab owned by the compositor.
///
/// Replaces overlapping `Option<DragState>`, `Option<ResizeState>`, and
/// `Option<captured_surface>` fields so only one grab can exist at any instant
/// and removing/unmapping a window can never leave a dangling grab target.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Grab {
    #[default]
    None,
    /// Interactive window move drag (with hysteresis, drag-to-unsnap, and edge-snap preview).
    Move {
        window_id: u32,
        offset_x: i32,
        offset_y: i32,
        start_px: i32,
        start_py: i32,
        started_tiled: bool,
        moved: bool,
        snap_preview: Option<Tile>,
    },
    /// Interactive 8-edge/corner floating window resize.
    Resize { window_id: u32, edge: ResizeEdge, start_px: i32, start_py: i32, orig_rect: Rect },
    /// Explicit popup grab stack (topmost popup owns keyboard focus; outside click or Escape dismisses).
    /// `pressed_target` tracks `(popup_id, held_button_mask)` so button releases in nested popups
    /// always route back to the popup that received the press.
    Popup { stack: Vec<u32>, pressed_target: Option<(u32, u8)> },
    /// Implicit pointer button capture on a client surface while one or more buttons are held.
    Implicit { window_id: u32, buttons: u8 },
}

impl Grab {
    /// Whether no grab is currently active.
    #[inline]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// The primary window currently named by this grab, if any.
    pub fn target_window(&self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::Move { window_id, .. } | Self::Resize { window_id, .. } | Self::Implicit { window_id, .. } => Some(*window_id),
            Self::Popup { stack, .. } => stack.last().copied(),
        }
    }

    /// Whether this grab references `window_id` anywhere (including popup stacks).
    pub fn involves(&self, window_id: u32) -> bool {
        match self {
            Self::None => false,
            Self::Move { window_id: id, .. } | Self::Resize { window_id: id, .. } | Self::Implicit { window_id: id, .. } => {
                *id == window_id
            }
            Self::Popup { stack, .. } => stack.contains(&window_id),
        }
    }

    /// Push a newly mapped popup onto the popup grab stack (cancelling any Move/Resize/Implicit grab).
    pub fn push_popup(&mut self, popup_id: u32) {
        match self {
            Self::Popup { stack, .. } => {
                if !stack.contains(&popup_id) {
                    stack.push(popup_id);
                }
            }
            _ => {
                let mut stack = Vec::with_capacity(4);
                stack.push(popup_id);
                *self = Self::Popup { stack, pressed_target: None };
            }
        }
    }

    /// Remove `window_id` from whatever grab is active; drops to [`Grab::None`] if empty.
    pub fn clear_for_window(&mut self, window_id: u32) {
        match self {
            Self::None => {}
            Self::Move { window_id: id, .. } | Self::Resize { window_id: id, .. } | Self::Implicit { window_id: id, .. } => {
                if *id == window_id {
                    *self = Self::None;
                }
            }
            Self::Popup { stack, pressed_target } => {
                stack.retain(|&id| id != window_id);
                if pressed_target.is_some_and(|(pid, _)| pid == window_id) {
                    *pressed_target = None;
                }
                if stack.is_empty() {
                    *self = Self::None;
                }
            }
        }
    }

    /// Topmost popup id if a popup grab is active.
    pub fn popup_top(&self) -> Option<u32> {
        match self {
            Self::Popup { stack, .. } => stack.last().copied(),
            _ => None,
        }
    }

    /// Whether a popup stack grab is active.
    pub fn is_popup(&self) -> bool {
        matches!(self, Self::Popup { .. })
    }

    /// Clear any active grab unconditionally.
    pub fn clear(&mut self) {
        *self = Self::None;
    }
}

/// Hit-test whether surface-local `(lx, ly)` lies in a draggable region of `win`.
///
/// When the client has declared `set_regions`, `controls` always win (compositor
/// delivers the click to the client) and `drag` defines draggable areas. When the
/// client has not yet declared regions, falls back to the top `default_header_h` px
/// strip.
pub fn is_drag_region(win: &WindowState, lx: i32, ly: i32, default_header_h: i32) -> bool {
    if win.has_declared_regions() {
        return win.in_client_drag(lx, ly);
    }
    lx >= 0 && lx < (win.drawn_rect().w as i32) && ly >= 0 && ly < default_header_h
}
