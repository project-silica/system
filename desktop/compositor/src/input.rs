use alloc::vec::Vec;
use silica_protocols::ui::surface::Tile;
use silica_ui::gamma::Rect;

use crate::layout::ResizeEdge;
use crate::window::WindowState;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Grab {
    #[default]
    None,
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
    Resize {
        window_id: u32,
        edge: ResizeEdge,
        start_px: i32,
        start_py: i32,
        orig_rect: Rect,
    },
    Popup {
        stack: Vec<u32>,
        pressed_target: Option<(u32, u8)>,
    },
    Implicit {
        window_id: u32,
        buttons: u8,
    },
}

impl Grab {
    #[inline]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn target_window(&self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::Move { window_id, .. } | Self::Resize { window_id, .. } | Self::Implicit { window_id, .. } => Some(*window_id),
            Self::Popup { stack, .. } => stack.last().copied(),
        }
    }

    pub fn involves(&self, window_id: u32) -> bool {
        match self {
            Self::None => false,
            Self::Move { window_id: id, .. } | Self::Resize { window_id: id, .. } | Self::Implicit { window_id: id, .. } => {
                *id == window_id
            }
            Self::Popup { stack, .. } => stack.contains(&window_id),
        }
    }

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

    pub fn popup_top(&self) -> Option<u32> {
        match self {
            Self::Popup { stack, .. } => stack.last().copied(),
            _ => None,
        }
    }

    pub fn is_popup(&self) -> bool {
        matches!(self, Self::Popup { .. })
    }

    pub fn clear(&mut self) {
        *self = Self::None;
    }
}

pub fn is_drag_region(win: &WindowState, lx: i32, ly: i32, default_header_h: i32) -> bool {
    if win.has_declared_regions() {
        return win.in_client_drag(lx, ly);
    }
    lx >= 0 && lx < (win.drawn_rect().w as i32) && ly >= 0 && ly < default_header_h
}
