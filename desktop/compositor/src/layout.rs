//! Display outputs, bounded damage tracking, centered window placement with collision
//! cascade and per-app geometry memory, exclusive zones for shell panels, and resize edges.

use alloc::vec::Vec;
use silica_protocols::ui::compositor::Anchor;
use silica_protocols::ui::surface::Cursor;
use silica_ui::gamma::Rect;

use crate::window::{PanelConfig, WindowState};

/// Maximum disjoint damage rectangles tracked per output before coalescing to bounding union.
pub const MAX_DAMAGE_RECTS: usize = 32;
const DAMAGE_COLLAPSE_THRESHOLD: usize = 8;

/// Cascade offset applied only when a newly centered window collides with an existing window origin.
pub const CASCADE_STEP_PX: i32 = 28;

#[inline]
const fn rects_touch_or_overlap(a: Rect, b: Rect) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a.x <= b.right() && b.x <= a.right() && a.y <= b.bottom() && b.y <= a.bottom()
}

/// Bounded per-output damage tracker. Clamps every damage rect to output bounds, ignores empty
/// rects, merges overlapping/adjacent rects, and collapses to bounding union once more than
/// 8 disjoint rects accumulate so untrusted clients can never cause unbounded work or memory growth.
#[derive(Clone, Debug, Default)]
pub struct DamageTracker {
    bounds: Rect,
    rects: Vec<Rect>,
}

impl DamageTracker {
    pub fn new(width: u32, height: u32) -> Self {
        Self { bounds: Rect::new(0, 0, width, height), rects: Vec::with_capacity(8) }
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        self.bounds = Rect::new(0, 0, width, height);
        self.mark_full();
    }

    /// Output clamping bounds.
    #[inline]
    pub const fn bounds(&self) -> Rect {
        self.bounds
    }

    pub fn mark_full(&mut self) {
        self.rects.clear();
        if !self.bounds.is_empty() {
            self.rects.push(self.bounds);
        }
    }

    pub fn add(&mut self, rect: Rect) {
        let clipped = rect.intersect(self.bounds);
        if clipped.is_empty() {
            return;
        }
        if clipped == self.bounds {
            self.mark_full();
            return;
        }
        let mut merged = clipped;
        let mut changed = true;
        while changed {
            changed = false;
            let mut i = 0;
            while i < self.rects.len() {
                if rects_touch_or_overlap(self.rects[i], merged) {
                    merged = merged.union(self.rects[i]);
                    self.rects.swap_remove(i);
                    changed = true;
                } else {
                    i += 1;
                }
            }
        }
        self.rects.push(merged);
        if self.rects.len() > DAMAGE_COLLAPSE_THRESHOLD || self.rects.len() >= MAX_DAMAGE_RECTS {
            let u = self.union_rect();
            self.rects.clear();
            if !u.is_empty() {
                self.rects.push(u);
            }
        }
    }

    #[inline]
    pub fn is_dirty(&self) -> bool {
        !self.rects.is_empty()
    }

    #[inline]
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    pub fn union_rect(&self) -> Rect {
        let mut u = Rect::EMPTY;
        for &r in &self.rects {
            u = u.union(r);
        }
        u
    }

    pub fn take_union(&mut self) -> Option<Rect> {
        if self.rects.is_empty() {
            return None;
        }
        let u = self.union_rect();
        self.rects.clear();
        (!u.is_empty()).then_some(u)
    }

    pub fn take_rects(&mut self) -> Vec<Rect> {
        core::mem::take(&mut self.rects)
    }

    pub fn clear(&mut self) {
        self.rects.clear();
    }
}

/// Geometry of one physical display output in the compositor's unified desktop coordinate space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputGeometry {
    pub id: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
    pub primary: bool,
    /// Display scale factor in percent (`100` = 1x, `150` = 1.5x, `200` = 2x).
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
    #[inline]
    pub const fn rect(self) -> Rect {
        Rect::new(self.x, self.y, self.width, self.height)
    }

    /// Bounding rectangle in virtual desktop coordinates.
    #[inline]
    pub const fn desktop_rect(self) -> Rect {
        self.rect()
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
    pub const fn cursor(self) -> Cursor {
        match self {
            Self::N | Self::S => Cursor::ResizeNs,
            Self::E | Self::W => Cursor::ResizeEw,
            Self::NW | Self::SE => Cursor::ResizeNwse,
            Self::NE | Self::SW => Cursor::ResizeNesw,
        }
    }
}

/// Compute the usable work area on `out`, shrinking by every anchored `Panel`'s exclusive zone
/// (and legacy bottom dock reserve when no bottom `Panel` is registered).
pub fn work_area_with_panels(out: OutputGeometry, panels: &[PanelConfig], legacy_bottom_reserve: u32) -> Rect {
    let mut left = out.x;
    let mut top = out.y;
    let mut right = out.x.saturating_add(out.width as i32);
    let mut bottom = out.y.saturating_add(out.height as i32);
    let mut has_bottom_panel = false;

    for p in panels {
        let z = p.exclusive_zone as i32;
        match p.anchor {
            Anchor::Top => top = top.saturating_add(z),
            Anchor::Bottom => {
                bottom = bottom.saturating_sub(z);
                has_bottom_panel = true;
            }
            Anchor::Left => left = left.saturating_add(z),
            Anchor::Right => right = right.saturating_sub(z),
            _ => {}
        }
    }
    if out.primary && !has_bottom_panel && legacy_bottom_reserve > 0 {
        bottom = bottom.saturating_sub(legacy_bottom_reserve as i32);
    }

    let w = (right - left).max(1) as u32;
    let h = (bottom - top).max(1) as u32;
    Rect::new(left, top, w, h)
}

/// Compute anchored screen rectangle for a [`PanelConfig`] of requested `(width, height)` on `out`.
pub fn panel_rect_on_output(out: OutputGeometry, cfg: PanelConfig, width: u32, height: u32) -> Rect {
    let w = width.clamp(1, out.width.max(1));
    let h = height.clamp(1, out.height.max(1));
    match cfg.anchor {
        Anchor::Top => Rect::new(out.x + ((out.width - w) / 2) as i32, out.y, w, h),
        Anchor::Bottom => Rect::new(out.x + ((out.width - w) / 2) as i32, out.y + (out.height - h) as i32, w, h),
        Anchor::Left => Rect::new(out.x, out.y + ((out.height - h) / 2) as i32, w, h),
        Anchor::Right => Rect::new(out.x + (out.width - w) as i32, out.y + ((out.height - h) / 2) as i32, w, h),
        _ => Rect::new(out.x + ((out.width - w) / 2) as i32, out.y + ((out.height - h) / 2) as i32, w, h),
    }
}

/// Compute popup screen rectangle anchored at `(anchor_x, anchor_y)` in `parent` local coordinates,
/// clamped strictly inside `out`.
pub fn popup_rect_on_output(out: OutputGeometry, parent: Rect, anchor_x: i32, anchor_y: i32, width: u32, height: u32) -> Rect {
    let w = width.clamp(1, out.width.max(1));
    let h = height.clamp(1, out.height.max(1));
    let mut x = parent.x.saturating_add(anchor_x);
    let mut y = parent.y.saturating_add(anchor_y);
    let max_x = out.x.saturating_add((out.width.saturating_sub(w)) as i32);
    let max_y = out.y.saturating_add((out.height.saturating_sub(h)) as i32);
    x = x.clamp(out.x, max_x.max(out.x));
    y = y.clamp(out.y, max_y.max(out.y));
    Rect::new(x, y, w, h)
}

/// Compute popup screen rectangle anchored to `(anchor_x, anchor_y, anchor_w, anchor_h)` in `parent`
/// local coordinates with automatic screen-edge flip before clamping strictly inside `out`.
///
/// Places the popup below the anchor rect `(anchor_x, anchor_y + anchor_h)` by default. When that
/// overflows the bottom edge of `out` and more room exists above the anchor, flips above
/// `(anchor_y - height)`. Similarly, when overflowing the right edge with more room to the left,
/// flips left-aligned to the anchor's right edge before clamping inside `out`.
#[allow(clippy::too_many_arguments)]
pub fn popup_rect_on_output_v2(
    out: OutputGeometry,
    parent: Rect,
    anchor_x: i32,
    anchor_y: i32,
    anchor_w: u32,
    anchor_h: u32,
    width: u32,
    height: u32,
) -> Rect {
    let w = width.clamp(1, out.width.max(1));
    let h = height.clamp(1, out.height.max(1));
    let ax = parent.x.saturating_add(anchor_x);
    let ay = parent.y.saturating_add(anchor_y);
    let ar = ax.saturating_add(anchor_w as i32);
    let ab = ay.saturating_add(anchor_h as i32);
    let out_right = out.x.saturating_add(out.width as i32);
    let out_bottom = out.y.saturating_add(out.height as i32);

    let mut y = ab;
    if y.saturating_add(h as i32) > out_bottom {
        let flipped_y = ay.saturating_sub(h as i32);
        let space_below = out_bottom.saturating_sub(ab);
        let space_above = ay.saturating_sub(out.y);
        if flipped_y >= out.y || space_above > space_below {
            y = flipped_y;
        }
    }

    let mut x = ax;
    if x.saturating_add(w as i32) > out_right {
        let anchor_ref = if anchor_w > 0 { ar } else { ax };
        let flipped_x = anchor_ref.saturating_sub(w as i32);
        let space_right = out_right.saturating_sub(ax);
        let space_left = anchor_ref.saturating_sub(out.x);
        if flipped_x >= out.x || space_left > space_right {
            x = flipped_x;
        }
    }

    let max_x = out.x.saturating_add((out.width.saturating_sub(w)) as i32);
    let max_y = out.y.saturating_add((out.height.saturating_sub(h)) as i32);
    x = x.clamp(out.x, max_x.max(out.x));
    y = y.clamp(out.y, max_y.max(out.y));
    Rect::new(x, y, w, h)
}

/// Center a new normal/dialog window on `work` (or restore `remembered` geometry if provided),
/// cascading by `(CASCADE_STEP_PX, CASCADE_STEP_PX)` only when another visible window already
/// shares that exact origin.
pub fn place_centered_with_cascade(
    work: Rect,
    existing: &[WindowState],
    req_w: u32,
    req_h: u32,
    min_w: u32,
    min_h: u32,
    remembered: Option<Rect>,
) -> Rect {
    let base = if let Some(rem) = remembered {
        let w = rem.w.clamp(min_w.min(work.w.max(1)), work.w.max(1));
        let h = rem.h.clamp(min_h.min(work.h.max(1)), work.h.max(1));
        let max_x = work.x + work.w.saturating_sub(w) as i32;
        let max_y = work.y + work.h.saturating_sub(h) as i32;
        Rect::new(rem.x.clamp(work.x, max_x.max(work.x)), rem.y.clamp(work.y, max_y.max(work.y)), w, h)
    } else {
        let w = req_w.clamp(min_w.min(work.w.max(1)), work.w.max(1));
        let h = req_h.clamp(min_h.min(work.h.max(1)), work.h.max(1));
        let x = work.x + ((work.w.saturating_sub(w)) / 2) as i32;
        let y = work.y + ((work.h.saturating_sub(h)) / 2) as i32;
        Rect::new(x, y, w, h)
    };

    let mut pos = base;
    for _ in 0..16 {
        let collides = existing.iter().any(|w| !w.phase.is_dead() && (w.rect.x - pos.x).abs() < 12 && (w.rect.y - pos.y).abs() < 12);
        if !collides {
            break;
        }
        let max_x = work.x + work.w.saturating_sub(pos.w) as i32;
        let max_y = work.y + work.h.saturating_sub(pos.h) as i32;
        let nx = pos.x + CASCADE_STEP_PX;
        let ny = pos.y + CASCADE_STEP_PX;
        if nx <= max_x && ny <= max_y {
            pos.x = nx;
            pos.y = ny;
        } else {
            pos.x = work.x + (CASCADE_STEP_PX / 2);
            pos.y = work.y + (CASCADE_STEP_PX / 2);
            break;
        }
    }
    pos
}
