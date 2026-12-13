//! Pure-state, zero-unsafe reusable desktop UI widgets with full pointer-capture,
//! hover, pressed, focused, disabled, and keyboard interaction semantics.
//!
//! Includes [`SliderState`], [`ScrollbarState`], [`TextInputState`], [`ButtonState`],
//! [`ToggleState`], and [`ContextMenuState`], along with their corresponding `draw_*`
//! renderers built over [`crate::draw`] and [`crate::font`].

use alloc::string::String;
use alloc::vec::Vec;

use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER};

use crate::blur::draw_glass_panel;
use crate::draw::{
    Icon, draw_icon, draw_line_aa, fill_circle, fill_rounded_rect, fill_rounded_rect_bordered, stroke_circle, stroke_rounded_rect,
};
use crate::font::{FontFamily, GlyphAtlas, Weight, char_index_at_x, draw_text, draw_text_truncated, measure_text, x_for_char_index};
use crate::gamma::{Canvas, Rect};
use crate::tokens::{Color, Theme};

/// Standard USB HID Keyboard/Keypad (Page 0x07) usage codes used by widgets.
pub mod key {
    pub const A: u16 = 0x04;
    pub const C: u16 = 0x06;
    pub const V: u16 = 0x19;
    pub const X: u16 = 0x1B;
    pub const ENTER: u16 = 0x28;
    pub const ESC: u16 = 0x29;
    pub const BACKSPACE: u16 = 0x2A;
    pub const TAB: u16 = 0x2B;
    pub const SPACE: u16 = 0x2C;
    pub const HOME: u16 = 0x4A;
    pub const PAGE_UP: u16 = 0x4B;
    pub const DELETE: u16 = 0x4C;
    pub const END: u16 = 0x4D;
    pub const PAGE_DOWN: u16 = 0x4E;
    pub const RIGHT: u16 = 0x4F;
    pub const LEFT: u16 = 0x50;
    pub const DOWN: u16 = 0x51;
    pub const UP: u16 = 0x52;
    pub const KP_ENTER: u16 = 0x58;
}

// ============================================================================
// 1. Slider
// ============================================================================

/// Outcome emitted by [`SliderState`] input handlers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliderEvent {
    None,
    Changed(u32),
    Committed(u32),
}

/// Interactive horizontal slider with exact track-end geometry and pointer capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SliderState {
    pub min: u32,
    pub max: u32,
    pub value: u32,
    pub hovered: bool,
    pub dragging: bool,
    pub enabled: bool,
}

impl Default for SliderState {
    fn default() -> Self {
        Self::new(0, 100, 0)
    }
}

impl SliderState {
    /// Horizontal inset from the bounding `rect` edges to the track start (`min`) and end (`max`).
    pub const TRACK_INSET: i32 = 8;

    /// Create an enabled slider with `value` clamped to `min..=max`.
    #[inline]
    pub const fn new(min: u32, max: u32, value: u32) -> Self {
        let hi = if max < min { min } else { max };
        let v = if value < min {
            min
        } else if value > hi {
            hi
        } else {
            value
        };
        Self { min, max: hi, value: v, hovered: false, dragging: false, enabled: true }
    }

    /// Enable or disable the slider; disabling releases any active hover/drag capture.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.hovered = false;
            self.dragging = false;
        }
    }

    /// Set the slider value clamped to `min..=max`.
    #[inline]
    pub fn set_value(&mut self, value: u32) {
        self.value = value.clamp(self.min, self.max);
    }

    /// Map an `x` coordinate onto `min..=max` using the exact inset track ends.
    pub fn value_for_x(&self, x: i32, rect: Rect) -> u32 {
        if self.max <= self.min || rect.is_empty() {
            return self.min;
        }
        let left = rect.x.saturating_add(Self::TRACK_INSET);
        let right = rect.right().saturating_sub(Self::TRACK_INSET);
        if right <= left {
            return self.min;
        }
        let span = (right - left) as u64;
        let dx = (x - left).clamp(0, right - left) as u64;
        let range = (self.max - self.min) as u64;
        self.min + ((dx * range + span / 2) / span) as u32
    }

    /// Compute the pixel `x` coordinate of the thumb center within `rect`.
    pub fn thumb_x(&self, rect: Rect) -> i32 {
        let left = rect.x.saturating_add(Self::TRACK_INSET);
        let right = rect.right().saturating_sub(Self::TRACK_INSET);
        if right <= left || self.max <= self.min {
            return left;
        }
        let span = (right - left) as u64;
        let range = (self.max - self.min) as u64;
        let val = (self.value.clamp(self.min, self.max) - self.min) as u64;
        left + ((val * span + range / 2) / range) as i32
    }

    /// Begin pointer drag capture if `(x, y)` hits `rect` and the slider is enabled.
    pub fn pointer_down(&mut self, x: i32, y: i32, rect: Rect) -> SliderEvent {
        if !self.enabled || !rect.contains(x, y) {
            return SliderEvent::None;
        }
        self.dragging = true;
        self.hovered = true;
        let v = self.value_for_x(x, rect);
        self.value = v;
        SliderEvent::Changed(v)
    }

    /// Update hover state and, while dragging, smoothly track pointer `x` even outside `rect`.
    pub fn pointer_move(&mut self, x: i32, y: i32, rect: Rect) -> SliderEvent {
        if !self.enabled {
            self.hovered = false;
            self.dragging = false;
            return SliderEvent::None;
        }
        self.hovered = rect.contains(x, y);
        if self.dragging {
            let v = self.value_for_x(x, rect);
            if v != self.value {
                self.value = v;
                return SliderEvent::Changed(v);
            }
        }
        SliderEvent::None
    }

    /// Release drag capture and emit [`SliderEvent::Committed`] if a drag was active.
    pub fn pointer_up(&mut self, x: i32, y: i32, rect: Rect) -> SliderEvent {
        self.hovered = self.enabled && rect.contains(x, y);
        if self.dragging {
            self.dragging = false;
            if self.enabled {
                let v = self.value_for_x(x, rect);
                self.value = v;
                return SliderEvent::Committed(v);
            }
        }
        SliderEvent::None
    }

    /// Clear hover highlight when the pointer exits the surface (preserves active drag).
    #[inline]
    pub fn pointer_leave(&mut self) {
        self.hovered = false;
    }

    /// Nudge value with scroll wheel (`dy > 0` increases, `dy < 0` decreases).
    pub fn wheel(&mut self, dy: i32) -> SliderEvent {
        if !self.enabled || dy == 0 || self.max <= self.min {
            return SliderEvent::None;
        }
        let step = ((self.max - self.min) / 20).max(1);
        let delta = step.saturating_mul(dy.unsigned_abs());
        let next = if dy > 0 { self.value.saturating_add(delta).min(self.max) } else { self.value.saturating_sub(delta).max(self.min) };
        if next != self.value {
            self.value = next;
            SliderEvent::Changed(next)
        } else {
            SliderEvent::None
        }
    }

    /// Nudge value with keyboard (`Left`/`Down`/`Right`/`Up`/`Home`/`End`/`PageUp`/`PageDown`).
    pub fn key(&mut self, usage: u16, step: u32) -> SliderEvent {
        if !self.enabled || self.max <= self.min {
            return SliderEvent::None;
        }
        let s = step.max(1);
        let next = match usage {
            key::LEFT | key::DOWN => self.value.saturating_sub(s).max(self.min),
            key::RIGHT | key::UP => self.value.saturating_add(s).min(self.max),
            key::PAGE_DOWN => self.value.saturating_sub(s.saturating_mul(5)).max(self.min),
            key::PAGE_UP => self.value.saturating_add(s.saturating_mul(5)).min(self.max),
            key::HOME => self.min,
            key::END => self.max,
            _ => return SliderEvent::None,
        };
        if next != self.value {
            self.value = next;
            SliderEvent::Changed(next)
        } else {
            SliderEvent::None
        }
    }
}

/// Draw a horizontal slider inside `rect` with exact `TRACK_INSET` track ends, thumb, and focus ring.
pub fn draw_slider(canvas: &mut Canvas<'_>, rect: Rect, state: &SliderState, th: &Theme, enabled: bool, focused: bool) {
    if rect.is_empty() {
        return;
    }
    let active_enabled = enabled && state.enabled;
    let track_x0 = rect.x.saturating_add(SliderState::TRACK_INSET);
    let track_x1 = rect.right().saturating_sub(SliderState::TRACK_INSET);
    if track_x1 <= track_x0 {
        return;
    }
    let track_w = (track_x1 - track_x0) as u32;
    let track_h: u32 = 6;
    let track_y = rect.y + ((rect.h as i32 - track_h as i32) / 2);
    let track_rect = Rect::new(track_x0, track_y, track_w, track_h);
    let cy = (rect.y as f32) + (rect.h as f32) * 0.5;

    // Unfilled rail
    let rail_col = if active_enabled { th.slider_track } else { th.disabled_fill };
    fill_rounded_rect(canvas, track_rect, 3.0, rail_col);

    // Filled progress segment
    let thumb_x = state.thumb_x(rect);
    let fill_w = (thumb_x - track_x0).clamp(0, track_w as i32) as u32;
    let accent = if !active_enabled {
        th.disabled_text
    } else if state.dragging {
        th.accent_pressed
    } else if state.hovered {
        th.accent_hover
    } else {
        th.accent_primary
    };
    if fill_w > 0 {
        fill_rounded_rect(canvas, Rect::new(track_x0, track_y, fill_w, track_h), 3.0, accent);
    }

    // Focus ring around thumb
    let thumb_r = if active_enabled && state.dragging {
        8.0
    } else if active_enabled && state.hovered {
        7.5
    } else {
        7.0
    };
    if focused && active_enabled {
        stroke_circle(canvas, thumb_x as f32, cy, thumb_r + 2.5, 2.0, th.focus_ring);
    }

    // Thumb knob
    let knob_fill = if active_enabled { th.surface_primary } else { th.disabled_fill };
    fill_circle(canvas, thumb_x as f32, cy, thumb_r, knob_fill);
    stroke_circle(canvas, thumb_x as f32, cy, thumb_r - 0.5, 2.0, accent);
}

// ============================================================================
// 2. Scrollbar
// ============================================================================

/// Outcome emitted by [`ScrollbarState`] input handlers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollbarEvent {
    None,
    Scrolled(u32),
}

/// Vertical scrollbar state with proportional thumb, grab-offset dragging, track paging, and auto-hide.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScrollbarState {
    pub content_len: u32,
    pub viewport_len: u32,
    pub offset: u32,
    pub hovered: bool,
    pub dragging: bool,
    pub grab_offset_px: i32,
}

impl ScrollbarState {
    /// Minimum vertical thumb length in pixels.
    pub const MIN_THUMB_PX: u32 = 28;

    /// Construct a new scrollbar state at `offset = 0`.
    #[inline]
    pub const fn new(content_len: u32, viewport_len: u32) -> Self {
        Self { content_len, viewport_len, offset: 0, hovered: false, dragging: false, grab_offset_px: 0 }
    }

    /// Maximum valid scroll offset (`0` when content fits inside viewport).
    #[inline]
    pub const fn max_offset(&self) -> u32 {
        self.content_len.saturating_sub(self.viewport_len)
    }

    /// Whether the scrollbar should be visible (`content_len > viewport_len`).
    #[inline]
    pub const fn is_visible(&self) -> bool {
        self.viewport_len > 0 && self.content_len > self.viewport_len
    }

    /// Update content/viewport lengths and clamp `offset` within bounds.
    pub fn set_metrics(&mut self, content_len: u32, viewport_len: u32) {
        self.content_len = content_len;
        self.viewport_len = viewport_len;
        self.offset = self.offset.min(self.max_offset());
        if !self.is_visible() {
            self.dragging = false;
            self.hovered = false;
        }
    }

    /// Set scroll offset clamped to `0..=max_offset()`.
    #[inline]
    pub fn set_offset(&mut self, offset: u32) {
        self.offset = offset.min(self.max_offset());
    }

    /// Compute the proportional thumb rectangle inside `track_rect` (or `Rect::EMPTY` when hidden).
    pub fn thumb_rect(&self, track_rect: Rect) -> Rect {
        if !self.is_visible() || track_rect.is_empty() {
            return Rect::EMPTY;
        }
        let track_h = track_rect.h;
        let prop_h = ((track_h as u64 * self.viewport_len as u64) / (self.content_len as u64)) as u32;
        let thumb_h = prop_h.max(Self::MIN_THUMB_PX).min(track_h);
        let travel = track_h.saturating_sub(thumb_h);
        let max_off = self.max_offset();
        let thumb_y = track_rect.y
            + if max_off == 0 || travel == 0 {
                0
            } else {
                (((self.offset.min(max_off) as u64) * (travel as u64) + (max_off as u64) / 2) / (max_off as u64)) as i32
            };
        Rect::new(track_rect.x, thumb_y, track_rect.w, thumb_h)
    }

    /// Handle pointer press on `track_rect`: grabs thumb with exact `grab_offset_px` (no jump!)
    /// or pages up/down when clicking on the track outside the thumb.
    pub fn pointer_down(&mut self, x: i32, y: i32, track_rect: Rect) -> ScrollbarEvent {
        if !self.is_visible() || !track_rect.contains(x, y) {
            return ScrollbarEvent::None;
        }
        let thumb = self.thumb_rect(track_rect);
        if thumb.contains(x, y) {
            self.dragging = true;
            self.hovered = true;
            self.grab_offset_px = y - thumb.y;
            return ScrollbarEvent::None;
        }
        let page = self.viewport_len.max(1);
        let next = if y < thumb.y { self.offset.saturating_sub(page) } else { self.offset.saturating_add(page).min(self.max_offset()) };
        if next != self.offset {
            self.offset = next;
            ScrollbarEvent::Scrolled(next)
        } else {
            ScrollbarEvent::None
        }
    }

    /// Update hover state and, while dragging, map `y - grab_offset_px` smoothly onto `0..=max_offset()`.
    pub fn pointer_move(&mut self, x: i32, y: i32, track_rect: Rect) -> ScrollbarEvent {
        if !self.is_visible() {
            self.hovered = false;
            self.dragging = false;
            return ScrollbarEvent::None;
        }
        let thumb = self.thumb_rect(track_rect);
        self.hovered = track_rect.contains(x, y) || thumb.contains(x, y);
        if self.dragging {
            let travel = track_rect.h.saturating_sub(thumb.h);
            if travel == 0 {
                return ScrollbarEvent::None;
            }
            let desired_y = (y - self.grab_offset_px - track_rect.y).clamp(0, travel as i32) as u64;
            let max_off = self.max_offset() as u64;
            let next = ((desired_y * max_off + (travel as u64) / 2) / (travel as u64)) as u32;
            if next != self.offset {
                self.offset = next;
                return ScrollbarEvent::Scrolled(next);
            }
        }
        ScrollbarEvent::None
    }

    /// Release thumb drag capture.
    pub fn pointer_up(&mut self, x: i32, y: i32, track_rect: Rect) {
        self.dragging = false;
        self.hovered = self.is_visible() && track_rect.contains(x, y);
    }

    /// Clear hover highlight when pointer leaves the surface (preserves active drag).
    #[inline]
    pub fn pointer_leave(&mut self) {
        self.hovered = false;
    }

    /// Scroll by wheel delta (`dy > 0` scrolls up, `dy < 0` scrolls down).
    pub fn wheel(&mut self, dy: i32, step_px: u32) -> ScrollbarEvent {
        if !self.is_visible() || dy == 0 {
            return ScrollbarEvent::None;
        }
        let delta = dy.unsigned_abs().saturating_mul(step_px.max(1));
        let next = if dy > 0 { self.offset.saturating_sub(delta) } else { self.offset.saturating_add(delta).min(self.max_offset()) };
        if next != self.offset {
            self.offset = next;
            ScrollbarEvent::Scrolled(next)
        } else {
            ScrollbarEvent::None
        }
    }
}

/// Draw a vertical scrollbar inside `track_rect` (auto-hides when `content_len <= viewport_len`).
pub fn draw_scrollbar(canvas: &mut Canvas<'_>, track_rect: Rect, state: &ScrollbarState, th: &Theme) {
    if !state.is_visible() || track_rect.is_empty() {
        return;
    }
    let thumb = state.thumb_rect(track_rect);
    if thumb.is_empty() {
        return;
    }
    let inset_x = if state.hovered || state.dragging || thumb.w <= 4 { 0 } else { 1 };
    let draw_r =
        Rect::new(thumb.x + inset_x, thumb.y + 1, thumb.w.saturating_sub((inset_x * 2) as u32).max(2), thumb.h.saturating_sub(2).max(4));
    let color = if state.dragging {
        th.scrollbar_thumb_active
    } else if state.hovered {
        th.scrollbar_thumb_hover
    } else {
        th.scrollbar_thumb
    };
    fill_rounded_rect(canvas, draw_r, (draw_r.w as f32) * 0.5, color);
}

// ============================================================================
// 3. TextInput
// ============================================================================

/// Action returned by [`TextInputState::handle_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextInputAction {
    None,
    Changed,
    Submit,
    Copy(String),
    Cut(String),
    RequestPaste,
}

/// Single-line UTF-8 safe text input with caret, selection, word-navigation,
/// multi-click selection, horizontal scroll tracking, and clipboard actions.
#[derive(Clone, Debug)]
pub struct TextInputState {
    pub text: String,
    /// Caret byte offset (guaranteed valid UTF-8 char boundary `<= text.len()`).
    pub cursor: usize,
    /// Selection anchor byte offset (selection range is `min(cursor, anchor)..max(cursor, anchor)`).
    pub anchor: usize,
    /// Horizontal pixel scroll offset (`>= 0`).
    pub scroll_x: i32,
    pub focused: bool,
    pub hovered: bool,
    pub dragging: bool,
    pub error: bool,
    pub max_bytes: usize,
    font_family: FontFamily,
    font_size: u16,
    font_weight: Weight,
    last_click_ns: u64,
    last_click_x: i32,
    last_click_y: i32,
    click_count: u8,
}

impl Default for TextInputState {
    fn default() -> Self {
        Self::new(512)
    }
}

impl TextInputState {
    /// Horizontal text padding inside the input box.
    pub const TEXT_PAD_X: i32 = 10;
    /// Maximum inter-click interval for double/triple-click detection (400 ms).
    pub const MULTI_CLICK_NS: u64 = 400_000_000;
    /// Maximum pointer drift in pixels for double/triple-click detection.
    pub const MULTI_CLICK_DIST_PX: i32 = 6;

    /// Create an empty text input bounded to `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            text: String::new(),
            cursor: 0,
            anchor: 0,
            scroll_x: 0,
            focused: false,
            hovered: false,
            dragging: false,
            error: false,
            max_bytes: max_bytes.max(1),
            font_family: FontFamily::Sans,
            font_size: 13,
            font_weight: Weight::Regular,
            last_click_ns: 0,
            last_click_x: 0,
            last_click_y: 0,
            click_count: 0,
        }
    }

    /// Configure the typography used for hit-testing and drawing this text input.
    pub fn with_font(mut self, family: FontFamily, size_px: u16, weight: Weight) -> Self {
        self.font_family = family;
        self.font_size = size_px.max(8);
        self.font_weight = weight;
        self
    }

    #[inline]
    fn clamp_boundary(&self, idx: usize) -> usize {
        let mut i = idx.min(self.text.len());
        while i > 0 && !self.text.is_char_boundary(i) {
            i -= 1;
        }
        i
    }

    #[inline]
    fn sanitize_indices(&mut self) {
        self.cursor = self.clamp_boundary(self.cursor);
        self.anchor = self.clamp_boundary(self.anchor);
    }

    /// Return ordered selection byte range `(start, end)`.
    #[inline]
    pub fn selection_range(&self) -> (usize, usize) {
        let c = self.clamp_boundary(self.cursor);
        let a = self.clamp_boundary(self.anchor);
        if c <= a { (c, a) } else { (a, c) }
    }

    /// Whether a non-empty text selection is active.
    #[inline]
    pub fn has_selection(&self) -> bool {
        let (s, e) = self.selection_range();
        s != e
    }

    /// Borrow the currently selected text slice.
    #[inline]
    pub fn selected_text(&self) -> &str {
        let (s, e) = self.selection_range();
        &self.text[s..e]
    }

    /// Select all text in the input.
    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.cursor = self.text.len();
    }

    /// Replace the entire text buffer safely (truncated on a UTF-8 char boundary to `max_bytes`).
    pub fn set_text(&mut self, s: &str) {
        self.text.clear();
        for ch in s.chars() {
            if ch == '\r' || ch == '\n' || ch.is_control() {
                continue;
            }
            if self.text.len() + ch.len_utf8() > self.max_bytes {
                break;
            }
            self.text.push(ch);
        }
        self.cursor = self.text.len();
        self.anchor = self.cursor;
        self.scroll_x = 0;
        self.error = false;
    }

    /// Delete the current selection (if any) and return `true` if text was removed.
    pub fn delete_selection(&mut self) -> bool {
        self.sanitize_indices();
        let (s, e) = self.selection_range();
        if s == e {
            return false;
        }
        self.text.replace_range(s..e, "");
        self.cursor = s;
        self.anchor = s;
        self.error = false;
        true
    }

    /// Insert `s` at the caret (replacing any active selection), enforcing `max_bytes` on UTF-8 boundaries.
    /// Ideal for both typing and pasting clipboard contents.
    pub fn insert_text(&mut self, s: &str) -> bool {
        self.sanitize_indices();
        let had_sel = self.delete_selection();
        let mut to_insert = String::new();
        let remaining = self.max_bytes.saturating_sub(self.text.len());
        for ch in s.chars() {
            if ch == '\r' || ch == '\n' || ch.is_control() {
                continue;
            }
            if to_insert.len() + ch.len_utf8() > remaining {
                break;
            }
            to_insert.push(ch);
        }
        if to_insert.is_empty() {
            return had_sel;
        }
        self.text.insert_str(self.cursor, &to_insert);
        self.cursor += to_insert.len();
        self.anchor = self.cursor;
        self.error = false;
        true
    }

    fn prev_char_boundary(&self, idx: usize) -> usize {
        let i = self.clamp_boundary(idx);
        crate::grapheme::prev_grapheme_boundary(&self.text, i)
    }

    fn next_char_boundary(&self, idx: usize) -> usize {
        let i = self.clamp_boundary(idx);
        crate::grapheme::next_grapheme_boundary(&self.text, i)
    }

    #[inline]
    fn char_class(ch: char) -> u8 {
        if ch.is_alphanumeric() || ch == '_' {
            1
        } else if ch.is_whitespace() {
            0
        } else {
            2
        }
    }

    fn prev_word_boundary(&self, idx: usize) -> usize {
        let mut i = self.clamp_boundary(idx);
        if i == 0 {
            return 0;
        }
        // Skip trailing whitespace before word
        while i > 0 {
            let p = self.prev_char_boundary(i);
            let ch = self.text[p..i].chars().next().unwrap_or(' ');
            if Self::char_class(ch) != 0 {
                break;
            }
            i = p;
        }
        if i == 0 {
            return 0;
        }
        let p0 = self.prev_char_boundary(i);
        let cls = Self::char_class(self.text[p0..i].chars().next().unwrap_or(' '));
        while i > 0 {
            let p = self.prev_char_boundary(i);
            let ch = self.text[p..i].chars().next().unwrap_or(' ');
            if Self::char_class(ch) != cls {
                break;
            }
            i = p;
        }
        i
    }

    fn next_word_boundary(&self, idx: usize) -> usize {
        let mut i = self.clamp_boundary(idx);
        let len = self.text.len();
        if i >= len {
            return len;
        }
        // Skip leading whitespace
        while i < len {
            let n = self.next_char_boundary(i);
            let ch = self.text[i..n].chars().next().unwrap_or(' ');
            if Self::char_class(ch) != 0 {
                break;
            }
            i = n;
        }
        if i >= len {
            return len;
        }
        let n0 = self.next_char_boundary(i);
        let cls = Self::char_class(self.text[i..n0].chars().next().unwrap_or(' '));
        while i < len {
            let n = self.next_char_boundary(i);
            let ch = self.text[i..n].chars().next().unwrap_or(' ');
            if Self::char_class(ch) != cls {
                break;
            }
            i = n;
        }
        i
    }

    fn word_range_at(&self, idx: usize) -> (usize, usize) {
        let len = self.text.len();
        if len == 0 {
            return (0, 0);
        }
        let mut pos = self.clamp_boundary(idx);
        if pos == len {
            pos = self.prev_char_boundary(len);
        }
        let ch = self.text[pos..].chars().next().unwrap_or(' ');
        let cls = Self::char_class(ch);
        let mut start = pos;
        while start > 0 {
            let p = self.prev_char_boundary(start);
            let pch = self.text[p..start].chars().next().unwrap_or(' ');
            if Self::char_class(pch) != cls {
                break;
            }
            start = p;
        }
        let mut end = self.next_char_boundary(pos);
        while end < len {
            let n = self.next_char_boundary(end);
            let nch = self.text[end..n].chars().next().unwrap_or(' ');
            if Self::char_class(nch) != cls {
                break;
            }
            end = n;
        }
        (start, end)
    }

    fn index_for_pointer_x(&self, x: i32, rect: Rect, masked: bool) -> usize {
        let rel_x = x - (rect.x + Self::TEXT_PAD_X) + self.scroll_x;
        if !masked {
            return char_index_at_x(self.font_family, self.font_size, self.font_weight, &self.text, rel_x);
        }
        let count = self.text.chars().count();
        let mut bullets = String::with_capacity(count * '•'.len_utf8());
        for _ in 0..count {
            bullets.push('•');
        }
        let bullet_byte = char_index_at_x(self.font_family, self.font_size, self.font_weight, &bullets, rel_x);
        let char_idx = bullets[..bullet_byte].chars().count();
        self.text.char_indices().nth(char_idx).map_or(self.text.len(), |(b, _)| b)
    }

    /// Handle left mouse press at `(x, y)` with monotonic timestamp `now_ns` and modifier mask `mods`.
    ///
    /// Supports single-click caret placement, Shift+click selection, double-click word select,
    /// triple-click select-all, and drag selection. Returns `true` if visual state changed.
    pub fn pointer_down(&mut self, x: i32, y: i32, rect: Rect, now_ns: u64, mods: u8) -> bool {
        self.pointer_down_masked(x, y, rect, now_ns, mods, false)
    }

    /// Masked-aware variant of [`pointer_down`](Self::pointer_down) for password fields.
    pub fn pointer_down_masked(&mut self, x: i32, y: i32, rect: Rect, now_ns: u64, mods: u8, masked: bool) -> bool {
        self.sanitize_indices();
        if !rect.contains(x, y) {
            let changed = self.focused || self.dragging;
            self.focused = false;
            self.dragging = false;
            self.click_count = 0;
            return changed;
        }

        let within_time = self.last_click_ns != 0 && now_ns.saturating_sub(self.last_click_ns) <= Self::MULTI_CLICK_NS;
        let within_dist =
            (x - self.last_click_x).abs() <= Self::MULTI_CLICK_DIST_PX && (y - self.last_click_y).abs() <= Self::MULTI_CLICK_DIST_PX;
        if within_time && within_dist {
            self.click_count = (self.click_count % 3) + 1;
        } else {
            self.click_count = 1;
        }
        self.last_click_ns = now_ns;
        self.last_click_x = x;
        self.last_click_y = y;

        self.focused = true;
        self.hovered = true;
        let idx = self.index_for_pointer_x(x, rect, masked);

        match self.click_count {
            3 => {
                self.select_all();
                self.dragging = false;
            }
            2 => {
                if masked {
                    self.select_all();
                } else {
                    let (ws, we) = self.word_range_at(idx);
                    self.anchor = ws;
                    self.cursor = we;
                }
                self.dragging = false;
            }
            _ => {
                self.cursor = idx;
                if (mods & MOD_SHIFT) == 0 {
                    self.anchor = idx;
                }
                self.dragging = true;
            }
        }
        true
    }

    /// Update hover state and, while dragging, extend selection smoothly (even outside `rect`).
    pub fn pointer_move(&mut self, x: i32, y: i32, rect: Rect) -> bool {
        self.pointer_move_masked(x, y, rect, false)
    }

    /// Masked-aware variant of [`pointer_move`](Self::pointer_move).
    pub fn pointer_move_masked(&mut self, x: i32, y: i32, rect: Rect, masked: bool) -> bool {
        self.sanitize_indices();
        let prev_hov = self.hovered;
        let prev_cur = self.cursor;
        self.hovered = rect.contains(x, y);
        if self.dragging {
            self.cursor = self.index_for_pointer_x(x, rect, masked);
        }
        self.hovered != prev_hov || self.cursor != prev_cur
    }

    /// End pointer drag selection.
    #[inline]
    pub fn pointer_up(&mut self) {
        self.dragging = false;
    }

    /// Clear hover highlight when pointer leaves the surface (preserves active drag).
    #[inline]
    pub fn pointer_leave(&mut self) {
        self.hovered = false;
    }

    /// Handle a key press (`usage`, `mods`, decoded scalar `ch` or `'\0'`).
    pub fn handle_key(&mut self, usage: u16, mods: u8, ch: char) -> TextInputAction {
        self.sanitize_indices();
        let ctrl = (mods & MOD_CTRL) != 0;
        let shift = (mods & MOD_SHIFT) != 0;
        let alt_or_super = (mods & (MOD_ALT | MOD_SUPER)) != 0;

        if usage == key::ENTER || usage == key::KP_ENTER {
            return TextInputAction::Submit;
        }

        if ctrl && !alt_or_super {
            match usage {
                key::A => {
                    self.select_all();
                    return TextInputAction::None;
                }
                key::C => {
                    if self.has_selection() {
                        return TextInputAction::Copy(String::from(self.selected_text()));
                    }
                    return TextInputAction::None;
                }
                key::X => {
                    if self.has_selection() {
                        let cut = String::from(self.selected_text());
                        self.delete_selection();
                        return TextInputAction::Cut(cut);
                    }
                    return TextInputAction::None;
                }
                key::V => return TextInputAction::RequestPaste,
                _ => {}
            }
        }

        match usage {
            key::LEFT => {
                if !shift && self.has_selection() {
                    let (s, _) = self.selection_range();
                    self.cursor = s;
                    self.anchor = s;
                } else {
                    self.cursor = if ctrl { self.prev_word_boundary(self.cursor) } else { self.prev_char_boundary(self.cursor) };
                    if !shift {
                        self.anchor = self.cursor;
                    }
                }
                TextInputAction::None
            }
            key::RIGHT => {
                if !shift && self.has_selection() {
                    let (_, e) = self.selection_range();
                    self.cursor = e;
                    self.anchor = e;
                } else {
                    self.cursor = if ctrl { self.next_word_boundary(self.cursor) } else { self.next_char_boundary(self.cursor) };
                    if !shift {
                        self.anchor = self.cursor;
                    }
                }
                TextInputAction::None
            }
            key::HOME => {
                self.cursor = 0;
                if !shift {
                    self.anchor = 0;
                }
                TextInputAction::None
            }
            key::END => {
                self.cursor = self.text.len();
                if !shift {
                    self.anchor = self.cursor;
                }
                TextInputAction::None
            }
            key::BACKSPACE => {
                if self.delete_selection() {
                    return TextInputAction::Changed;
                }
                if self.cursor == 0 {
                    return TextInputAction::None;
                }
                let start = if ctrl { self.prev_word_boundary(self.cursor) } else { self.prev_char_boundary(self.cursor) };
                self.text.replace_range(start..self.cursor, "");
                self.cursor = start;
                self.anchor = start;
                self.error = false;
                TextInputAction::Changed
            }
            key::DELETE => {
                if self.delete_selection() {
                    return TextInputAction::Changed;
                }
                if self.cursor >= self.text.len() {
                    return TextInputAction::None;
                }
                let end = if ctrl { self.next_word_boundary(self.cursor) } else { self.next_char_boundary(self.cursor) };
                self.text.replace_range(self.cursor..end, "");
                self.anchor = self.cursor;
                self.error = false;
                TextInputAction::Changed
            }
            _ => {
                if !ctrl && !alt_or_super && ch != '\0' && !ch.is_control() {
                    let mut buf = [0u8; 4];
                    let s = ch.encode_utf8(&mut buf);
                    if self.insert_text(s) {
                        return TextInputAction::Changed;
                    }
                }
                TextInputAction::None
            }
        }
    }
}

/// Draw a single-line [`TextInputState`] strictly clipped inside `rect`, keeping the caret visible
/// via `state.scroll_x`, rendering selection highlight, crisp 1.5 px caret, placeholder, focus ring,
/// and `status_danger` error border.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_input(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    rect: Rect,
    state: &mut TextInputState,
    placeholder: &str,
    masked: bool,
    th: &Theme,
) {
    if rect.is_empty() {
        return;
    }
    state.sanitize_indices();

    let (border_col, border_w) = if state.error {
        (th.status_danger, 2.0)
    } else if state.focused {
        (th.focus_ring, 2.0)
    } else if state.hovered {
        (th.accent_primary, 1.0)
    } else {
        (th.glass_border, 1.0)
    };
    fill_rounded_rect_bordered(canvas, rect, 8.0, th.surface_primary, border_col, border_w);

    let pad_x = TextInputState::TEXT_PAD_X;
    let inner = Rect::new(rect.x + pad_x, rect.y + 2, rect.w.saturating_sub((pad_x * 2) as u32), rect.h.saturating_sub(4));
    draw_text_input_content(canvas, atlas, inner, state, placeholder, masked, th);
}

/// Draw the clipped text, selection highlight, placeholder, and caret of a [`TextInputState`]
/// inside `inner` without drawing an outer box border (used by pill-shaped `SearchField`s).
#[allow(clippy::too_many_arguments)]
pub fn draw_text_input_content(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    inner: Rect,
    state: &mut TextInputState,
    placeholder: &str,
    masked: bool,
    th: &Theme,
) {
    state.sanitize_indices();
    if inner.is_empty() {
        return;
    }

    let family = state.font_family;
    let size_px = state.font_size;
    let weight = state.font_weight;

    // Build masked display string if needed and map byte offsets into display byte offsets.
    let masked_buf: String;
    let (display, cur_disp, sel_start_disp, sel_end_disp) = if masked {
        let total_chars = state.text.chars().count();
        let mut s = String::with_capacity(total_chars * '•'.len_utf8());
        for _ in 0..total_chars {
            s.push('•');
        }
        masked_buf = s;
        let b_len = '•'.len_utf8();
        let cur_c = state.text[..state.cursor].chars().count();
        let (s0, s1) = state.selection_range();
        let d0 = state.text[..s0].chars().count() * b_len;
        let d1 = state.text[..s1].chars().count() * b_len;
        (masked_buf.as_str(), cur_c * b_len, d0, d1)
    } else {
        let (s0, s1) = state.selection_range();
        (state.text.as_str(), state.cursor, s0, s1)
    };

    let (total_w, line_h) = measure_text(family, size_px, weight, if display.is_empty() { "Ag" } else { display });
    let caret_x_rel = x_for_char_index(family, size_px, weight, display, cur_disp);
    let view_w = inner.w as i32;

    // Keep caret strictly visible inside `[0, view_w - 2]` via horizontal `scroll_x`.
    if (total_w as i32) <= view_w - 2 || display.is_empty() {
        state.scroll_x = 0;
    } else {
        if caret_x_rel - state.scroll_x > view_w - 3 {
            state.scroll_x = caret_x_rel - (view_w - 3);
        }
        if caret_x_rel - state.scroll_x < 0 {
            state.scroll_x = caret_x_rel;
        }
        let max_scroll = ((total_w as i32) - (view_w - 4)).max(0);
        state.scroll_x = state.scroll_x.clamp(0, max_scroll);
    }

    let text_y = inner.y + ((inner.h as i32 - line_h as i32) / 2);
    let mut clipped = canvas.with_clip(inner);

    if display.is_empty() {
        if !placeholder.is_empty() {
            draw_text_truncated(&mut clipped, atlas, inner.x, text_y, inner.w, family, size_px, weight, th.text_muted, placeholder);
        }
    } else {
        // Selection highlight
        if state.focused && sel_start_disp < sel_end_disp {
            let sx0 = inner.x + x_for_char_index(family, size_px, weight, display, sel_start_disp) - state.scroll_x;
            let sx1 = inner.x + x_for_char_index(family, size_px, weight, display, sel_end_disp) - state.scroll_x;
            if sx1 > sx0 {
                let sel_rect = Rect::new(sx0, text_y.saturating_sub(1), (sx1 - sx0) as u32, line_h.saturating_add(2));
                fill_rounded_rect(&mut clipped, sel_rect, 3.0, th.selection_bg);
            }
        }
        draw_text(&mut clipped, atlas, inner.x - state.scroll_x, text_y, family, size_px, weight, th.text_primary, display);
    }

    // Crisp 1.5 px caret when focused
    if state.focused {
        let cx = (inner.x + caret_x_rel - state.scroll_x).clamp(inner.x + 1, inner.right() - 2) as f32 + 0.5;
        let cy0 = (text_y + 1).max(inner.y + 1) as f32;
        let cy1 = (text_y + (line_h as i32) - 1).min(inner.bottom() - 2) as f32;
        if cy1 > cy0 {
            draw_line_aa(&mut clipped, cx, cy0, cx, cy1, 1.5, th.accent_primary);
        }
    }
}

// ============================================================================
// 4. Button
// ============================================================================

/// Visual semantic style for [`draw_button`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonStyle {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

/// Press-capture-release-inside interactive button state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ButtonState {
    pub hovered: bool,
    pub pressed: bool,
}

impl ButtonState {
    /// Construct an idle button state.
    #[inline]
    pub const fn new() -> Self {
        Self { hovered: false, pressed: false }
    }

    /// Arm the button if `(x, y)` hits `rect`. Returns `true` if armed.
    pub fn pointer_down(&mut self, x: i32, y: i32, rect: Rect) -> bool {
        if rect.contains(x, y) {
            self.pressed = true;
            self.hovered = true;
            true
        } else {
            self.pressed = false;
            false
        }
    }

    /// Update hover state. Returns `true` if visual state changed.
    pub fn pointer_move(&mut self, x: i32, y: i32, rect: Rect) -> bool {
        let next = rect.contains(x, y);
        let changed = next != self.hovered;
        self.hovered = next;
        changed
    }

    /// Release pointer capture. Returns `true` (activate!) ONLY if armed AND released inside `rect`.
    pub fn pointer_up(&mut self, x: i32, y: i32, rect: Rect) -> bool {
        let was_pressed = self.pressed;
        self.pressed = false;
        self.hovered = rect.contains(x, y);
        was_pressed && self.hovered
    }

    /// Clear hover highlight when pointer leaves the surface. Returns `true` if visual state changed.
    pub fn pointer_leave(&mut self) -> bool {
        let changed = self.hovered;
        self.hovered = false;
        changed
    }

    /// Cancel an armed press without activating.
    #[inline]
    pub fn cancel(&mut self) {
        self.pressed = false;
    }
}

/// Draw a semantic button using WCAG AA verified tokens (`th.text_on_accent` for primary/danger).
#[allow(clippy::too_many_arguments)]
pub fn draw_button(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    rect: Rect,
    label: &str,
    icon: Option<Icon>,
    style: ButtonStyle,
    state: &ButtonState,
    enabled: bool,
    focused: bool,
    th: &Theme,
) {
    if rect.is_empty() {
        return;
    }
    let is_pressed = enabled && state.pressed && state.hovered;
    let is_hovered = enabled && state.hovered && !is_pressed;
    let radius = 8.0f32.min((rect.h as f32) * 0.5);

    let (fill, fg, border) = if !enabled {
        (th.disabled_fill, th.disabled_text, Some(th.divider_hairline))
    } else {
        match style {
            ButtonStyle::Primary => {
                let bg = if is_pressed {
                    th.accent_pressed
                } else if is_hovered {
                    th.accent_hover
                } else {
                    th.accent_primary
                };
                (bg, th.text_on_accent, None)
            }
            ButtonStyle::Secondary => {
                let bg = if is_pressed {
                    th.accent_tint
                } else if is_hovered {
                    th.surface_elevated
                } else {
                    th.surface_primary
                };
                let bd = if is_pressed || is_hovered { th.accent_primary } else { th.glass_border };
                (bg, th.text_primary, Some(bd))
            }
            ButtonStyle::Ghost => {
                let bg = if is_pressed {
                    th.accent_tint
                } else if is_hovered {
                    th.surface_elevated.with_alpha(190)
                } else {
                    Color::rgba(0, 0, 0, 0)
                };
                let bd = if is_hovered { Some(th.divider_hairline) } else { None };
                let text = if is_pressed { th.accent_primary } else { th.text_primary };
                (bg, text, bd)
            }
            ButtonStyle::Danger => {
                let bg = if is_pressed {
                    Color::rgb(
                        th.status_danger.r.saturating_sub(24),
                        th.status_danger.g.saturating_sub(14),
                        th.status_danger.b.saturating_sub(14),
                    )
                } else if is_hovered {
                    Color::rgb(
                        th.status_danger.r.saturating_sub(10),
                        th.status_danger.g.saturating_sub(6),
                        th.status_danger.b.saturating_sub(6),
                    )
                } else {
                    th.status_danger
                };
                (bg, th.text_on_accent, None)
            }
        }
    };

    if let Some(bd) = border {
        fill_rounded_rect_bordered(canvas, rect, radius, fill, bd, 1.0);
    } else if fill.a != 0 {
        fill_rounded_rect(canvas, rect, radius, fill);
    }

    if focused && enabled {
        stroke_rounded_rect(canvas, rect, radius, 2.0, th.focus_ring);
    }

    let font_size: u16 = if rect.h <= 28 { 12 } else { 13 };
    let weight = if matches!(style, ButtonStyle::Primary | ButtonStyle::Danger) { Weight::SemiBold } else { Weight::Medium };
    let icon_sz: u32 = if icon.is_some() { (rect.h.saturating_sub(12)).clamp(12, 16) } else { 0 };
    let gap: u32 = if icon.is_some() && !label.is_empty() { 6 } else { 0 };
    let (tw, th_px) = if label.is_empty() { (0, 0) } else { measure_text(FontFamily::Sans, font_size, weight, label) };

    let pad_x: u32 = 10;
    let avail_w = rect.w.saturating_sub(pad_x * 2);
    let content_w = (icon_sz + gap + tw).min(avail_w);
    let start_x = rect.x + ((rect.w as i32 - content_w as i32) / 2);

    let mut clipped = canvas.with_clip(rect.inset(2));
    let mut cur_x = start_x;
    if let Some(ic) = icon {
        let iy = rect.y + ((rect.h as i32 - icon_sz as i32) / 2);
        draw_icon(&mut clipped, ic, Rect::new(cur_x, iy, icon_sz, icon_sz), fg);
        cur_x += (icon_sz + gap) as i32;
    }
    if !label.is_empty() {
        let text_budget = avail_w.saturating_sub(icon_sz + gap);
        let ty = rect.y + ((rect.h as i32 - th_px as i32) / 2);
        draw_text_truncated(&mut clipped, atlas, cur_x, ty, text_budget, FontFamily::Sans, font_size, weight, fg, label);
    }
}

// ============================================================================
// 5. Toggle
// ============================================================================

/// Press-capture-release-inside boolean toggle switch state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ToggleState {
    pub on: bool,
    pub hovered: bool,
    pub pressed: bool,
}

impl ToggleState {
    /// Construct a toggle state with initial value `on`.
    #[inline]
    pub const fn new(on: bool) -> Self {
        Self { on, hovered: false, pressed: false }
    }

    /// Arm toggle on pointer press inside `hit_rect` (may be the full setting row or just the switch).
    pub fn pointer_down(&mut self, x: i32, y: i32, hit_rect: Rect) -> bool {
        if hit_rect.contains(x, y) {
            self.pressed = true;
            self.hovered = true;
            true
        } else {
            self.pressed = false;
            false
        }
    }

    /// Update hover state. Returns `true` if visual state changed.
    pub fn pointer_move(&mut self, x: i32, y: i32, hit_rect: Rect) -> bool {
        let next = hit_rect.contains(x, y);
        let changed = next != self.hovered;
        self.hovered = next;
        changed
    }

    /// Release pointer capture. Flips `on` and returns `true` ONLY if armed AND released inside `hit_rect`.
    pub fn pointer_up(&mut self, x: i32, y: i32, hit_rect: Rect) -> bool {
        let was_pressed = self.pressed;
        self.pressed = false;
        self.hovered = hit_rect.contains(x, y);
        if was_pressed && self.hovered {
            self.on = !self.on;
            true
        } else {
            false
        }
    }

    /// Clear hover highlight when pointer leaves the surface.
    pub fn pointer_leave(&mut self) -> bool {
        let changed = self.hovered;
        self.hovered = false;
        changed
    }

    /// Toggle directly (e.g. keyboard `Space`/`Enter`) and return the new state.
    pub fn toggle(&mut self) -> bool {
        self.on = !self.on;
        self.on
    }
}

/// Draw a pill toggle switch centered inside `rect`.
pub fn draw_toggle(canvas: &mut Canvas<'_>, rect: Rect, state: &ToggleState, enabled: bool, focused: bool, th: &Theme) {
    if rect.is_empty() {
        return;
    }
    let pill_w = rect.w.min(40);
    let pill_h = rect.h.min(22);
    let px = rect.x + ((rect.w as i32 - pill_w as i32) / 2);
    let py = rect.y + ((rect.h as i32 - pill_h as i32) / 2);
    let pill = Rect::new(px, py, pill_w, pill_h);
    let radius = (pill_h as f32) * 0.5;
    let is_pressed = enabled && state.pressed && state.hovered;
    let is_hovered = enabled && state.hovered && !is_pressed;

    let track_fill = if !enabled {
        th.disabled_fill
    } else if state.on {
        if is_pressed {
            th.accent_pressed
        } else if is_hovered {
            th.accent_hover
        } else {
            th.accent_primary
        }
    } else if is_pressed {
        th.accent_tint
    } else {
        th.slider_track
    };

    let border = if focused && enabled {
        Some((th.focus_ring, 2.0))
    } else if !state.on && enabled && is_hovered {
        Some((th.accent_primary, 1.0))
    } else if !enabled {
        Some((th.divider_hairline, 1.0))
    } else {
        None
    };

    if let Some((bd, bw)) = border {
        fill_rounded_rect_bordered(canvas, pill, radius, track_fill, bd, bw);
    } else {
        fill_rounded_rect(canvas, pill, radius, track_fill);
    }

    let knob_r = ((pill_h as f32) * 0.5 - 3.0).max(4.0);
    let cy = (pill.y as f32) + (pill.h as f32) * 0.5;
    let knob_cx = if state.on { (pill.right() as f32) - radius } else { (pill.x as f32) + radius };
    let knob_col = if !enabled {
        th.disabled_text
    } else if state.on {
        th.text_on_accent
    } else {
        th.surface_primary
    };
    fill_circle(canvas, knob_cx, cy, knob_r, knob_col);
}

// ============================================================================
// 6. Context Menu
// ============================================================================

/// One item in a popup context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextMenuItem<'a> {
    pub id: u32,
    pub label: &'a str,
    pub shortcut: &'a str,
    pub enabled: bool,
    pub separator_after: bool,
}

/// Outcome emitted by [`ContextMenuState`] pointer or keyboard handlers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextMenuEvent {
    None,
    Triggered(u32),
    Dismissed,
}

/// Computed viewport-clamped geometry for a context menu.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextMenuLayout {
    pub panel: Rect,
    pub items: Vec<Rect>,
}

/// Popup context menu state with viewport clamping, hover tracking, keyboard navigation,
/// disabled items, and click-outside dismissal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContextMenuState {
    pub open: bool,
    pub anchor_x: i32,
    pub anchor_y: i32,
    pub hovered: Option<usize>,
    pub focused: Option<usize>,
}

impl ContextMenuState {
    const PAD_Y: u32 = 6;
    const ROW_H: u32 = 30;
    const SEP_H: u32 = 9;
    const MIN_W: u32 = 176;
    const MAX_W: u32 = 320;

    /// Construct a closed context menu state.
    #[inline]
    pub const fn new() -> Self {
        Self { open: false, anchor_x: 0, anchor_y: 0, hovered: None, focused: None }
    }

    /// Open the menu anchored at `(x, y)`.
    pub fn open_at(&mut self, x: i32, y: i32) {
        self.open = true;
        self.anchor_x = x;
        self.anchor_y = y;
        self.hovered = None;
        self.focused = None;
    }

    /// Close the menu and clear hover/focus state.
    pub fn close(&mut self) {
        self.open = false;
        self.hovered = None;
        self.focused = None;
    }

    /// Compute viewport-clamped panel and item rectangles for `items` inside `viewport`.
    pub fn layout(&self, items: &[ContextMenuItem<'_>], viewport: Rect) -> ContextMenuLayout {
        if !self.open || items.is_empty() || viewport.is_empty() {
            return ContextMenuLayout::default();
        }
        let mut max_row_w = Self::MIN_W;
        let mut total_h = Self::PAD_Y * 2;
        for (i, item) in items.iter().enumerate() {
            let (lw, _) = measure_text(FontFamily::Sans, 13, Weight::Regular, item.label);
            let (sw, _) =
                if item.shortcut.is_empty() { (0, 0) } else { measure_text(FontFamily::Sans, 11, Weight::Regular, item.shortcut) };
            let gap = if sw > 0 { 24 } else { 0 };
            let row_w = 24 + lw + gap + sw;
            if row_w > max_row_w {
                max_row_w = row_w;
            }
            total_h += Self::ROW_H;
            if item.separator_after && i + 1 < items.len() {
                total_h += Self::SEP_H;
            }
        }
        let margin = 8i32;
        let avail_w = viewport.w.saturating_sub((margin * 2) as u32).max(1);
        let avail_h = viewport.h.saturating_sub((margin * 2) as u32).max(1);
        let w = max_row_w.clamp(Self::MIN_W.min(avail_w), Self::MAX_W.min(avail_w));
        let h = total_h.min(avail_h);

        // Prefer opening down-right from anchor; flip left/up when overflowing viewport, then clamp strictly inside.
        let mut px = self.anchor_x;
        if px + (w as i32) > viewport.right() - margin {
            px = self.anchor_x - (w as i32);
        }
        let min_x = viewport.x + margin;
        let max_x = (viewport.right() - margin - (w as i32)).max(min_x);
        px = px.clamp(min_x, max_x);

        let mut py = self.anchor_y;
        if py + (h as i32) > viewport.bottom() - margin {
            py = self.anchor_y - (h as i32);
        }
        let min_y = viewport.y + margin;
        let max_y = (viewport.bottom() - margin - (h as i32)).max(min_y);
        py = py.clamp(min_y, max_y);

        let panel = Rect::new(px, py, w, h);
        let mut item_rects = Vec::with_capacity(items.len());
        let mut cur_y = panel.y + (Self::PAD_Y as i32);
        let panel_inner_bottom = panel.bottom() - (Self::PAD_Y as i32);
        for (i, item) in items.iter().enumerate() {
            if cur_y + (Self::ROW_H as i32) > panel_inner_bottom {
                item_rects.push(Rect::EMPTY);
            } else {
                item_rects.push(Rect::new(panel.x + 5, cur_y, panel.w.saturating_sub(10), Self::ROW_H));
            }
            cur_y += Self::ROW_H as i32;
            if item.separator_after && i + 1 < items.len() {
                cur_y += Self::SEP_H as i32;
            }
        }
        ContextMenuLayout { panel, items: item_rects }
    }

    /// Update hover highlight (disabled items cannot be hovered). Returns `true` if state changed.
    pub fn pointer_move(&mut self, x: i32, y: i32, layout: &ContextMenuLayout, items: &[ContextMenuItem<'_>]) -> bool {
        if !self.open {
            return false;
        }
        let mut next = None;
        for (i, r) in layout.items.iter().enumerate() {
            if r.contains(x, y) && items.get(i).is_some_and(|it| it.enabled) {
                next = Some(i);
                break;
            }
        }
        let changed = next != self.hovered;
        self.hovered = next;
        if next.is_some() {
            self.focused = next;
        }
        changed
    }

    /// Handle pointer press: activates enabled item, ignores disabled item, or dismisses on outside click.
    pub fn pointer_down(&mut self, x: i32, y: i32, layout: &ContextMenuLayout, items: &[ContextMenuItem<'_>]) -> ContextMenuEvent {
        if !self.open {
            return ContextMenuEvent::None;
        }
        if !layout.panel.contains(x, y) {
            self.close();
            return ContextMenuEvent::Dismissed;
        }
        for (i, r) in layout.items.iter().enumerate() {
            if r.contains(x, y) {
                if let Some(it) = items.get(i)
                    && it.enabled
                {
                    self.close();
                    return ContextMenuEvent::Triggered(it.id);
                }
                return ContextMenuEvent::None;
            }
        }
        ContextMenuEvent::None
    }

    /// Handle keyboard navigation (`Up`/`Down`/`Enter`/`Esc`), skipping disabled items.
    pub fn handle_key(&mut self, usage: u16, items: &[ContextMenuItem<'_>]) -> ContextMenuEvent {
        if !self.open {
            return ContextMenuEvent::None;
        }
        match usage {
            key::ESC => {
                self.close();
                ContextMenuEvent::Dismissed
            }
            key::DOWN => {
                self.step_focus(items, true);
                ContextMenuEvent::None
            }
            key::UP => {
                self.step_focus(items, false);
                ContextMenuEvent::None
            }
            key::ENTER | key::KP_ENTER | key::SPACE => {
                if let Some(i) = self.focused.or(self.hovered)
                    && let Some(it) = items.get(i)
                    && it.enabled
                {
                    self.close();
                    return ContextMenuEvent::Triggered(it.id);
                }
                ContextMenuEvent::None
            }
            _ => ContextMenuEvent::None,
        }
    }

    fn step_focus(&mut self, items: &[ContextMenuItem<'_>], forward: bool) {
        let len = items.len();
        if len == 0 {
            self.focused = None;
            return;
        }
        let start = match self.focused.or(self.hovered) {
            Some(cur) => {
                if forward {
                    (cur + 1) % len
                } else {
                    (cur + len - 1) % len
                }
            }
            None => {
                if forward {
                    0
                } else {
                    len - 1
                }
            }
        };
        for offset in 0..len {
            let idx = if forward { (start + offset) % len } else { (start + len - offset) % len };
            if items[idx].enabled {
                self.focused = Some(idx);
                self.hovered = Some(idx);
                return;
            }
        }
        self.focused = None;
    }
}

/// Render a glass popup context menu using a precomputed [`ContextMenuLayout`].
pub fn draw_context_menu(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    layout: &ContextMenuLayout,
    items: &[ContextMenuItem<'_>],
    state: &ContextMenuState,
    th: &Theme,
) {
    if !state.open || layout.panel.is_empty() {
        return;
    }
    draw_glass_panel(canvas, layout.panel, 10, th, true);

    let active_idx = state.hovered.or(state.focused);
    for (i, (item, &row)) in items.iter().zip(layout.items.iter()).enumerate() {
        if row.is_empty() {
            continue;
        }
        let is_active = item.enabled && active_idx == Some(i);
        if is_active {
            fill_rounded_rect(canvas, row, 6.0, th.accent_tint);
        }

        let label_col = if item.enabled { th.text_primary } else { th.disabled_text };
        let short_col = if item.enabled { th.text_muted } else { th.disabled_text };

        let (sw, sh) = if item.shortcut.is_empty() { (0, 0) } else { measure_text(FontFamily::Sans, 11, Weight::Regular, item.shortcut) };
        let (_, lh) = measure_text(FontFamily::Sans, 13, Weight::Regular, item.label);
        let right_reserve = if sw > 0 { sw + 22 } else { 10 };
        let label_max_w = row.w.saturating_sub(10 + right_reserve);

        draw_text_truncated(
            canvas,
            atlas,
            row.x + 10,
            row.y + ((row.h as i32 - lh as i32) / 2),
            label_max_w,
            FontFamily::Sans,
            13,
            Weight::Regular,
            label_col,
            item.label,
        );

        if sw > 0 {
            let sx = row.right() - 10 - (sw as i32);
            draw_text(
                canvas,
                atlas,
                sx,
                row.y + ((row.h as i32 - sh as i32) / 2),
                FontFamily::Sans,
                11,
                Weight::Regular,
                short_col,
                item.shortcut,
            );
        }

        if item.separator_after && i + 1 < items.len() {
            let sep_y = row.bottom() + (ContextMenuState::SEP_H as i32) / 2;
            if sep_y < layout.panel.bottom() - 4 {
                canvas.blend_rect(Rect::new(layout.panel.x + 10, sep_y, layout.panel.w.saturating_sub(20), 1), th.divider_hairline);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::{DARK_PRISM, DAYLIGHT_QUARTZ};
    use alloc::vec;

    #[test]
    fn slider_drag_inside_outside_edges_and_disabled() {
        let rect = Rect::new(20, 10, 216, 24); // track ends at x = 28..228 (span 200)
        let mut s = SliderState::new(0, 100, 50);

        // Exact left track edge -> 0%
        assert_eq!(s.pointer_down(28, 20, rect), SliderEvent::Changed(0));
        assert!(s.dragging);
        assert_eq!(s.value, 0);

        // Drag outside rect vertically & past right edge -> clamps cleanly to 100%
        assert_eq!(s.pointer_move(400, 200, rect), SliderEvent::Changed(100));
        assert_eq!(s.value, 100);
        assert!(!s.hovered);
        assert!(s.dragging);

        // Pointer leave preserves drag capture
        s.pointer_leave();
        assert!(s.dragging);

        // Drag past left edge -> exact 0%
        assert_eq!(s.pointer_move(-50, 200, rect), SliderEvent::Changed(0));
        assert_eq!(s.value, 0);

        // Exact midpoint (x = 128) -> 50%, release commits
        assert_eq!(s.pointer_move(128, 20, rect), SliderEvent::Changed(50));
        assert_eq!(s.pointer_up(128, 20, rect), SliderEvent::Committed(50));
        assert!(!s.dragging);

        // Wheel & keyboard nudge
        assert_eq!(s.wheel(1), SliderEvent::Changed(55));
        assert_eq!(s.key(key::LEFT, 5), SliderEvent::Changed(50));
        assert_eq!(s.key(key::END, 1), SliderEvent::Changed(100));
        assert_eq!(s.key(key::HOME, 1), SliderEvent::Changed(0));

        // Disabled slider ignores all input
        s.set_enabled(false);
        assert_eq!(s.pointer_down(128, 20, rect), SliderEvent::None);
        assert!(!s.dragging);
        assert_eq!(s.wheel(2), SliderEvent::None);
        assert_eq!(s.key(key::RIGHT, 10), SliderEvent::None);
        assert_eq!(s.value, 0);

        // Draw smoke test in both themes
        let mut buf = vec![0xFF20_2020u32; 260 * 50];
        let mut canvas = Canvas::new(&mut buf, 260, 50, 260);
        draw_slider(&mut canvas, rect, &s, &DAYLIGHT_QUARTZ, false, false);
        s.set_enabled(true);
        s.set_value(65);
        draw_slider(&mut canvas, rect, &s, &DARK_PRISM, true, true);
    }

    #[test]
    fn scrollbar_grab_offset_page_click_and_autohide() {
        let track = Rect::new(100, 10, 8, 200);
        let mut sb = ScrollbarState::new(100, 200);
        assert!(!sb.is_visible());
        assert_eq!(sb.thumb_rect(track), Rect::EMPTY);
        assert_eq!(sb.pointer_down(104, 50, track), ScrollbarEvent::None);

        // Scrollable: content 1000, viewport 200 -> max_offset = 800, thumb_h = 40, travel = 160
        sb.set_metrics(1000, 200);
        assert!(sb.is_visible());
        let thumb = sb.thumb_rect(track);
        assert_eq!(thumb.y, 10);
        assert_eq!(thumb.h, 40);

        // Grab thumb near bottom (y = 42 -> grab_offset = 32): MUST NOT jump!
        assert_eq!(sb.pointer_down(104, 42, track), ScrollbarEvent::None);
        assert!(sb.dragging);
        assert_eq!(sb.grab_offset_px, 32);
        assert_eq!(sb.offset, 0);

        // Move down by 80px (y = 122) -> desired_y = 80 = half travel -> offset = 400
        assert_eq!(sb.pointer_move(104, 122, track), ScrollbarEvent::Scrolled(400));
        assert_eq!(sb.offset, 400);

        sb.pointer_up(104, 122, track);
        assert!(!sb.dragging);

        // Track click below thumb (y = 195) -> page down by viewport_len (200) -> 600
        assert_eq!(sb.pointer_down(104, 195, track), ScrollbarEvent::Scrolled(600));
        // Track click above thumb (y = 15) -> page up by 200 -> 400
        assert_eq!(sb.pointer_down(104, 15, track), ScrollbarEvent::Scrolled(400));
        // Wheel up/down
        assert_eq!(sb.wheel(1, 50), ScrollbarEvent::Scrolled(350));
        assert_eq!(sb.wheel(-2, 50), ScrollbarEvent::Scrolled(450));
    }

    #[test]
    fn text_input_utf8_selection_multiclick_clipboard_and_clip() {
        let rect = Rect::new(10, 10, 140, 34);
        let mut ti = TextInputState::new(128);
        ti.set_text("café world hello");
        assert_eq!(ti.cursor, ti.text.len());

        // UTF-8 backspace removes entire 'é' safely when cursor is after "café"
        ti.cursor = "café".len();
        ti.anchor = ti.cursor;
        assert_eq!(ti.handle_key(key::BACKSPACE, 0, '\0'), TextInputAction::Changed);
        assert_eq!(ti.text, "caf world hello");
        assert!(ti.text.is_char_boundary(ti.cursor));

        // Re-insert multibyte UTF-8
        assert!(ti.insert_text("é"));
        assert_eq!(ti.text, "café world hello");

        // Double-click on "world" selects word
        let world_x =
            rect.x + TextInputState::TEXT_PAD_X + x_for_char_index(FontFamily::Sans, 13, Weight::Regular, &ti.text, "café wo".len());
        assert!(ti.pointer_down(world_x, 22, rect, 1_000_000_000, 0));
        assert!(ti.pointer_down(world_x, 22, rect, 1_100_000_000, 0));
        assert_eq!(ti.selected_text(), "world");

        // Ctrl+C returns Copy("world")
        assert_eq!(ti.handle_key(key::C, MOD_CTRL, 'c'), TextInputAction::Copy(String::from("world")));

        // Ctrl+X returns Cut("world") and removes it
        assert_eq!(ti.handle_key(key::X, MOD_CTRL, 'x'), TextInputAction::Cut(String::from("world")));
        assert_eq!(ti.text, "café  hello");

        // Ctrl+V requests paste; insert_text pastes cleanly
        assert_eq!(ti.handle_key(key::V, MOD_CTRL, 'v'), TextInputAction::RequestPaste);
        assert!(ti.insert_text("silica"));
        assert_eq!(ti.text, "café silica hello");

        // Ctrl+A selects all
        assert_eq!(ti.handle_key(key::A, MOD_CTRL, 'a'), TextInputAction::None);
        assert_eq!(ti.selected_text(), "café silica hello");

        // Click + drag selection
        let start_x = rect.x + TextInputState::TEXT_PAD_X;
        let mid_x = start_x + x_for_char_index(FontFamily::Sans, 13, Weight::Regular, &ti.text, "café".len());
        assert!(ti.pointer_down(start_x, 22, rect, 3_000_000_000, 0));
        assert!(ti.pointer_move(mid_x, 22, rect));
        ti.pointer_up();
        assert_eq!(ti.selected_text(), "café");

        // Horizontal scroll & strict clip on long text
        ti.set_text("this_is_a_very_long_url_or_path_that_must_scroll_and_clip_strictly_inside_bounds");
        ti.focused = true;
        let sentinel = Color::rgb(0xFE, 0x01, 0xAB).to_bgra_u32();
        let mut buf = vec![sentinel; 200 * 60];
        let mut canvas = Canvas::new(&mut buf, 200, 60, 200);
        let mut atlas = GlyphAtlas::new();
        draw_text_input(&mut canvas, &mut atlas, rect, &mut ti, "Placeholder", false, &DAYLIGHT_QUARTZ);
        assert!(ti.scroll_x > 0, "long text must scroll horizontally to keep caret visible");
        // Pixels strictly outside rect must remain completely untouched
        for y in 0..60i32 {
            for x in 0..200i32 {
                if !rect.contains(x, y) {
                    assert_eq!(canvas.get_pixel(x, y), Some(sentinel), "text input painted outside rect at ({x},{y})");
                }
            }
        }
    }

    #[test]
    fn button_press_drag_off_cancel_vs_release_inside_activate() {
        let rect = Rect::new(10, 10, 100, 32);
        let mut btn = ButtonState::new();

        // Press inside, drag outside, release outside -> cancelled (returns false)
        assert!(btn.pointer_down(20, 20, rect));
        assert!(btn.pressed && btn.hovered);
        assert!(btn.pointer_move(150, 20, rect));
        assert!(btn.pressed && !btn.hovered);
        assert!(!btn.pointer_up(150, 20, rect));
        assert!(!btn.pressed && !btn.hovered);

        // Press inside, drag off, drag back inside, release inside -> activates!
        assert!(btn.pointer_down(20, 20, rect));
        btn.pointer_move(150, 20, rect);
        btn.pointer_move(50, 25, rect);
        assert!(btn.pointer_up(50, 25, rect));
        assert!(!btn.pressed);

        // Press outside, move inside, release inside -> does NOT activate
        assert!(!btn.pointer_down(5, 5, rect));
        btn.pointer_move(50, 25, rect);
        assert!(!btn.pointer_up(50, 25, rect));
    }

    #[test]
    fn toggle_press_capture_and_keyboard() {
        let row = Rect::new(0, 0, 240, 36);
        let mut t = ToggleState::new(false);
        assert!(t.pointer_down(12, 18, row));
        assert!(!t.pointer_up(300, 18, row)); // released outside -> unchanged
        assert!(!t.on);

        assert!(t.pointer_down(12, 18, row));
        assert!(t.pointer_up(220, 18, row)); // released inside row -> flips
        assert!(t.on);
        assert!(!t.toggle());
    }

    #[test]
    fn context_menu_keyboard_disabled_and_viewport_clamping() {
        let items = [
            ContextMenuItem { id: 1, label: "Open", shortcut: "Enter", enabled: true, separator_after: false },
            ContextMenuItem { id: 2, label: "Paste", shortcut: "Ctrl+V", enabled: false, separator_after: true },
            ContextMenuItem { id: 3, label: "Delete", shortcut: "Del", enabled: true, separator_after: false },
        ];
        let viewport = Rect::new(0, 0, 400, 300);
        let mut menu = ContextMenuState::new();
        // Open near bottom-right corner -> must clamp strictly inside viewport
        menu.open_at(390, 290);
        let layout = menu.layout(&items, viewport);
        assert!(layout.panel.x >= 8);
        assert!(layout.panel.y >= 8);
        assert!(layout.panel.right() <= viewport.right() - 8);
        assert!(layout.panel.bottom() <= viewport.bottom() - 8);

        // Clicking disabled item (index 1) must NOT trigger or close menu
        let dis = layout.items[1];
        assert_eq!(menu.pointer_down(dis.x + 10, dis.y + 10, &layout, &items), ContextMenuEvent::None);
        assert!(menu.open);

        // Keyboard Down skips disabled index 1: None -> 0 -> 2 -> 0
        assert_eq!(menu.handle_key(key::DOWN, &items), ContextMenuEvent::None);
        assert_eq!(menu.focused, Some(0));
        assert_eq!(menu.handle_key(key::DOWN, &items), ContextMenuEvent::None);
        assert_eq!(menu.focused, Some(2));
        assert_eq!(menu.handle_key(key::ENTER, &items), ContextMenuEvent::Triggered(3));
        assert!(!menu.open);

        // Click outside dismisses cleanly
        menu.open_at(20, 20);
        let layout2 = menu.layout(&items, viewport);
        assert_eq!(menu.pointer_down(390, 290, &layout2, &items), ContextMenuEvent::Dismissed);
        assert!(!menu.open);
    }
}
