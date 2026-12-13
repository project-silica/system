//! Retained-mode runtime ([`KitRuntime`]): event routing, keyboard focus manager,
//! clipboard integration, `UiEvent::A11yPerform` dispatch, and buffer-age-2 per-node
//! damaged-rectangle repainting.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::events::{MOD_SHIFT, UiEvent};
use silica_protocols::ui::surface::Cursor;

use crate::a11y::A11yTree;
use crate::font::GlyphAtlas;
use crate::gamma::{Canvas, Rect};
use crate::keys::{KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_KP_ENTER, KEY_LEFT, KEY_RIGHT, KEY_SPACE, KEY_TAB, KEY_UP, hid_usage_to_ascii};
use crate::tokens::Theme;
use crate::widgets::{ScrollbarEvent, ScrollbarState, SliderEvent, SliderState, TextInputAction, TextInputState};

use super::layout::LayoutTree;
use super::node::{Node, NodeId, Widget, WindowControl};
use super::paint::{A11yTarget, CollectedRegions, NodeFingerprint, PaintState, collect_metadata, paint_tree};

/// Result of handling one [`UiEvent`] through [`KitRuntime::handle_event`].
#[derive(Clone, Debug)]
pub struct KitOutcome<M> {
    /// Application messages produced by user or accessibility interactions.
    pub messages: Vec<M>,
    /// Whether visual state changed and the app should re-render.
    pub redraw: bool,
    /// Optional text to store in the focus-gated desktop clipboard (Ctrl+C / Ctrl+X).
    pub clipboard_set: Option<String>,
    /// Cursor shape appropriate for the current pointer location.
    pub cursor: Cursor,
}

impl<M> Default for KitOutcome<M> {
    fn default() -> Self {
        Self { messages: Vec::new(), redraw: false, clipboard_set: None, cursor: Cursor::Default }
    }
}

/// Persistent retained state and layout/damage engine for declarative [`Node`] trees.
pub struct KitRuntime {
    layout: LayoutTree,
    hovered: Option<NodeId>,
    hovered_sub: Option<(NodeId, usize)>,
    pressed: Option<NodeId>,
    pressed_sub: Option<(NodeId, usize)>,
    focused: Option<NodeId>,
    focus_order: Vec<NodeId>,
    text_inputs: BTreeMap<NodeId, TextInputState>,
    sliders: BTreeMap<NodeId, SliderState>,
    scrollbars: BTreeMap<NodeId, ScrollbarState>,
    active_slider_drag: Option<NodeId>,
    active_scrollbar_drag: Option<NodeId>,
    active_text_drag: Option<NodeId>,
    a11y: A11yTree,
    a11y_map: Vec<(u32, A11yTarget)>,
    regions: CollectedRegions,
    prev_fingerprints: Vec<NodeFingerprint>,
    prev_damage: Vec<Rect>,
    last_viewport: Rect,
    last_theme_sig: u64,
    desired_cursor: Cursor,
    compositor_glass: bool,
    last_pointer: (i32, i32),
}

impl Default for KitRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl KitRuntime {
    pub fn new() -> Self {
        Self {
            layout: LayoutTree::default(),
            hovered: None,
            hovered_sub: None,
            pressed: None,
            pressed_sub: None,
            focused: None,
            focus_order: Vec::new(),
            text_inputs: BTreeMap::new(),
            sliders: BTreeMap::new(),
            scrollbars: BTreeMap::new(),
            active_slider_drag: None,
            active_scrollbar_drag: None,
            active_text_drag: None,
            a11y: A11yTree::new(),
            a11y_map: Vec::new(),
            regions: CollectedRegions::default(),
            prev_fingerprints: Vec::new(),
            prev_damage: Vec::new(),
            last_viewport: Rect::EMPTY,
            last_theme_sig: 0,
            desired_cursor: Cursor::Default,
            compositor_glass: true,
            last_pointer: (-1, -1),
        }
    }

    /// Control whether nodes declaring `MaterialKind` clear transparent pixels for the
    /// compositor's live glass service (`true`, default) or paint a standalone translucent
    /// glass fallback (`false`, for offscreen widget tests/goldens).
    pub fn set_compositor_glass(&mut self, enabled: bool) {
        if self.compositor_glass != enabled {
            self.compositor_glass = enabled;
            self.invalidate();
        }
    }

    /// Force the next [`Self::render`] call to repaint the entire viewport.
    pub fn invalidate(&mut self) {
        self.prev_fingerprints.clear();
        self.prev_damage.clear();
        self.last_viewport = Rect::EMPTY;
    }

    pub fn focused(&self) -> Option<NodeId> {
        self.focused
    }

    pub fn set_focused(&mut self, id: Option<NodeId>) {
        self.focused = id;
    }

    pub fn hovered(&self) -> Option<NodeId> {
        self.hovered
    }

    pub fn set_hovered(&mut self, id: Option<NodeId>) {
        self.hovered = id;
    }

    pub fn set_pressed(&mut self, id: Option<NodeId>) {
        self.pressed = id;
    }

    pub fn scroll_offset(&self, id: NodeId) -> u32 {
        self.scrollbars.get(&id).map_or(0, |s| s.offset)
    }

    pub fn set_scroll_offset(&mut self, id: NodeId, offset: u32) {
        self.scrollbars.entry(id).or_default().set_offset(offset);
    }

    pub fn a11y(&self) -> &A11yTree {
        &self.a11y
    }

    pub fn regions(&self) -> &CollectedRegions {
        &self.regions
    }

    pub fn layout(&self) -> &LayoutTree {
        &self.layout
    }

    pub fn desired_cursor(&self) -> Cursor {
        self.desired_cursor
    }

    /// Layout `tree`, diff per-node visual fingerprints against the previous frame,
    /// paint only the damaged rectangles (keeping double-buffered back buffers coherent),
    /// update the accessibility tree and compositor regions, and return the exact
    /// logical damaged rectangles for `Surface::present`.
    ///
    /// Returns an empty `Vec` when nothing visually changed.
    #[allow(clippy::too_many_arguments)]
    pub fn render<M>(
        &mut self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        th: &Theme,
        rtl: bool,
        window_title: &str,
        window_focused: bool,
        tree: &Node<M>,
    ) -> Vec<Rect> {
        let viewport = canvas.logical_bounds();
        let theme_sig = ((th.kind as u64) << 40)
            ^ ((th.accent_primary.to_bgra_u32() as u64) << 8)
            ^ ((canvas.scale_pct as u64) << 48)
            ^ (rtl as u64)
            ^ ((self.compositor_glass as u64) << 1);

        let scroll_ref = &self.scrollbars;
        let layout = LayoutTree::compute(tree, viewport, rtl, |id| scroll_ref.get(&id).map_or(0, |s| s.offset));

        let mut pstate = PaintState {
            hovered: self.hovered,
            hovered_sub: self.hovered_sub,
            pressed: self.pressed,
            pressed_sub: self.pressed_sub,
            focused: self.focused,
            compositor_glass: self.compositor_glass,
            rtl,
            text_inputs: &mut self.text_inputs,
            sliders: &mut self.sliders,
            scrollbars: &mut self.scrollbars,
        };
        let meta = collect_metadata(tree, &layout, th, window_title, window_focused, &mut pstate);

        let force_full = self.last_viewport != viewport || self.last_theme_sig != theme_sig || self.prev_fingerprints.is_empty();
        let damage = if force_full {
            if viewport.is_empty() { Vec::new() } else { vec![viewport] }
        } else {
            diff_fingerprints(&self.prev_fingerprints, &meta.fingerprints, viewport)
        };

        self.layout = layout;
        self.a11y = meta.a11y;
        self.a11y_map = meta.a11y_map;
        self.regions = meta.regions;
        self.focus_order = meta.focus_order;
        self.prev_fingerprints = meta.fingerprints;
        self.last_viewport = viewport;
        self.last_theme_sig = theme_sig;

        if damage.is_empty() {
            return damage;
        }

        // Keep double-buffered back buffers coherent by repainting `damage ∪ prev_damage`,
        // while returning strictly `damage` so the compositor only recomposites what changed now.
        let mut paint_rects = damage.clone();
        if !force_full {
            for &pr in &self.prev_damage {
                let clipped = pr.intersect(viewport);
                if !clipped.is_empty() {
                    paint_rects.push(clipped);
                }
            }
        }
        let paint_rects = coalesce_rects(paint_rects, viewport);

        let mut pstate = PaintState {
            hovered: self.hovered,
            hovered_sub: self.hovered_sub,
            pressed: self.pressed,
            pressed_sub: self.pressed_sub,
            focused: self.focused,
            compositor_glass: self.compositor_glass,
            rtl,
            text_inputs: &mut self.text_inputs,
            sliders: &mut self.sliders,
            scrollbars: &mut self.scrollbars,
        };

        if force_full || paint_rects.len() == 1 && paint_rects[0] == viewport {
            canvas.fill_rect(viewport, th.surface_primary);
            paint_tree(canvas, atlas, tree, &self.layout, th, &mut pstate);
        } else {
            for &dr in &paint_rects {
                let mut clipped = canvas.with_clip(dr);
                clipped.fill_rect(dr, th.surface_primary);
                paint_tree(&mut clipped, atlas, tree, &self.layout, th, &mut pstate);
            }
        }

        self.prev_damage = damage.clone();
        damage
    }

    /// Process one [`UiEvent`] against `tree` and the most recent [`LayoutTree`].
    pub fn handle_event<M: Clone>(
        &mut self,
        ev: UiEvent,
        tree: &Node<M>,
        now_ns: u64,
        mut clipboard_get: impl FnMut() -> Option<String>,
    ) -> KitOutcome<M> {
        let mut out = KitOutcome { cursor: self.desired_cursor, ..KitOutcome::default() };

        match ev {
            UiEvent::PointerMove { x, y, .. } => {
                self.last_pointer = (x, y);
                if let Some(sid) = self.active_slider_drag {
                    if let (Some(lb), Some(node)) = (self.layout.find(sid), find_node(tree, sid))
                        && let Widget::Slider { on_change, .. } = &node.widget
                        && let Some(sl) = self.sliders.get_mut(&sid)
                        && let SliderEvent::Changed(v) = sl.pointer_move(x, y, lb.rect)
                    {
                        out.redraw = true;
                        if let Some(cb) = on_change {
                            out.messages.push(cb(v));
                        }
                    }
                    return out;
                }
                if let Some(sbid) = self.active_scrollbar_drag {
                    if let Some(lb) = self.layout.find(sbid)
                        && let Some(sb) = self.scrollbars.get_mut(&sbid)
                        && matches!(sb.pointer_move(x, y, lb.scrollbar_rect), ScrollbarEvent::Scrolled(_))
                    {
                        out.redraw = true;
                    }
                    return out;
                }
                if let Some(tid) = self.active_text_drag {
                    if let (Some(lb), Some(node)) = (self.layout.find(tid), find_node(tree, tid)) {
                        let secure = matches!(node.widget, Widget::TextField { secure: true, .. });
                        if let Some(ti) = self.text_inputs.get_mut(&tid)
                            && ti.pointer_move_masked(x, y, lb.rect, secure)
                        {
                            out.redraw = true;
                        }
                    }
                    return out;
                }

                let hit = self.hit_test(tree, x, y);
                let next_hov = hit.map(|h| h.node_id);
                let next_sub = hit.and_then(|h| h.sub.map(|s| (h.node_id, s)));
                let next_cur = hit.map_or(Cursor::Default, |h| h.cursor);
                if next_hov != self.hovered || next_sub != self.hovered_sub {
                    self.hovered = next_hov;
                    self.hovered_sub = next_sub;
                    out.redraw = true;
                }
                self.desired_cursor = next_cur;
                out.cursor = next_cur;
            }
            UiEvent::PointerLeave => {
                if self.hovered.is_some() || self.hovered_sub.is_some() {
                    self.hovered = None;
                    self.hovered_sub = None;
                    out.redraw = true;
                }
                self.desired_cursor = Cursor::Default;
                out.cursor = Cursor::Default;
            }
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => {
                self.last_pointer = (x, y);
                // Scrollbar thumb/track hit takes priority over underlying scroll child.
                if let Some(sbid) = self.hit_test_scrollbar(x, y)
                    && let Some(lb) = self.layout.find(sbid)
                    && let Some(sb) = self.scrollbars.get_mut(&sbid)
                {
                    let ev = sb.pointer_down(x, y, lb.scrollbar_rect);
                    if sb.dragging {
                        self.active_scrollbar_drag = Some(sbid);
                    }
                    if matches!(ev, ScrollbarEvent::Scrolled(_)) || sb.dragging {
                        out.redraw = true;
                    }
                    return out;
                }

                let hit = self.hit_test(tree, x, y);
                let Some(hit) = hit else {
                    if self.focused.take().is_some() {
                        out.redraw = true;
                    }
                    return out;
                };

                self.hovered = Some(hit.node_id);
                self.hovered_sub = hit.sub.map(|s| (hit.node_id, s));
                self.pressed = Some(hit.node_id);
                self.pressed_sub = self.hovered_sub;
                out.redraw = true;

                let Some(node) = find_node(tree, hit.node_id) else { return out };
                let Some(lb) = self.layout.find(hit.node_id) else { return out };
                let lb_rect = lb.rect;

                if self.focus_order.contains(&hit.node_id) {
                    self.focused = Some(hit.node_id);
                }

                match &node.widget {
                    Widget::Slider { disabled, on_change, .. } if !*disabled => {
                        if let Some(sl) = self.sliders.get_mut(&hit.node_id)
                            && let SliderEvent::Changed(v) = sl.pointer_down(x, y, lb_rect)
                        {
                            self.active_slider_drag = Some(hit.node_id);
                            if let Some(cb) = on_change {
                                out.messages.push(cb(v));
                            }
                        }
                    }
                    Widget::TextField { disabled, secure, .. } if !*disabled => {
                        let ti = self.text_inputs.entry(hit.node_id).or_insert_with(|| TextInputState::new(512));
                        ti.pointer_down_masked(x, y, lb_rect, now_ns, 0, *secure);
                        if ti.dragging {
                            self.active_text_drag = Some(hit.node_id);
                        }
                    }
                    _ => {}
                }
            }
            UiEvent::PointerButton { button: 1, pressed: false, x, y, .. } => {
                self.last_pointer = (x, y);
                if let Some(sid) = self.active_slider_drag.take() {
                    if let (Some(lb), Some(node)) = (self.layout.find(sid), find_node(tree, sid))
                        && let Widget::Slider { on_change, .. } = &node.widget
                        && let Some(sl) = self.sliders.get_mut(&sid)
                        && let SliderEvent::Committed(v) = sl.pointer_up(x, y, lb.rect)
                    {
                        out.redraw = true;
                        if let Some(cb) = on_change {
                            out.messages.push(cb(v));
                        }
                    }
                    self.pressed = None;
                    self.pressed_sub = None;
                    return out;
                }
                if let Some(sbid) = self.active_scrollbar_drag.take() {
                    if let Some(lb) = self.layout.find(sbid)
                        && let Some(sb) = self.scrollbars.get_mut(&sbid)
                    {
                        sb.pointer_up(x, y, lb.scrollbar_rect);
                    }
                    self.pressed = None;
                    self.pressed_sub = None;
                    out.redraw = true;
                    return out;
                }
                if let Some(tid) = self.active_text_drag.take() {
                    if let Some(ti) = self.text_inputs.get_mut(&tid) {
                        ti.pointer_up();
                    }
                    self.pressed = None;
                    self.pressed_sub = None;
                    out.redraw = true;
                    return out;
                }

                let prev_press = self.pressed.take();
                let prev_sub = self.pressed_sub.take();
                let hit = self.hit_test(tree, x, y);
                self.hovered = hit.map(|h| h.node_id);
                self.hovered_sub = hit.and_then(|h| h.sub.map(|s| (h.node_id, s)));
                if prev_press.is_some() {
                    out.redraw = true;
                }

                if let (Some(pid), Some(h)) = (prev_press, hit)
                    && pid == h.node_id
                    && prev_sub == h.sub.map(|s| (h.node_id, s))
                {
                    self.activate_target(tree, pid, h.sub, &mut out);
                }
            }
            UiEvent::PointerWheel { dy, dy_120, .. } => {
                let eff_dy = if dy != 0 {
                    dy
                } else if dy_120 != 0 {
                    (dy_120 as i32) / 120
                } else {
                    0
                };
                let eff_dy = if eff_dy == 0 && dy_120 != 0 { if dy_120 > 0 { 1 } else { -1 } } else { eff_dy };
                if eff_dy == 0 {
                    return out;
                }
                let (px, py) = self.last_pointer;
                // First check hovered Slider, otherwise innermost Scroll/Table containing pointer.
                if let Some(hid) = self.hovered
                    && let Some(node) = find_node(tree, hid)
                    && let Widget::Slider { disabled, on_change, .. } = &node.widget
                    && !*disabled
                    && let Some(sl) = self.sliders.get_mut(&hid)
                    && let SliderEvent::Changed(v) = sl.wheel(eff_dy)
                {
                    out.redraw = true;
                    if let Some(cb) = on_change {
                        out.messages.push(cb(v));
                    }
                    return out;
                }
                if let Some(sbid) = self.find_scrollable_at(tree, px, py)
                    && let Some(sb) = self.scrollbars.get_mut(&sbid)
                    && matches!(sb.wheel(eff_dy, 36), ScrollbarEvent::Scrolled(_))
                {
                    out.redraw = true;
                }
            }
            UiEvent::Text { .. } => {
                if let Some(s) = ev.text_str()
                    && let Some(fid) = self.focused
                    && let Some(node) = find_node(tree, fid)
                    && let Widget::TextField { disabled, on_change, .. } = &node.widget
                    && !*disabled
                {
                    let ti = self.text_inputs.entry(fid).or_insert_with(|| TextInputState::new(512));
                    if ti.insert_text(s) {
                        out.redraw = true;
                        if let Some(cb) = on_change {
                            out.messages.push(cb(ti.text.clone()));
                        }
                    }
                }
            }
            UiEvent::Key { usage, mods, pressed: true, ch: ev_ch, .. } => {
                // Escape dismisses topmost Sheet if present.
                if usage == KEY_ESC
                    && let Some(msg) = find_sheet_cancel(tree)
                {
                    out.messages.push(msg);
                    out.redraw = true;
                    return out;
                }
                // Tab / Shift+Tab cycles keyboard focus through `focus_order`.
                if usage == KEY_TAB {
                    if !self.focus_order.is_empty() {
                        let back = (mods & MOD_SHIFT) != 0;
                        let next = match self.focused.and_then(|f| self.focus_order.iter().position(|&id| id == f)) {
                            Some(pos) if back => {
                                if pos == 0 {
                                    self.focus_order.len() - 1
                                } else {
                                    pos - 1
                                }
                            }
                            Some(pos) => (pos + 1) % self.focus_order.len(),
                            None if back => self.focus_order.len() - 1,
                            None => 0,
                        };
                        self.focused = Some(self.focus_order[next]);
                        out.redraw = true;
                    }
                    return out;
                }

                let Some(fid) = self.focused else { return out };
                let Some(node) = find_node(tree, fid) else { return out };
                match &node.widget {
                    Widget::TextField { disabled, on_change, on_submit, .. } if !*disabled => {
                        let ch = char::from_u32(ev_ch)
                            .filter(|&c| c != '\0')
                            .or_else(|| hid_usage_to_ascii(usage, (mods & MOD_SHIFT) != 0))
                            .unwrap_or('\0');
                        let ti = self.text_inputs.entry(fid).or_insert_with(|| TextInputState::new(512));
                        match ti.handle_key(usage, mods, ch) {
                            TextInputAction::Changed => {
                                out.redraw = true;
                                if let Some(cb) = on_change {
                                    out.messages.push(cb(ti.text.clone()));
                                }
                            }
                            TextInputAction::Submit => {
                                if let Some(cb) = on_submit {
                                    out.messages.push(cb(ti.text.clone()));
                                }
                            }
                            TextInputAction::Copy(text) => {
                                out.clipboard_set = Some(text);
                            }
                            TextInputAction::Cut(text) => {
                                out.clipboard_set = Some(text);
                                out.redraw = true;
                                if let Some(cb) = on_change {
                                    out.messages.push(cb(ti.text.clone()));
                                }
                            }
                            TextInputAction::RequestPaste => {
                                if let Some(clip) = clipboard_get()
                                    && ti.insert_text(&clip)
                                {
                                    out.redraw = true;
                                    if let Some(cb) = on_change {
                                        out.messages.push(cb(ti.text.clone()));
                                    }
                                }
                            }
                            TextInputAction::None => {
                                out.redraw = true;
                            }
                        }
                    }
                    Widget::Slider { disabled, min, max, on_change, .. } if !*disabled => {
                        let step = ((*max - *min) / 20).max(1);
                        if let Some(sl) = self.sliders.get_mut(&fid)
                            && let SliderEvent::Changed(v) = sl.key(usage, step)
                        {
                            out.redraw = true;
                            if let Some(cb) = on_change {
                                out.messages.push(cb(v));
                            }
                        }
                    }
                    Widget::Stepper { value, min, max, step, disabled, on_change, .. } if !*disabled => {
                        let next = match usage {
                            KEY_LEFT | KEY_DOWN => Some((*value - *step).max(*min)),
                            KEY_RIGHT | KEY_UP => Some((*value + *step).min(*max)),
                            _ => None,
                        };
                        if let Some(v) = next
                            && v != *value
                            && let Some(cb) = on_change
                        {
                            out.messages.push(cb(v));
                            out.redraw = true;
                        }
                    }
                    Widget::SegmentedControl { options, selected, disabled, on_select } if !*disabled && !options.is_empty() => {
                        let next = match usage {
                            KEY_LEFT => Some(selected.saturating_sub(1)),
                            KEY_RIGHT => Some((*selected + 1).min(options.len() - 1)),
                            _ => None,
                        };
                        if let Some(i) = next
                            && i != *selected
                            && let Some(cb) = on_select
                        {
                            out.messages.push(cb(i));
                            out.redraw = true;
                        }
                    }
                    Widget::Tabs { labels, active, on_select } if !labels.is_empty() => {
                        let next = match usage {
                            KEY_LEFT => Some(active.saturating_sub(1)),
                            KEY_RIGHT => Some((*active + 1).min(labels.len() - 1)),
                            _ => None,
                        };
                        if let Some(i) = next
                            && i != *active
                            && let Some(cb) = on_select
                        {
                            out.messages.push(cb(i));
                            out.redraw = true;
                        }
                    }
                    Widget::Table { rows, selected, .. } if !rows.is_empty() => match usage {
                        KEY_UP => {
                            let idx = selected.map_or(0, |s| s.saturating_sub(1));
                            if let Some(msg) = rows.get(idx).and_then(|r| r.on_select.clone()) {
                                out.messages.push(msg);
                                out.redraw = true;
                            }
                        }
                        KEY_DOWN => {
                            let idx = selected.map_or(0, |s| (s + 1).min(rows.len() - 1));
                            if let Some(msg) = rows.get(idx).and_then(|r| r.on_select.clone()) {
                                out.messages.push(msg);
                                out.redraw = true;
                            }
                        }
                        KEY_ENTER | KEY_KP_ENTER => {
                            if let Some(sel) = *selected
                                && let Some(msg) = rows.get(sel).and_then(|r| r.on_activate.clone().or_else(|| r.on_select.clone()))
                            {
                                out.messages.push(msg);
                                out.redraw = true;
                            }
                        }
                        _ => {}
                    },
                    _ => {
                        if usage == KEY_ENTER || usage == KEY_KP_ENTER || usage == KEY_SPACE {
                            self.activate_target(tree, fid, None, &mut out);
                        }
                    }
                }
            }
            UiEvent::A11yPerform { node_id, action } => {
                let target = self.a11y_map.iter().find(|(aid, _)| *aid == node_id).map(|(_, t)| *t);
                let Some(target) = target else { return out };
                let act = A11yAction::from_raw(action);
                match target {
                    A11yTarget::Node(nid) => match act {
                        A11yAction::Focus => {
                            self.focused = Some(nid);
                            out.redraw = true;
                        }
                        A11yAction::Activate => {
                            self.focused = Some(nid);
                            self.activate_target(tree, nid, None, &mut out);
                        }
                        A11yAction::Increment => self.step_target(tree, nid, 1, &mut out),
                        A11yAction::Decrement => self.step_target(tree, nid, -1, &mut out),
                        A11yAction::ScrollUp => {
                            if let Some(sb) = self.scrollbars.get_mut(&nid)
                                && matches!(sb.wheel(3, 36), ScrollbarEvent::Scrolled(_))
                            {
                                out.redraw = true;
                            }
                        }
                        A11yAction::ScrollDown => {
                            if let Some(sb) = self.scrollbars.get_mut(&nid)
                                && matches!(sb.wheel(-3, 36), ScrollbarEvent::Scrolled(_))
                            {
                                out.redraw = true;
                            }
                        }
                        A11yAction::Dismiss => {
                            if let Some(msg) = find_sheet_cancel(tree) {
                                out.messages.push(msg);
                                out.redraw = true;
                            }
                        }
                        _ => {}
                    },
                    A11yTarget::Sub(nid, sub) => match act {
                        A11yAction::Focus => {
                            self.focused = Some(nid);
                            out.redraw = true;
                        }
                        A11yAction::Activate => {
                            self.focused = Some(nid);
                            self.activate_target(tree, nid, Some(sub), &mut out);
                        }
                        _ => {}
                    },
                }
            }
            _ => {}
        }

        out
    }

    fn step_target<M: Clone>(&mut self, tree: &Node<M>, nid: NodeId, dir: i32, out: &mut KitOutcome<M>) {
        let Some(node) = find_node(tree, nid) else { return };
        match &node.widget {
            Widget::Slider { min, max, value, disabled, on_change, .. } if !*disabled => {
                let step = ((*max - *min) / 20).max(1);
                let next = if dir > 0 { value.saturating_add(step).min(*max) } else { value.saturating_sub(step).max(*min) };
                if let Some(sl) = self.sliders.get_mut(&nid) {
                    sl.set_value(next);
                }
                if let Some(cb) = on_change {
                    out.messages.push(cb(next));
                }
                out.redraw = true;
            }
            Widget::Stepper { value, min, max, step, disabled, on_change, .. } if !*disabled => {
                let next = if dir > 0 { (*value + *step).min(*max) } else { (*value - *step).max(*min) };
                if let Some(cb) = on_change {
                    out.messages.push(cb(next));
                }
                out.redraw = true;
            }
            _ => {}
        }
    }

    fn activate_target<M: Clone>(&mut self, tree: &Node<M>, nid: NodeId, sub: Option<usize>, out: &mut KitOutcome<M>) {
        let Some(node) = find_node(tree, nid) else { return };
        match &node.widget {
            Widget::Button { disabled, on_press, .. } | Widget::IconButton { disabled, on_press, .. } if !*disabled => {
                if let Some(msg) = on_press.clone() {
                    out.messages.push(msg);
                    out.redraw = true;
                }
            }
            Widget::Toggle { checked, disabled, on_change, .. } | Widget::Checkbox { checked, disabled, on_change, .. } if !*disabled => {
                if let Some(cb) = on_change {
                    out.messages.push(cb(!*checked));
                    out.redraw = true;
                }
            }
            Widget::Radio { disabled, on_select, .. } if !*disabled => {
                if let Some(msg) = on_select.clone() {
                    out.messages.push(msg);
                    out.redraw = true;
                }
            }
            Widget::Stepper { value, min, max, step, disabled, on_change, .. } if !*disabled => {
                let next = match sub {
                    Some(0) => Some((*value - *step).max(*min)),
                    Some(1) => Some((*value + *step).min(*max)),
                    _ => None,
                };
                if let Some(v) = next
                    && v != *value
                    && let Some(cb) = on_change
                {
                    out.messages.push(cb(v));
                    out.redraw = true;
                }
            }
            Widget::SegmentedControl { disabled, on_select, options, .. } if !*disabled => {
                if let (Some(i), Some(cb)) = (sub, on_select)
                    && i < options.len()
                {
                    out.messages.push(cb(i));
                    out.redraw = true;
                }
            }
            Widget::Tabs { labels, on_select, .. } => {
                if let (Some(i), Some(cb)) = (sub, on_select)
                    && i < labels.len()
                {
                    out.messages.push(cb(i));
                    out.redraw = true;
                }
            }
            Widget::Table { rows, .. } => {
                if let Some(ri) = sub
                    && let Some(row) = rows.get(ri)
                    && let Some(msg) = row.on_select.clone().or_else(|| row.on_activate.clone())
                {
                    out.messages.push(msg);
                    out.redraw = true;
                }
            }
            Widget::Sidebar { items, .. } => {
                if let Some(i) = sub
                    && let Some(msg) = items.get(i).and_then(|it| it.on_select.clone())
                {
                    out.messages.push(msg);
                    out.redraw = true;
                }
            }
            Widget::TitleBar { on_window_control, .. } => {
                if let (Some(i), Some(cb)) = (sub, on_window_control) {
                    let ctrl = match i {
                        0 => Some(WindowControl::Minimize),
                        1 => Some(WindowControl::Split),
                        2 => Some(WindowControl::Expand),
                        3 => Some(WindowControl::Close),
                        _ => None,
                    };
                    if let Some(c) = ctrl {
                        out.messages.push(cb(c));
                        out.redraw = true;
                    }
                }
            }
            Widget::Menu { items } => {
                if let Some(i) = sub
                    && let Some(it) = items.get(i)
                    && !it.disabled
                    && let Some(msg) = it.on_select.clone()
                {
                    out.messages.push(msg);
                    out.redraw = true;
                }
            }
            Widget::Sheet { on_primary, on_cancel, .. } => {
                let msg = match sub {
                    Some(1) => on_primary.clone(),
                    Some(2) => on_cancel.clone(),
                    _ => None,
                };
                if let Some(m) = msg {
                    out.messages.push(m);
                    out.redraw = true;
                }
            }
            Widget::EmptyState { on_action, .. } => {
                if let Some(m) = on_action.clone() {
                    out.messages.push(m);
                    out.redraw = true;
                }
            }
            _ => {}
        }
    }

    fn hit_test_scrollbar(&self, x: i32, y: i32) -> Option<NodeId> {
        for lb in self.layout.boxes.iter().rev() {
            if !lb.scrollbar_rect.is_empty() && lb.scrollbar_rect.contains(x, y) && lb.clip_rect.contains(x, y) {
                return Some(lb.id);
            }
        }
        None
    }

    fn find_scrollable_at<M>(&self, tree: &Node<M>, x: i32, y: i32) -> Option<NodeId> {
        let mut cursor = 0usize;
        let mut found = None;
        find_scrollable_walk(tree, &self.layout, &mut cursor, x, y, &mut found);
        found
    }

    fn hit_test<M>(&self, tree: &Node<M>, x: i32, y: i32) -> Option<Hit> {
        let mut cursor = 0usize;
        let mut best: Option<Hit> = None;
        hit_test_walk(tree, &self.layout, &self.scrollbars, &mut cursor, x, y, &mut best);
        best
    }
}

#[derive(Clone, Copy, Debug)]
struct Hit {
    node_id: NodeId,
    sub: Option<usize>,
    cursor: Cursor,
}

fn hit_test_walk<M>(
    node: &Node<M>,
    layout: &LayoutTree,
    scrollbars: &BTreeMap<NodeId, ScrollbarState>,
    cursor: &mut usize,
    x: i32,
    y: i32,
    best: &mut Option<Hit>,
) {
    let idx = *cursor;
    *cursor += 1;
    let Some(lb) = layout.boxes.get(idx) else {
        return;
    };
    let in_box = lb.rect.contains(x, y) && lb.clip_rect.contains(x, y);

    match &node.widget {
        Widget::Container { children, .. } => {
            for child in children {
                hit_test_walk(child, layout, scrollbars, cursor, x, y, best);
            }
        }
        Widget::Scroll { child } => {
            hit_test_walk(child, layout, scrollbars, cursor, x, y, best);
        }
        Widget::Card { children, .. } => {
            for child in children {
                hit_test_walk(child, layout, scrollbars, cursor, x, y, best);
            }
        }
        Widget::TitleBar { leading, trailing, show_window_controls, .. } => {
            if in_box && *show_window_controls {
                for (i, &r) in lb.sub_rects.iter().enumerate() {
                    if r.contains(x, y) {
                        *best = Some(Hit { node_id: node.id, sub: Some(i), cursor: Cursor::Pointer });
                    }
                }
            }
            for child in leading {
                hit_test_walk(child, layout, scrollbars, cursor, x, y, best);
            }
            for child in trailing.iter().rev() {
                hit_test_walk(child, layout, scrollbars, cursor, x, y, best);
            }
        }
        Widget::Sheet { content, .. } => {
            if in_box {
                // Sheet scrim traps pointer hits so background widgets are never hit through a modal.
                *best = Some(Hit { node_id: node.id, sub: None, cursor: Cursor::Default });
                if let Some(&pr) = lb.sub_rects.get(1)
                    && pr.contains(x, y)
                {
                    *best = Some(Hit { node_id: node.id, sub: Some(1), cursor: Cursor::Pointer });
                } else if let Some(&cr) = lb.sub_rects.get(2)
                    && cr.contains(x, y)
                {
                    *best = Some(Hit { node_id: node.id, sub: Some(2), cursor: Cursor::Pointer });
                }
            }
            for child in content {
                hit_test_walk(child, layout, scrollbars, cursor, x, y, best);
            }
        }
        Widget::Button { disabled, .. }
        | Widget::IconButton { disabled, .. }
        | Widget::Toggle { disabled, .. }
        | Widget::Checkbox { disabled, .. }
        | Widget::Radio { disabled, .. } => {
            if in_box && !*disabled {
                *best = Some(Hit { node_id: node.id, sub: None, cursor: Cursor::Pointer });
            }
        }
        Widget::Slider { disabled, .. } => {
            if in_box && !*disabled {
                *best = Some(Hit { node_id: node.id, sub: None, cursor: Cursor::Pointer });
            }
        }
        Widget::TextField { disabled, .. } => {
            if in_box && !*disabled {
                *best = Some(Hit { node_id: node.id, sub: None, cursor: Cursor::Text });
            }
        }
        Widget::Stepper { disabled, .. } => {
            if in_box && !*disabled {
                for (i, &r) in lb.sub_rects.iter().enumerate() {
                    if r.contains(x, y) {
                        *best = Some(Hit { node_id: node.id, sub: Some(i), cursor: Cursor::Pointer });
                    }
                }
            }
        }
        Widget::SegmentedControl { disabled, .. } => {
            if in_box && !*disabled {
                for (i, &r) in lb.sub_rects.iter().enumerate() {
                    if r.contains(x, y) {
                        *best = Some(Hit { node_id: node.id, sub: Some(i), cursor: Cursor::Pointer });
                    }
                }
            }
        }
        Widget::Tabs { .. } | Widget::Sidebar { .. } | Widget::Menu { .. } => {
            if in_box {
                for (i, &r) in lb.sub_rects.iter().enumerate() {
                    if r.contains(x, y) {
                        *best = Some(Hit { node_id: node.id, sub: Some(i), cursor: Cursor::Pointer });
                    }
                }
            }
        }
        Widget::Table { rows, row_height, show_header, .. } => {
            if in_box {
                let hdr_h = if *show_header { 30 } else { 0 };
                let body_y = lb.content_rect.y + hdr_h;
                let rh = (*row_height).max(24) as i32;
                let off = scrollbars.get(&node.id).map_or(0, |s| s.offset) as i32;
                if y >= body_y {
                    let ri = ((y - body_y + off) / rh) as usize;
                    if ri < rows.len() {
                        *best = Some(Hit { node_id: node.id, sub: Some(ri), cursor: Cursor::Pointer });
                    }
                }
            }
        }
        Widget::EmptyState { on_action, .. } => {
            if in_box
                && on_action.is_some()
                && let Some(&ar) = lb.sub_rects.get(1)
                && ar.contains(x, y)
            {
                *best = Some(Hit { node_id: node.id, sub: None, cursor: Cursor::Pointer });
            }
        }
        _ => {}
    }
}

fn find_scrollable_walk<M>(node: &Node<M>, layout: &LayoutTree, cursor: &mut usize, x: i32, y: i32, found: &mut Option<NodeId>) {
    let idx = *cursor;
    *cursor += 1;
    let Some(lb) = layout.boxes.get(idx) else { return };
    if lb.rect.contains(x, y) && matches!(node.widget, Widget::Scroll { .. } | Widget::Table { .. }) {
        *found = Some(node.id);
    }
    match &node.widget {
        Widget::Container { children, .. } | Widget::Card { children, .. } => {
            for c in children {
                find_scrollable_walk(c, layout, cursor, x, y, found);
            }
        }
        Widget::Scroll { child } => find_scrollable_walk(child, layout, cursor, x, y, found),
        Widget::TitleBar { leading, trailing, .. } => {
            for c in leading {
                find_scrollable_walk(c, layout, cursor, x, y, found);
            }
            for c in trailing.iter().rev() {
                find_scrollable_walk(c, layout, cursor, x, y, found);
            }
        }
        Widget::Sheet { content, .. } => {
            for c in content {
                find_scrollable_walk(c, layout, cursor, x, y, found);
            }
        }
        _ => {}
    }
}

fn find_node<M>(root: &Node<M>, id: NodeId) -> Option<&Node<M>> {
    if root.id == id {
        return Some(root);
    }
    match &root.widget {
        Widget::Container { children, .. } | Widget::Card { children, .. } => {
            for c in children {
                if let Some(found) = find_node(c, id) {
                    return Some(found);
                }
            }
        }
        Widget::Scroll { child } => return find_node(child, id),
        Widget::TitleBar { leading, trailing, .. } => {
            for c in leading {
                if let Some(found) = find_node(c, id) {
                    return Some(found);
                }
            }
            for c in trailing {
                if let Some(found) = find_node(c, id) {
                    return Some(found);
                }
            }
        }
        Widget::Sheet { content, .. } => {
            for c in content {
                if let Some(found) = find_node(c, id) {
                    return Some(found);
                }
            }
        }
        _ => {}
    }
    None
}

fn find_sheet_cancel<M: Clone>(root: &Node<M>) -> Option<M> {
    if let Widget::Sheet { on_cancel, .. } = &root.widget {
        return on_cancel.clone();
    }
    match &root.widget {
        Widget::Container { children, .. } | Widget::Card { children, .. } => {
            for c in children.iter().rev() {
                if let Some(m) = find_sheet_cancel(c) {
                    return Some(m);
                }
            }
        }
        Widget::Scroll { child } => return find_sheet_cancel(child),
        _ => {}
    }
    None
}

/// Diff previous and current node fingerprints into exact damaged logical rectangles.
fn diff_fingerprints(prev: &[NodeFingerprint], curr: &[NodeFingerprint], viewport: Rect) -> Vec<Rect> {
    let mut raw: Vec<Rect> = Vec::new();
    let pad = 4i32; // Covers 2 px focus rings and AA edges.

    // Check every current node against its previous entry (fast O(1) index match first).
    for (idx, c) in curr.iter().enumerate() {
        let matched = prev.get(idx).filter(|p| p.id == c.id).or_else(|| prev.iter().find(|p| p.id == c.id));
        match matched {
            Some(p) if p.hash == c.hash && p.rect == c.rect => {}
            Some(p) => {
                let r1 = p.rect.inset(-pad).intersect(viewport);
                let r2 = c.rect.inset(-pad).intersect(viewport);
                if !r1.is_empty() {
                    raw.push(r1);
                }
                if !r2.is_empty() && r2 != r1 {
                    raw.push(r2);
                }
            }
            None => {
                let r = c.rect.inset(-pad).intersect(viewport);
                if !r.is_empty() {
                    raw.push(r);
                }
            }
        }
    }

    // Any removed node damages its previous rectangle.
    for p in prev {
        if !curr.iter().any(|c| c.id == p.id) {
            let r = p.rect.inset(-pad).intersect(viewport);
            if !r.is_empty() {
                raw.push(r);
            }
        }
    }

    coalesce_rects(raw, viewport)
}

/// Merge overlapping or adjacent rectangles and fall back to `[viewport]` if damage exceeds 60% of area.
fn coalesce_rects(mut rects: Vec<Rect>, viewport: Rect) -> Vec<Rect> {
    rects.retain(|r| !r.is_empty());
    if rects.is_empty() {
        return rects;
    }
    // Iteratively merge overlapping rects (bounded to <= 8 disjoint rects for compositor efficiency).
    let mut merged: Vec<Rect> = Vec::with_capacity(rects.len().min(8));
    for r in rects {
        let mut cur = r;
        let mut i = 0;
        while i < merged.len() {
            if !merged[i].inset(-2).intersect(cur).is_empty() {
                cur = cur.union(merged.remove(i));
            } else {
                i += 1;
            }
        }
        merged.push(cur);
    }
    let vp_area = (viewport.w as u64).saturating_mul(viewport.h as u64).max(1);
    let dmg_area: u64 = merged.iter().map(|r| (r.w as u64).saturating_mul(r.h as u64)).sum();
    if merged.len() > 8 || dmg_area * 100 >= vp_area * 60 {
        let mut bbox = Rect::EMPTY;
        for r in merged {
            bbox = bbox.union(r);
        }
        let bbox = bbox.intersect(viewport);
        return if bbox.is_empty() { Vec::new() } else { vec![bbox] };
    }
    merged
}
