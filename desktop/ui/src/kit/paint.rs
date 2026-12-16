//! Silica Glass retained-tree painter, automatic `silica.ui.A11y` tree builder,
//! compositor `set_regions` collector, and per-node visual fingerprint computer.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::a11y::{
    A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DECREMENT, ACTION_DISMISS, ACTION_FOCUS, ACTION_INCREMENT, ACTION_SCROLL_DOWN,
    ACTION_SCROLL_UP, Role, STATE_CHECKED, STATE_DISABLED, STATE_FOCUSED, STATE_SELECTED,
};
use crate::draw::{
    draw_elevation_shadow_outside, draw_line_aa, fill_circle, fill_rounded_rect, fill_rounded_rect_bordered, stroke_circle,
    stroke_rounded_rect,
};
use crate::font::{GlyphAtlas, draw_text, draw_text_truncated, measure_text};
use crate::gamma::{Canvas, Rect};
use crate::icons::{SvgIcon, draw_svg_icon};
use crate::math::{cos_f32, sin_f32};
use crate::tokens::{Color, Elevation, MaterialKind, Metrics, Radii, Theme, TypeRamp};
use crate::widgets::{ScrollbarState, SliderState, TextInputState, draw_scrollbar, draw_slider, draw_text_input, draw_text_input_content};

use super::layout::LayoutTree;
use super::node::{ButtonVariant, Node, NodeId, TextColor, TextOverflow, Widget};

/// One surface-local glass material region collected automatically from the widget tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectedMaterial {
    pub rect: Rect,
    pub radius: u32,
    pub kind: MaterialKind,
}

/// Compositor regions collected automatically during a kit pass (`Surface::set_regions`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedRegions {
    pub drag: Vec<Rect>,
    pub controls: Vec<Rect>,
    pub material: Vec<CollectedMaterial>,
}

/// Target inside the kit tree referenced by a published `A11yNode::id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A11yTarget {
    Node(NodeId),
    Sub(NodeId, usize),
}

/// Per-node visual state hash used for exact damaged-rectangle diffing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeFingerprint {
    pub id: NodeId,
    pub rect: Rect,
    pub hash: u64,
}

/// Retained widget state borrowed during a paint & metadata pass.
pub struct PaintState<'a> {
    pub hovered: Option<NodeId>,
    pub hovered_sub: Option<(NodeId, usize)>,
    pub pressed: Option<NodeId>,
    pub pressed_sub: Option<(NodeId, usize)>,
    pub focused: Option<NodeId>,
    /// When `true` (default in live compositor surfaces), nodes declaring a `MaterialKind`
    /// clear their backdrop to transparent so the compositor's linear-light `MaterialService`
    /// renders live glass behind them. When `false` (standalone offscreen widget canvases),
    /// kit paints a translucent themed glass fallback.
    pub compositor_glass: bool,
    pub rtl: bool,
    pub text_inputs: &'a mut BTreeMap<NodeId, TextInputState>,
    pub sliders: &'a mut BTreeMap<NodeId, SliderState>,
    pub scrollbars: &'a mut BTreeMap<NodeId, ScrollbarState>,
}

/// Metadata collected alongside painting in a single tree traversal.
#[derive(Clone, Debug, Default)]
pub struct PaintOutput {
    pub a11y: A11yTree,
    pub a11y_map: Vec<(u32, A11yTarget)>,
    pub regions: CollectedRegions,
    pub fingerprints: Vec<NodeFingerprint>,
    pub focus_order: Vec<NodeId>,
}

#[inline]
fn fnv_mix(mut h: u64, v: u64) -> u64 {
    h ^= v;
    h.wrapping_mul(0x0100_0000_01b3)
}

#[inline]
fn fnv_str(mut h: u64, s: &str) -> u64 {
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[inline]
fn fnv_rect(mut h: u64, r: Rect) -> u64 {
    h = fnv_mix(h, r.x as u64);
    h = fnv_mix(h, r.y as u64);
    h = fnv_mix(h, r.w as u64);
    fnv_mix(h, r.h as u64)
}

#[inline]
fn resolve_text_color(color: TextColor, th: &Theme) -> Color {
    match color {
        TextColor::Primary => th.text_primary,
        TextColor::Secondary => th.text_secondary,
        TextColor::Muted => th.text_muted,
        TextColor::Accent => th.accent_primary,
        TextColor::OnAccent => th.text_on_accent,
        TextColor::Ok => th.status_ok,
        TextColor::Warn => th.status_warn,
        TextColor::Danger => th.status_danger,
        TextColor::Custom(c) => c,
    }
}

fn draw_focus_ring(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, th: &Theme) {
    let outer = rect.inset(-2);
    stroke_rounded_rect(canvas, outer, radius + 2.0, Metrics::FOCUS_RING_W, th.focus_ring);
}

pub(super) fn clear_transparent(canvas: &mut Canvas<'_>, rect: Rect) {
    let phys = canvas.to_phys_rect(rect).intersect(canvas.clip).intersect(canvas.bounds());
    if phys.is_empty() {
        return;
    }
    let stride = canvas.stride as usize;
    let w = phys.w as usize;
    for y in phys.y..phys.bottom() {
        let off = (y as usize) * stride + (phys.x as usize);
        if let Some(row) = canvas.pixels.get_mut(off..off + w) {
            row.fill(0);
        }
    }
}

/// Synchronize retained widget states, compute visual fingerprints, build the complete
/// `A11yTree`, collect `CollectedRegions`, and gather `focus_order` WITHOUT touching pixels.
///
/// This allows `KitRuntime` to diff per-node fingerprints BEFORE painting and clip the
/// paint pass strictly to the damaged rectangles.
pub fn collect_metadata<M>(
    root: &Node<M>,
    layout: &LayoutTree,
    th: &Theme,
    window_title: &str,
    window_focused: bool,
    state: &mut PaintState<'_>,
) -> PaintOutput {
    let mut out = PaintOutput::default();
    let root_rect = layout.boxes.first().map_or(Rect::EMPTY, |b| b.rect);
    let win_id = out.a11y.push(
        A11yNode::new(0, Role::Window, window_title, if window_focused { "Focused" } else { "Inactive" }, root_rect)
            .with_state(if window_focused { STATE_FOCUSED } else { 0 })
            .with_actions(ACTION_FOCUS | ACTION_DISMISS),
    );
    let mut cursor = 0usize;
    let theme_seed = fnv_mix(fnv_mix(0xcbf2_9ce4_8422_2325, th.kind as u64), th.accent_primary.to_bgra_u32() as u64);
    collect_node_meta(root, layout, &mut cursor, win_id, theme_seed, state, &mut out);
    out
}

fn collect_node_meta<M>(
    node: &Node<M>,
    layout: &LayoutTree,
    cursor: &mut usize,
    parent_a11y: u32,
    theme_seed: u64,
    state: &mut PaintState<'_>,
    out: &mut PaintOutput,
) {
    let idx = *cursor;
    *cursor += 1;
    let Some(lb) = layout.boxes.get(idx) else {
        return;
    };

    // Collect automatic material regions from any node that declares `style.material`.
    if let Some(kind) = node.style.material
        && !lb.rect.is_empty()
    {
        out.regions.material.push(CollectedMaterial { rect: lb.rect, radius: node.style.radius, kind });
    }

    let is_hov = state.hovered == Some(node.id);
    let is_press = state.pressed == Some(node.id);
    let is_foc = state.focused == Some(node.id);

    let mut h = fnv_mix(theme_seed, node.id.0);
    h = fnv_rect(h, lb.rect);
    h = fnv_mix(h, (is_hov as u64) | ((is_press as u64) << 1) | ((is_foc as u64) << 2) | ((state.rtl as u64) << 3));
    if let Some(bg) = node.style.background {
        h = fnv_mix(h, bg.to_bgra_u32() as u64);
    }
    if let Some(bd) = node.style.border {
        h = fnv_mix(h, bd.to_bgra_u32() as u64);
    }
    if let Some((sid, sub)) = state.hovered_sub
        && sid == node.id
    {
        h = fnv_mix(h, 0x1000_0000 | sub as u64);
    }
    if let Some((sid, sub)) = state.pressed_sub
        && sid == node.id
    {
        h = fnv_mix(h, 0x2000_0000 | sub as u64);
    }

    let custom_name = node.a11y_name.as_deref();

    match &node.widget {
        Widget::Container { children, .. } => {
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            for child in children {
                collect_node_meta(child, layout, cursor, parent_a11y, theme_seed, state, out);
            }
        }
        Widget::Scroll { child } => {
            let sb = state.scrollbars.entry(node.id).or_insert_with(|| ScrollbarState::new(lb.scroll_content_h, lb.content_rect.h));
            sb.set_metrics(lb.scroll_content_h, lb.content_rect.h);
            h = fnv_mix(h, sb.offset as u64);
            h = fnv_mix(h, sb.content_len as u64);
            h = fnv_mix(h, (sb.hovered as u64) | ((sb.dragging as u64) << 1));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            let panel_id = out.a11y.push(
                A11yNode::new(parent_a11y, Role::Panel, custom_name.unwrap_or("Scroll Area"), "", lb.rect)
                    .with_actions(ACTION_SCROLL_UP | ACTION_SCROLL_DOWN),
            );
            out.a11y_map.push((panel_id, A11yTarget::Node(node.id)));
            collect_node_meta(child, layout, cursor, panel_id, theme_seed, state, out);
        }
        Widget::Label { text, color, .. } => {
            h = fnv_str(h, text);
            let col_tag: u64 = match color {
                TextColor::Primary => 1,
                TextColor::Secondary => 2,
                TextColor::Muted => 3,
                TextColor::Accent => 4,
                TextColor::OnAccent => 5,
                TextColor::Ok => 6,
                TextColor::Warn => 7,
                TextColor::Danger => 8,
                TextColor::Custom(c) => 0x1000_0000_0000 | (c.to_bgra_u32() as u64),
            };
            h = fnv_mix(h, col_tag);
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !text.is_empty() {
                out.a11y.push(A11yNode::new(parent_a11y, Role::Label, custom_name.unwrap_or(text.as_str()), "", lb.rect));
            }
        }
        Widget::Button { label, variant, icon, disabled, .. } => {
            h = fnv_mix(h, icon.map_or(0, |ic| ic as u64 + 1));
            h = fnv_str(h, label);
            h = fnv_mix(h, (*variant as u64) | ((*disabled as u64) << 4));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let flags = (if is_foc { STATE_FOCUSED } else { 0 })
                | (if *disabled { STATE_DISABLED } else { 0 })
                | (if *variant == ButtonVariant::SelectedSwatch { STATE_SELECTED } else { 0 });
            let actions = if *disabled { 0 } else { ACTION_ACTIVATE | ACTION_FOCUS };
            let aid = out.a11y.push(
                A11yNode::new(parent_a11y, Role::Button, custom_name.unwrap_or(label.as_str()), "", lb.rect)
                    .with_state(flags)
                    .with_actions(actions),
            );
            out.a11y_map.push((aid, A11yTarget::Node(node.id)));
        }
        Widget::IconButton { a11y_label, disabled, destructive, .. } => {
            h = fnv_mix(h, (*disabled as u64) | ((*destructive as u64) << 1));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let flags = (if is_foc { STATE_FOCUSED } else { 0 }) | (if *disabled { STATE_DISABLED } else { 0 });
            let actions = if *disabled { 0 } else { ACTION_ACTIVATE | ACTION_FOCUS };
            let aid = out.a11y.push(
                A11yNode::new(parent_a11y, Role::Button, custom_name.unwrap_or(a11y_label.as_str()), "", lb.rect)
                    .with_state(flags)
                    .with_actions(actions),
            );
            out.a11y_map.push((aid, A11yTarget::Node(node.id)));
        }
        Widget::Toggle { label, checked, disabled, .. } | Widget::Checkbox { label, checked, disabled, .. } => {
            h = fnv_str(h, label);
            h = fnv_mix(h, (*checked as u64) | ((*disabled as u64) << 1));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let flags = (if is_foc { STATE_FOCUSED } else { 0 })
                | (if *checked { STATE_CHECKED } else { 0 })
                | (if *disabled { STATE_DISABLED } else { 0 });
            let actions = if *disabled { 0 } else { ACTION_ACTIVATE | ACTION_FOCUS };
            let aid = out.a11y.push(
                A11yNode::new(
                    parent_a11y,
                    Role::Toggle,
                    custom_name.unwrap_or(label.as_str()),
                    if *checked { "On" } else { "Off" },
                    lb.rect,
                )
                .with_state(flags)
                .with_actions(actions),
            );
            out.a11y_map.push((aid, A11yTarget::Node(node.id)));
        }
        Widget::Radio { label, selected, disabled, .. } => {
            h = fnv_str(h, label);
            h = fnv_mix(h, (*selected as u64) | ((*disabled as u64) << 1));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let flags = (if is_foc { STATE_FOCUSED } else { 0 })
                | (if *selected { STATE_SELECTED | STATE_CHECKED } else { 0 })
                | (if *disabled { STATE_DISABLED } else { 0 });
            let actions = if *disabled { 0 } else { ACTION_ACTIVATE | ACTION_FOCUS };
            let aid = out.a11y.push(
                A11yNode::new(
                    parent_a11y,
                    Role::Toggle,
                    custom_name.unwrap_or(label.as_str()),
                    if *selected { "Selected" } else { "" },
                    lb.rect,
                )
                .with_state(flags)
                .with_actions(actions),
            );
            out.a11y_map.push((aid, A11yTarget::Node(node.id)));
        }
        Widget::Slider { a11y_label, min, max, value, disabled, .. } => {
            let sl = state.sliders.entry(node.id).or_insert_with(|| SliderState::new(*min, *max, *value));
            sl.min = *min;
            sl.max = (*max).max(*min);
            if !sl.dragging {
                sl.set_value(*value);
            }
            sl.set_enabled(!*disabled);
            h = fnv_mix(h, sl.value as u64);
            h = fnv_mix(h, (sl.hovered as u64) | ((sl.dragging as u64) << 1) | ((*disabled as u64) << 2));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let flags = (if is_foc { STATE_FOCUSED } else { 0 }) | (if *disabled { STATE_DISABLED } else { 0 });
            let actions = if *disabled { 0 } else { ACTION_INCREMENT | ACTION_DECREMENT | ACTION_FOCUS };
            let aid = out.a11y.push(
                A11yNode::new(parent_a11y, Role::Slider, custom_name.unwrap_or(a11y_label.as_str()), format!("{}", sl.value), lb.rect)
                    .with_state(flags)
                    .with_actions(actions),
            );
            out.a11y_map.push((aid, A11yTarget::Node(node.id)));
        }
        Widget::Stepper { a11y_label, value, disabled, .. } => {
            h = fnv_mix(h, (*value as u64) ^ ((*disabled as u64) << 33));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let flags = (if is_foc { STATE_FOCUSED } else { 0 }) | (if *disabled { STATE_DISABLED } else { 0 });
            let actions = if *disabled { 0 } else { ACTION_INCREMENT | ACTION_DECREMENT | ACTION_FOCUS };
            let aid = out.a11y.push(
                A11yNode::new(parent_a11y, Role::Slider, custom_name.unwrap_or(a11y_label.as_str()), format!("{value}"), lb.rect)
                    .with_state(flags)
                    .with_actions(actions),
            );
            out.a11y_map.push((aid, A11yTarget::Node(node.id)));
        }
        Widget::TextField { placeholder, value, secure, disabled, .. } => {
            let ti = state.text_inputs.entry(node.id).or_insert_with(|| TextInputState::new(512));
            if ti.text != *value {
                ti.set_text(value);
            }
            ti.focused = is_foc && !*disabled;
            ti.hovered = is_hov && !*disabled;
            h = fnv_str(h, &ti.text);
            h = fnv_mix(h, (ti.cursor as u64) ^ ((ti.anchor as u64) << 16) ^ ((ti.scroll_x as u64) << 32));
            h = fnv_mix(h, (*secure as u64) | ((*disabled as u64) << 1));
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let flags = (if is_foc { STATE_FOCUSED } else { 0 }) | (if *disabled { STATE_DISABLED } else { 0 });
            let actions = if *disabled { 0 } else { ACTION_FOCUS | ACTION_ACTIVATE };
            let val_str = if *secure { "" } else { ti.text.as_str() };
            let aid = out.a11y.push(
                A11yNode::new(parent_a11y, Role::TextInput, custom_name.unwrap_or(placeholder.as_str()), val_str, lb.rect)
                    .with_state(flags)
                    .with_actions(actions),
            );
            out.a11y_map.push((aid, A11yTarget::Node(node.id)));
        }
        Widget::SegmentedControl { options, selected, disabled, .. } => {
            h = fnv_mix(h, (*selected as u64) ^ ((*disabled as u64) << 32));
            for opt in options {
                h = fnv_str(h, opt);
            }
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !*disabled {
                out.focus_order.push(node.id);
            }
            let list_id = out.a11y.push(A11yNode::new(parent_a11y, Role::TabList, custom_name.unwrap_or("Options"), "", lb.rect));
            for (i, (opt, &r)) in options.iter().zip(lb.sub_rects.iter()).enumerate() {
                let flags = (if i == *selected { STATE_SELECTED } else { 0 })
                    | (if is_foc && i == *selected { STATE_FOCUSED } else { 0 })
                    | (if *disabled { STATE_DISABLED } else { 0 });
                let aid =
                    out.a11y.push(A11yNode::new(list_id, Role::Tab, opt.as_str(), "", r).with_state(flags).with_actions(if *disabled {
                        0
                    } else {
                        ACTION_ACTIVATE | ACTION_FOCUS
                    }));
                out.a11y_map.push((aid, A11yTarget::Sub(node.id, i)));
            }
        }
        Widget::Tabs { labels, active, .. } => {
            h = fnv_mix(h, *active as u64);
            for l in labels {
                h = fnv_str(h, l);
            }
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            out.focus_order.push(node.id);
            let list_id = out.a11y.push(A11yNode::new(parent_a11y, Role::TabList, custom_name.unwrap_or("Tabs"), "", lb.rect));
            for (i, (lbl, &r)) in labels.iter().zip(lb.sub_rects.iter()).enumerate() {
                let flags = (if i == *active { STATE_SELECTED } else { 0 }) | (if is_foc && i == *active { STATE_FOCUSED } else { 0 });
                let aid = out.a11y.push(
                    A11yNode::new(list_id, Role::Tab, lbl.as_str(), "", r).with_state(flags).with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
                out.a11y_map.push((aid, A11yTarget::Sub(node.id, i)));
            }
        }
        Widget::Table { rows, selected, row_height, show_header, .. } => {
            let hdr_h = if *show_header { 30 } else { 0 };
            let body_h = lb.content_rect.h.saturating_sub(hdr_h);
            let sb = state.scrollbars.entry(node.id).or_insert_with(|| ScrollbarState::new(lb.scroll_content_h, body_h));
            sb.set_metrics(lb.scroll_content_h, body_h);
            h = fnv_mix(h, sb.offset as u64);
            h = fnv_mix(h, rows.len() as u64);
            h = fnv_mix(h, selected.map_or(u64::MAX, |s| s as u64));
            for ri in lb.visible_rows.clone() {
                if let Some(row) = rows.get(ri) {
                    h = fnv_mix(h, row.id.0);
                    for cell in &row.cells {
                        h = fnv_str(h, cell);
                    }
                }
            }
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            out.focus_order.push(node.id);
            let table_id = out.a11y.push(
                A11yNode::new(parent_a11y, Role::Table, custom_name.unwrap_or("Table"), format!("{} items", rows.len()), lb.rect)
                    .with_state(if is_foc { STATE_FOCUSED } else { 0 })
                    .with_actions(ACTION_FOCUS | ACTION_SCROLL_UP | ACTION_SCROLL_DOWN),
            );
            out.a11y_map.push((table_id, A11yTarget::Node(node.id)));
            let rh = (*row_height).max(24);
            let body_y = lb.content_rect.y + hdr_h as i32;
            for ri in lb.visible_rows.clone() {
                if let Some(row) = rows.get(ri) {
                    let ry = body_y + (ri as i32 * rh as i32) - sb.offset as i32;
                    let rr = Rect::new(lb.content_rect.x, ry, lb.content_rect.w, rh).intersect(lb.content_rect);
                    if !rr.is_empty() {
                        let name = row.cells.first().map_or("", String::as_str);
                        let val = row.cells.get(1).map_or("", String::as_str);
                        let aid = out.a11y.push(
                            A11yNode::new(table_id, Role::Row, name, val, rr)
                                .with_state(if *selected == Some(ri) { STATE_SELECTED } else { 0 })
                                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                        );
                        out.a11y_map.push((aid, A11yTarget::Sub(node.id, ri)));
                    }
                }
            }
        }
        Widget::Sidebar { title, items, selected } => {
            if let Some(t) = title {
                h = fnv_str(h, t);
            }
            h = fnv_mix(h, selected.map_or(0, |s| s.0));
            for it in items {
                h = fnv_mix(h, it.id.0);
                h = fnv_str(h, &it.label);
            }
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            out.focus_order.push(node.id);
            let list_id =
                out.a11y.push(A11yNode::new(parent_a11y, Role::List, custom_name.or(title.as_deref()).unwrap_or("Sidebar"), "", lb.rect));
            for (i, (it, &r)) in items.iter().zip(lb.sub_rects.iter()).enumerate() {
                let is_sel = *selected == Some(it.id);
                let aid = out.a11y.push(
                    A11yNode::new(list_id, Role::ListItem, it.label.as_str(), it.badge.as_deref().unwrap_or(""), r)
                        .with_state(if is_sel { STATE_SELECTED } else { 0 })
                        .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
                out.a11y_map.push((aid, A11yTarget::Sub(node.id, i)));
            }
        }
        Widget::Card { title, children, .. } => {
            if let Some(t) = title {
                h = fnv_str(h, t);
            }
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            let card_id =
                out.a11y.push(A11yNode::new(parent_a11y, Role::Panel, custom_name.or(title.as_deref()).unwrap_or("Section"), "", lb.rect));
            for child in children {
                collect_node_meta(child, layout, cursor, card_id, theme_seed, state, out);
            }
        }
        Widget::TitleBar { title, subtitle, leading, trailing, show_window_controls, .. } => {
            h = fnv_str(h, title);
            if let Some(sub) = subtitle {
                h = fnv_str(h, sub);
            }
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            if !lb.drag_rect.is_empty() {
                out.regions.drag.push(lb.drag_rect);
            }
            for &cr in &lb.sub_rects {
                if !cr.is_empty() {
                    out.regions.controls.push(cr);
                }
            }
            let bar_id = out.a11y.push(A11yNode::new(parent_a11y, Role::Panel, title.as_str(), subtitle.as_deref().unwrap_or(""), lb.rect));
            for child in leading {
                let child_box_rect = layout.boxes.get(*cursor).map_or(Rect::EMPTY, |b| b.rect);
                if !child_box_rect.is_empty() {
                    out.regions.controls.push(child_box_rect);
                }
                collect_node_meta(child, layout, cursor, bar_id, theme_seed, state, out);
            }
            for child in trailing.iter().rev() {
                let child_box_rect = layout.boxes.get(*cursor).map_or(Rect::EMPTY, |b| b.rect);
                if !child_box_rect.is_empty() {
                    out.regions.controls.push(child_box_rect);
                }
                collect_node_meta(child, layout, cursor, bar_id, theme_seed, state, out);
            }
            if *show_window_controls {
                let names = ["Minimize", "Split", "Expand", "Close"];
                for (i, (&r, &nm)) in lb.sub_rects.iter().zip(names.iter()).enumerate() {
                    let aid = out.a11y.push(A11yNode::new(bar_id, Role::Button, nm, "", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                    out.a11y_map.push((aid, A11yTarget::Sub(node.id, i)));
                }
            }
        }
        Widget::Menu { items } => {
            for it in items {
                h = fnv_str(h, &it.label);
                h = fnv_mix(h, (it.disabled as u64) | ((it.destructive as u64) << 1));
            }
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            let pop_id = out
                .a11y
                .push(A11yNode::new(parent_a11y, Role::Popover, custom_name.unwrap_or("Menu"), "", lb.rect).with_actions(ACTION_DISMISS));
            out.a11y_map.push((pop_id, A11yTarget::Node(node.id)));
            for (i, (it, &r)) in items.iter().zip(lb.sub_rects.iter()).enumerate() {
                let aid = out.a11y.push(
                    A11yNode::new(pop_id, Role::Button, it.label.as_str(), it.shortcut.as_deref().unwrap_or(""), r)
                        .with_state(if it.disabled { STATE_DISABLED } else { 0 })
                        .with_actions(if it.disabled { 0 } else { ACTION_ACTIVATE | ACTION_FOCUS }),
                );
                out.a11y_map.push((aid, A11yTarget::Sub(node.id, i)));
            }
        }
        Widget::Sheet { title, body, content, primary_label, cancel_label, .. } => {
            h = fnv_str(h, title);
            h = fnv_str(h, body);
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            let dlg_r = lb.sub_rects.first().copied().unwrap_or(lb.rect);
            let dlg_id =
                out.a11y.push(A11yNode::new(parent_a11y, Role::Dialog, title.as_str(), body.as_str(), dlg_r).with_actions(ACTION_DISMISS));
            out.a11y_map.push((dlg_id, A11yTarget::Node(node.id)));
            for child in content {
                collect_node_meta(child, layout, cursor, dlg_id, theme_seed, state, out);
            }
            if let Some(&pr) = lb.sub_rects.get(1)
                && !pr.is_empty()
            {
                let aid = out
                    .a11y
                    .push(A11yNode::new(dlg_id, Role::Button, primary_label.as_str(), "", pr).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                out.a11y_map.push((aid, A11yTarget::Sub(node.id, 1)));
            }
            if let (Some(clbl), Some(&cr)) = (cancel_label.as_deref(), lb.sub_rects.get(2))
                && !cr.is_empty()
            {
                let aid = out.a11y.push(A11yNode::new(dlg_id, Role::Button, clbl, "", cr).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                out.a11y_map.push((aid, A11yTarget::Sub(node.id, 2)));
            }
        }
        Widget::ProgressBar { permille, a11y_label } => {
            h = fnv_mix(h, *permille as u64);
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            out.a11y.push(A11yNode::new(
                parent_a11y,
                Role::Badge,
                custom_name.unwrap_or(a11y_label.as_str()),
                format!("{}%", (*permille).min(1000) / 10),
                lb.rect,
            ));
        }
        Widget::Spinner { phase_deg, a11y_label, .. } => {
            h = fnv_mix(h, *phase_deg as u64);
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            out.a11y.push(A11yNode::new(parent_a11y, Role::Badge, custom_name.unwrap_or(a11y_label.as_str()), "Loading", lb.rect));
        }
        Widget::Tooltip { text } => {
            h = fnv_str(h, text);
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            out.a11y.push(A11yNode::new(parent_a11y, Role::Badge, text.as_str(), "", lb.rect));
        }
        Widget::EmptyState { title, message, action_label, .. } => {
            h = fnv_str(h, title);
            h = fnv_str(h, message);
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
            let pid = out.a11y.push(A11yNode::new(parent_a11y, Role::Panel, title.as_str(), message.as_str(), lb.rect));
            if let (Some(albl), Some(&ar)) = (action_label.as_deref(), lb.sub_rects.get(1))
                && !ar.is_empty()
            {
                let aid = out.a11y.push(A11yNode::new(pid, Role::Button, albl, "", ar).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                out.a11y_map.push((aid, A11yTarget::Node(node.id)));
            }
        }
        Widget::Spacer | Widget::Divider => {
            out.fingerprints.push(NodeFingerprint { id: node.id, rect: lb.rect, hash: h });
        }
    }
}

/// Paint the declarative widget tree into `canvas` using the precomputed [`LayoutTree`] and
/// active [`Theme`]. Nodes completely outside `canvas.clip` are skipped automatically.
pub fn paint_tree<M>(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    root: &Node<M>,
    layout: &LayoutTree,
    th: &Theme,
    state: &mut PaintState<'_>,
) {
    let mut cursor = 0usize;
    let palette;
    let th = if root.style.material == Some(MaterialKind::Popover) {
        palette = super::glass::palette(th);
        &palette
    } else {
        th
    };
    paint_node(canvas, atlas, root, layout, &mut cursor, th, state);
}

fn paint_node<M>(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    node: &Node<M>,
    layout: &LayoutTree,
    cursor: &mut usize,
    th: &Theme,
    state: &mut PaintState<'_>,
) {
    let idx = *cursor;
    *cursor += 1;
    let Some(lb) = layout.boxes.get(idx) else {
        return;
    };

    let phys_bounds = canvas.to_phys_rect(lb.rect.inset(-32));
    let visible = !phys_bounds.intersect(canvas.clip).is_empty();

    let is_hov = state.hovered == Some(node.id);
    let is_press = state.pressed == Some(node.id);
    let is_foc = state.focused == Some(node.id);

    // Paint box-level elevation, material, background, and border when present.
    if visible && !lb.rect.is_empty() {
        let rad = (node.style.radius as f32).min((lb.rect.w.min(lb.rect.h) as f32) * 0.5);
        if node.style.elevation != Elevation::Level0 {
            draw_elevation_shadow_outside(canvas, lb.rect, rad, node.style.elevation, th.kind.is_dark());
        }
        if node.style.material.is_some() {
            if state.compositor_glass {
                clear_transparent(canvas, lb.rect);
            }
            if node.style.material == Some(MaterialKind::Popover) && matches!(node.widget, Widget::Container { .. }) {
                let fill = th.glass_fill.with_alpha(if state.compositor_glass { 86 } else { 199 });
                fill_rounded_rect(canvas, lb.rect, rad, fill);
                stroke_rounded_rect(canvas, lb.rect, rad, 1., th.glass_rim_top);
            } else if !state.compositor_glass {
                fill_rounded_rect(canvas, lb.rect, rad, th.glass_fill);
            }
        }
        match (node.style.background, node.style.border) {
            (Some(bg), Some(bd)) => fill_rounded_rect_bordered(canvas, lb.rect, rad, bg, bd, 1.0),
            (Some(bg), None) => fill_rounded_rect(canvas, lb.rect, rad, bg),
            (None, Some(bd)) => stroke_rounded_rect(canvas, lb.rect, rad, 1.0, bd),
            (None, None) => {}
        }
    }

    match &node.widget {
        Widget::Container { children, .. } => {
            for child in children {
                paint_node(canvas, atlas, child, layout, cursor, th, state);
            }
        }
        Widget::Scroll { child } => {
            {
                let mut clipped = canvas.with_clip(lb.content_rect);
                paint_node(&mut clipped, atlas, child, layout, cursor, th, state);
            }
            if visible
                && !lb.scrollbar_rect.is_empty()
                && let Some(sb) = state.scrollbars.get(&node.id)
            {
                draw_scrollbar(canvas, lb.scrollbar_rect, sb, th);
            }
        }
        Widget::Label { text, style, color, overflow } => {
            if !visible || lb.content_rect.is_empty() || text.is_empty() {
                return;
            }
            let fg = resolve_text_color(*color, th);
            match overflow {
                TextOverflow::Wrap => {
                    let mut y = lb.content_rect.y;
                    let lh = style.line_height.max(style.size_px as u32) as i32;
                    for line in &lb.wrapped_lines {
                        let x = if state.rtl {
                            let (lw, _) = measure_text(style.family, style.size_px, style.weight, line);
                            lb.content_rect.right().saturating_sub(lw as i32).max(lb.content_rect.x)
                        } else {
                            lb.content_rect.x
                        };
                        draw_text(canvas, atlas, x, y, style.family, style.size_px, style.weight, fg, line);
                        y += lh;
                    }
                }
                TextOverflow::Ellipsis => {
                    let (tw, th_px) = measure_text(style.family, style.size_px, style.weight, text);
                    let ty = lb.content_rect.y + ((lb.content_rect.h as i32 - th_px as i32) / 2).max(0);
                    let x = if state.rtl && tw < lb.content_rect.w { lb.content_rect.right() - tw as i32 } else { lb.content_rect.x };
                    draw_text_truncated(canvas, atlas, x, ty, lb.content_rect.w, style.family, style.size_px, style.weight, fg, text);
                }
                TextOverflow::Clip => {
                    let (_, th_px) = measure_text(style.family, style.size_px, style.weight, text);
                    let ty = lb.content_rect.y + ((lb.content_rect.h as i32 - th_px as i32) / 2).max(0);
                    let mut clipped = canvas.with_clip(lb.content_rect);
                    draw_text(&mut clipped, atlas, lb.content_rect.x, ty, style.family, style.size_px, style.weight, fg, text);
                }
            }
        }
        Widget::Button { label, icon, variant, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let rad = (node.style.radius as f32).min((lb.rect.h as f32) * 0.5);
            let (bg, bd, fg) = if *disabled {
                (th.disabled_fill, th.glass_border, th.disabled_text)
            } else {
                match variant {
                    ButtonVariant::Swatch | ButtonVariant::SelectedSwatch => {
                        let selected = *variant == ButtonVariant::SelectedSwatch;
                        let r = lb.rect;
                        if selected || is_hov || is_press {
                            stroke_rounded_rect(canvas, r.inset(-2), rad + 2., if selected { 2. } else { 1. }, th.text_primary);
                        }
                        if selected {
                            draw_svg_icon(canvas, SvgIcon::Check, r.inset(4), th.text_on_accent);
                        }
                        if is_foc {
                            draw_focus_ring(canvas, r.inset(-2), rad + 2., th);
                        }
                        return;
                    }
                    ButtonVariant::CommandRow => {
                        if is_press || is_hov {
                            fill_rounded_rect(canvas, lb.rect, rad, th.accent_primary.with_alpha(if is_press { 56 } else { 24 }));
                        }
                        if let Some(ic) = icon {
                            let side = lb.rect.h.saturating_sub(12).min(36);
                            let x = if state.rtl { lb.rect.right() - 10 - side as i32 } else { lb.rect.x + 10 };
                            let tile = Rect::new(x, lb.rect.y + 6, side, side);
                            fill_rounded_rect(canvas, tile, 10., th.surface_elevated.with_alpha(180));
                            draw_svg_icon(canvas, *ic, tile.inset(6), th.accent_primary);
                        }
                        if is_foc {
                            draw_focus_ring(canvas, lb.rect, rad, th);
                        }
                        return;
                    }
                    ButtonVariant::Emblem => {
                        fill_rounded_rect(
                            canvas,
                            lb.rect,
                            rad,
                            if is_press {
                                th.selection_bg
                            } else if is_hov {
                                th.accent_tint
                            } else {
                                th.surface_elevated.with_alpha(180)
                            },
                        );
                        if let Some(ic) = icon {
                            draw_svg_icon(canvas, *ic, lb.rect.inset(6), th.accent_primary);
                        }
                        if is_foc {
                            draw_focus_ring(canvas, lb.rect, rad, th);
                        }
                        return;
                    }
                    ButtonVariant::Soft | ButtonVariant::Caution => {
                        let warning = *variant == ButtonVariant::Caution;
                        let hue = if warning { th.status_danger } else { th.accent_primary };
                        let fill = if is_press {
                            hue.with_alpha(60)
                        } else if is_hov {
                            hue.with_alpha(36)
                        } else if warning {
                            hue.with_alpha(18)
                        } else {
                            th.surface_elevated.with_alpha(183)
                        };
                        let ink = if !warning {
                            th.text_primary
                        } else if th.kind.is_dark() {
                            Color::rgb(255, 165, 167)
                        } else {
                            Color::rgb(158, 32, 48)
                        };
                        (fill, Color::rgba(0, 0, 0, 0), ink)
                    }
                    ButtonVariant::Primary => {
                        let fill = if is_press {
                            th.accent_pressed
                        } else if is_hov {
                            th.accent_hover
                        } else {
                            th.accent_primary
                        };
                        (fill, Color::rgba(0, 0, 0, 0), th.text_on_accent)
                    }
                    ButtonVariant::Secondary => {
                        let fill = if is_press {
                            th.accent_tint
                        } else if is_hov {
                            Color::composite_over(th.accent_tint, th.surface_elevated)
                        } else {
                            th.surface_elevated
                        };
                        let border = if is_hov || is_press { th.accent_primary } else { th.glass_border };
                        (fill, border, th.text_primary)
                    }
                    ButtonVariant::Plain => {
                        let fill = if is_press {
                            th.selection_bg
                        } else if is_hov {
                            th.accent_tint
                        } else {
                            Color::rgba(0, 0, 0, 0)
                        };
                        (fill, Color::rgba(0, 0, 0, 0), th.accent_primary)
                    }
                    ButtonVariant::Destructive => {
                        let fill = if is_press {
                            Color::composite_over(Color::rgba(0, 0, 0, 48), th.status_danger)
                        } else if is_hov {
                            Color::composite_over(Color::rgba(0, 0, 0, 24), th.status_danger)
                        } else {
                            th.status_danger
                        };
                        (fill, Color::rgba(0, 0, 0, 0), th.text_on_accent)
                    }
                }
            };
            if bg.a > 0 || bd.a > 0 {
                fill_rounded_rect_bordered(canvas, lb.rect, rad, bg, bd, 1.0);
            }
            if is_foc && !*disabled {
                draw_focus_ring(canvas, lb.rect, rad, th);
            }
            let ts = TypeRamp::BODY_MEDIUM;
            let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, label);
            let icon_space = if icon.is_some() { 16 + 6 } else { 0 };
            let total_w = (tw + icon_space).min(lb.rect.w.saturating_sub(12));
            let start_x = lb.rect.x + ((lb.rect.w.saturating_sub(total_w)) / 2) as i32;
            let ty = lb.rect.y + ((lb.rect.h as i32 - th_px as i32) / 2);
            if let Some(ic) = icon {
                let ix = if state.rtl { start_x + total_w.saturating_sub(16) as i32 } else { start_x };
                let iy = lb.rect.y + ((lb.rect.h.saturating_sub(16)) / 2) as i32;
                draw_svg_icon(canvas, *ic, Rect::new(ix, iy, 16, 16), fg);
                let tx = if state.rtl { start_x } else { start_x + 22 };
                draw_text_truncated(canvas, atlas, tx, ty, total_w.saturating_sub(22), ts.family, ts.size_px, ts.weight, fg, label);
            } else {
                draw_text_truncated(canvas, atlas, start_x, ty, lb.rect.w.saturating_sub(12), ts.family, ts.size_px, ts.weight, fg, label);
            }
        }
        Widget::IconButton { icon, circular, destructive, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let rad = if *circular { (lb.rect.w.min(lb.rect.h) as f32) * 0.5 } else { Radii::CONTROL as f32 };
            let (bg, fg) = if *disabled {
                (Color::rgba(0, 0, 0, 0), th.disabled_text)
            } else if *destructive {
                let fill = if is_press {
                    th.status_danger
                } else if is_hov {
                    Color::rgba(th.status_danger.r, th.status_danger.g, th.status_danger.b, 36)
                } else {
                    Color::rgba(0, 0, 0, 0)
                };
                let fg = if is_press {
                    th.text_on_accent
                } else if is_hov {
                    th.status_danger
                } else {
                    th.text_secondary
                };
                (fill, fg)
            } else {
                let fill = if is_press {
                    th.selection_bg
                } else if is_hov {
                    th.accent_tint
                } else {
                    Color::rgba(0, 0, 0, 0)
                };
                let fg = if is_hov || is_press { th.accent_primary } else { th.text_primary };
                (fill, fg)
            };
            if bg.a > 0 {
                fill_rounded_rect(canvas, lb.rect, rad, bg);
            }
            if is_foc && !*disabled {
                draw_focus_ring(canvas, lb.rect, rad, th);
            }
            let ic_sz = 16u32.min(lb.rect.w.saturating_sub(6)).min(lb.rect.h.saturating_sub(6));
            let ir = Rect::new(
                lb.rect.x + ((lb.rect.w.saturating_sub(ic_sz)) / 2) as i32,
                lb.rect.y + ((lb.rect.h.saturating_sub(ic_sz)) / 2) as i32,
                ic_sz,
                ic_sz,
            );
            draw_svg_icon(canvas, *icon, ir, fg);
        }
        Widget::Toggle { label, checked, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let pill_w = 42u32;
            let pill_h = 24u32;
            let pill_y = lb.rect.y + ((lb.rect.h.saturating_sub(pill_h)) / 2) as i32;
            let trailing = node.style.align == super::node::Align::End;
            let pill_x = if state.rtl ^ trailing { lb.rect.right() - pill_w as i32 } else { lb.rect.x };
            let pill = Rect::new(pill_x, pill_y, pill_w, pill_h);
            let track_col = if *disabled {
                th.disabled_fill
            } else if *checked {
                if is_press {
                    th.accent_pressed
                } else if is_hov {
                    th.accent_hover
                } else {
                    th.accent_primary
                }
            } else if is_hov {
                Color::composite_over(th.accent_tint, th.slider_track)
            } else {
                th.slider_track
            };
            fill_rounded_rect(canvas, pill, (pill_h as f32) * 0.5, track_col);
            if is_foc && !*disabled {
                draw_focus_ring(canvas, pill, (pill_h as f32) * 0.5, th);
            }
            let knob_r = 9.0f32;
            let on_right = *checked ^ state.rtl;
            let knob_cx = if on_right { (pill.right() as f32) - 12.0 } else { (pill.x as f32) + 12.0 };
            let knob_cy = (pill.y as f32) + (pill_h as f32) * 0.5;
            fill_circle(canvas, knob_cx, knob_cy + 1.0, knob_r, Color::rgba(0, 0, 0, 38));
            fill_circle(canvas, knob_cx, knob_cy, knob_r, if *disabled { th.surface_elevated } else { Color::rgb(255, 255, 255) });

            if !label.is_empty() {
                let ts = TypeRamp::BODY;
                let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, label);
                let ty = lb.rect.y + ((lb.rect.h as i32 - th_px as i32) / 2);
                let fg = if *disabled { th.disabled_text } else { th.text_primary };
                let avail_w = lb.rect.w.saturating_sub(pill_w + 10);
                let tx = match (trailing, state.rtl) {
                    (true, false) => lb.rect.x,
                    (true, true) => lb.rect.right() - tw.min(avail_w) as i32,
                    (false, true) => pill.x - 10 - tw.min(avail_w) as i32,
                    (false, false) => pill.right() + 10,
                };
                draw_text_truncated(canvas, atlas, tx, ty, avail_w, ts.family, ts.size_px, ts.weight, fg, label);
            }
        }
        Widget::Checkbox { label, checked, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let sz = 18u32;
            let by = lb.rect.y + ((lb.rect.h.saturating_sub(sz)) / 2) as i32;
            let bx = if state.rtl { lb.rect.right() - sz as i32 } else { lb.rect.x };
            let box_r = Rect::new(bx, by, sz, sz);
            let (bg, bd) = if *disabled {
                (th.disabled_fill, th.glass_border)
            } else if *checked {
                (if is_hov { th.accent_hover } else { th.accent_primary }, Color::rgba(0, 0, 0, 0))
            } else {
                (th.surface_primary, if is_hov { th.accent_primary } else { th.slider_track })
            };
            fill_rounded_rect_bordered(canvas, box_r, 5.0, bg, bd, 1.5);
            if is_foc && !*disabled {
                draw_focus_ring(canvas, box_r, 5.0, th);
            }
            if *checked {
                draw_svg_icon(canvas, SvgIcon::Check, box_r.inset(2), if *disabled { th.disabled_text } else { th.text_on_accent });
            }
            if !label.is_empty() {
                let ts = TypeRamp::BODY;
                let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, label);
                let ty = lb.rect.y + ((lb.rect.h as i32 - th_px as i32) / 2);
                let fg = if *disabled { th.disabled_text } else { th.text_primary };
                let avail_w = lb.rect.w.saturating_sub(sz + 8);
                let tx = if state.rtl { box_r.x - 8 - (tw.min(avail_w) as i32) } else { box_r.right() + 8 };
                draw_text_truncated(canvas, atlas, tx, ty, avail_w, ts.family, ts.size_px, ts.weight, fg, label);
            }
        }
        Widget::Radio { label, selected, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let sz = 18u32;
            let by = lb.rect.y + ((lb.rect.h.saturating_sub(sz)) / 2) as i32;
            let bx = if state.rtl { lb.rect.right() - sz as i32 } else { lb.rect.x };
            let cx = (bx as f32) + 9.0;
            let cy = (by as f32) + 9.0;
            let box_r = Rect::new(bx, by, sz, sz);
            fill_circle(canvas, cx, cy, 8.5, if *disabled { th.disabled_fill } else { th.surface_primary });
            let ring_col = if *disabled {
                th.glass_border
            } else if *selected || is_hov {
                th.accent_primary
            } else {
                th.slider_track
            };
            stroke_circle(canvas, cx, cy, 8.0, if *selected { 2.0 } else { 1.5 }, ring_col);
            if *selected {
                fill_circle(canvas, cx, cy, 4.0, if *disabled { th.disabled_text } else { th.accent_primary });
            }
            if is_foc && !*disabled {
                draw_focus_ring(canvas, box_r, 9.0, th);
            }
            if !label.is_empty() {
                let ts = TypeRamp::BODY;
                let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, label);
                let ty = lb.rect.y + ((lb.rect.h as i32 - th_px as i32) / 2);
                let fg = if *disabled { th.disabled_text } else { th.text_primary };
                let avail_w = lb.rect.w.saturating_sub(sz + 8);
                let tx = if state.rtl { box_r.x - 8 - (tw.min(avail_w) as i32) } else { box_r.right() + 8 };
                draw_text_truncated(canvas, atlas, tx, ty, avail_w, ts.family, ts.size_px, ts.weight, fg, label);
            }
        }
        Widget::Slider { disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            if let Some(sl) = state.sliders.get(&node.id) {
                if node.style.radius > 0 {
                    super::glass::volume_slider(canvas, lb.rect, sl, th, !*disabled, is_foc);
                } else {
                    draw_slider(canvas, lb.rect, sl, th, !*disabled, is_foc && !*disabled);
                }
            }
        }
        Widget::Stepper { value, min, max, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let bg = if *disabled { th.disabled_fill } else { th.surface_elevated };
            fill_rounded_rect_bordered(canvas, lb.rect, Radii::CONTROL as f32, bg, th.glass_border, 1.0);
            if is_foc && !*disabled {
                draw_focus_ring(canvas, lb.rect, Radii::CONTROL as f32, th);
            }
            let minus_r = lb.sub_rects.first().copied().unwrap_or(Rect::EMPTY);
            let plus_r = lb.sub_rects.get(1).copied().unwrap_or(Rect::EMPTY);
            for (sub_i, (r, ic, can_step)) in
                [(minus_r, SvgIcon::Minus, *value > *min), (plus_r, SvgIcon::Plus, *value < *max)].into_iter().enumerate()
            {
                let sh = state.hovered_sub == Some((node.id, sub_i));
                let sp = state.pressed_sub == Some((node.id, sub_i));
                if !*disabled && can_step && (sh || sp) {
                    fill_rounded_rect(canvas, r.inset(2), 6.0, if sp { th.selection_bg } else { th.accent_tint });
                }
                let ic_col = if *disabled || !can_step { th.disabled_text } else { th.text_primary };
                draw_svg_icon(canvas, ic, r.inset(7), ic_col);
            }
            let val_s = format!("{value}");
            let ts = TypeRamp::BODY_MEDIUM;
            let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, &val_s);
            let tx = lb.rect.x + ((lb.rect.w.saturating_sub(tw)) / 2) as i32;
            let ty = lb.rect.y + ((lb.rect.h as i32 - th_px as i32) / 2);
            draw_text(
                canvas,
                atlas,
                tx,
                ty,
                ts.family,
                ts.size_px,
                ts.weight,
                if *disabled { th.disabled_text } else { th.text_primary },
                &val_s,
            );
        }
        Widget::TextField { placeholder, search, secure, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            if let Some(ti) = state.text_inputs.get_mut(&node.id) {
                if *search {
                    let rad = (lb.rect.h as f32) * 0.5;
                    let border = if ti.focused {
                        th.focus_ring
                    } else if ti.hovered {
                        th.accent_primary
                    } else {
                        th.glass_border
                    };
                    fill_rounded_rect_bordered(
                        canvas,
                        lb.rect,
                        rad,
                        if *disabled { th.disabled_fill } else { th.surface_primary },
                        border,
                        if ti.focused { 2.0 } else { 1.0 },
                    );
                    let ic_x = if state.rtl { lb.rect.right() - 26 } else { lb.rect.x + 12 };
                    let ic_y = lb.rect.y + ((lb.rect.h.saturating_sub(14)) / 2) as i32;
                    draw_svg_icon(canvas, SvgIcon::Search, Rect::new(ic_x, ic_y, 14, 14), th.text_muted);
                    let text_r = Rect::new(
                        if state.rtl { lb.rect.x + 12 } else { lb.rect.x + 32 },
                        lb.rect.y + 2,
                        lb.rect.w.saturating_sub(44),
                        lb.rect.h.saturating_sub(4),
                    );
                    draw_text_input_content(canvas, atlas, text_r, ti, placeholder, *secure, th);
                } else {
                    draw_text_input(canvas, atlas, lb.rect, ti, placeholder, *secure, th);
                }
            }
        }
        Widget::SegmentedControl { options, selected, disabled, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            fill_rounded_rect_bordered(canvas, lb.rect, Radii::CONTROL as f32, th.surface_elevated, th.glass_border, 1.0);
            if is_foc && !*disabled {
                draw_focus_ring(canvas, lb.rect, Radii::CONTROL as f32, th);
            }
            let ts = TypeRamp::BODY_MEDIUM;
            for (i, (opt, &r)) in options.iter().zip(lb.sub_rects.iter()).enumerate() {
                let is_sel = i == *selected;
                let is_sh = state.hovered_sub == Some((node.id, i));
                if is_sel {
                    fill_rounded_rect_bordered(canvas, r, (Radii::CONTROL - 2) as f32, th.surface_primary, th.glass_border, 1.0);
                } else if is_sh && !*disabled {
                    fill_rounded_rect(canvas, r, (Radii::CONTROL - 2) as f32, th.accent_tint);
                }
                let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, opt);
                let tx = r.x + ((r.w.saturating_sub(tw)) / 2) as i32;
                let ty = r.y + ((r.h as i32 - th_px as i32) / 2);
                let fg = if *disabled {
                    th.disabled_text
                } else if is_sel {
                    th.text_primary
                } else {
                    th.text_secondary
                };
                draw_text_truncated(canvas, atlas, tx, ty, r.w.saturating_sub(8), ts.family, ts.size_px, ts.weight, fg, opt);
            }
        }
        Widget::Tabs { labels, active, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            canvas.blend_rect(Rect::new(lb.rect.x, lb.rect.bottom() - 1, lb.rect.w, 1), th.divider_hairline);
            if is_foc {
                draw_focus_ring(canvas, lb.rect, 4.0, th);
            }
            let ts = TypeRamp::BODY_MEDIUM;
            for (i, (lbl, &r)) in labels.iter().zip(lb.sub_rects.iter()).enumerate() {
                let is_act = i == *active;
                let is_sh = state.hovered_sub == Some((node.id, i));
                if is_sh && !is_act {
                    fill_rounded_rect(canvas, r.inset(3), 6.0, th.accent_tint);
                }
                let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, lbl);
                let tx = r.x + ((r.w.saturating_sub(tw)) / 2) as i32;
                let ty = r.y + ((r.h as i32 - th_px as i32) / 2) - 1;
                let fg = if is_act { th.text_primary } else { th.text_secondary };
                draw_text_truncated(canvas, atlas, tx, ty, r.w.saturating_sub(8), ts.family, ts.size_px, ts.weight, fg, lbl);
                if is_act {
                    let bar = Rect::new(r.x + 8, r.bottom() - 2, r.w.saturating_sub(16), 2);
                    fill_rounded_rect(canvas, bar, 1.0, th.accent_primary);
                }
            }
        }
        Widget::Table { columns, rows, selected, row_height, show_header } => {
            if !visible || lb.content_rect.is_empty() {
                return;
            }
            let hdr_h = if *show_header { 30u32 } else { 0 };
            if *show_header {
                let hdr_r = Rect::new(lb.content_rect.x, lb.content_rect.y, lb.content_rect.w, hdr_h);
                canvas.fill_rect(hdr_r, th.surface_elevated);
                canvas.blend_rect(Rect::new(hdr_r.x, hdr_r.bottom() - 1, hdr_r.w, 1), th.divider_hairline);
                let mut cx = hdr_r.x + 12;
                let ts = TypeRamp::FOOTNOTE;
                for (col, &cw) in columns.iter().zip(lb.column_widths.iter()) {
                    let ty = hdr_r.y + ((hdr_h as i32 - ts.line_height as i32) / 2);
                    draw_text_truncated(
                        canvas,
                        atlas,
                        cx,
                        ty,
                        cw.saturating_sub(12),
                        ts.family,
                        ts.size_px,
                        ts.weight,
                        th.text_muted,
                        &col.title,
                    );
                    cx += cw as i32;
                }
            }

            let body_r =
                Rect::new(lb.content_rect.x, lb.content_rect.y + hdr_h as i32, lb.content_rect.w, lb.content_rect.h.saturating_sub(hdr_h));
            let offset = state.scrollbars.get(&node.id).map_or(0, |s| s.offset);
            let rh = (*row_height).max(24);
            let mut clipped = canvas.with_clip(body_r);

            // Virtualized: ONLY paint rows in `lb.visible_rows`!
            for ri in lb.visible_rows.clone() {
                let Some(row) = rows.get(ri) else { continue };
                let ry = body_r.y + (ri as i32 * rh as i32) - offset as i32;
                let rr = Rect::new(body_r.x, ry, body_r.w.saturating_sub(if lb.scrollbar_rect.is_empty() { 0 } else { 12 }), rh);
                let is_sel = *selected == Some(ri);
                let is_sh = state.hovered_sub == Some((node.id, ri));
                if is_sel {
                    fill_rounded_rect(&mut clipped, rr.inset(2), 6.0, th.selection_bg);
                } else if is_sh {
                    fill_rounded_rect(&mut clipped, rr.inset(2), 6.0, th.accent_tint);
                } else if ri % 2 == 1 {
                    clipped.blend_rect(rr, Color::rgba(th.divider_hairline.r, th.divider_hairline.g, th.divider_hairline.b, 10));
                }
                let mut cx = rr.x + 12;
                for (ci, (cell, &cw)) in row.cells.iter().zip(lb.column_widths.iter()).enumerate() {
                    let mut x = cx;
                    let mut avail = cw.saturating_sub(14);
                    if ci == 0
                        && let Some(ic) = row.icon
                    {
                        let iy = rr.y + ((rh.saturating_sub(16)) / 2) as i32;
                        draw_svg_icon(
                            &mut clipped,
                            ic,
                            Rect::new(x, iy, 16, 16),
                            if is_sel { th.accent_primary } else { th.text_secondary },
                        );
                        x += 22;
                        avail = avail.saturating_sub(22);
                    }
                    let ts = if ci == 0 { TypeRamp::BODY_MEDIUM } else { TypeRamp::BODY };
                    let fg = if ci == 0 { th.text_primary } else { th.text_secondary };
                    let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, cell);
                    let ty = rr.y + ((rh as i32 - th_px as i32) / 2);
                    let align_end = columns.get(ci).is_some_and(|c| c.align_end);
                    let draw_x = if align_end && tw < avail { x + (avail - tw) as i32 } else { x };
                    draw_text_truncated(&mut clipped, atlas, draw_x, ty, avail, ts.family, ts.size_px, ts.weight, fg, cell);
                    cx += cw as i32;
                }
            }
            if !lb.scrollbar_rect.is_empty()
                && let Some(sb) = state.scrollbars.get(&node.id)
            {
                draw_scrollbar(canvas, lb.scrollbar_rect, sb, th);
            }
            if is_foc {
                draw_focus_ring(canvas, lb.rect, Radii::CONTROL as f32, th);
            }
        }
        Widget::Sidebar { title, items, selected } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            // Hairline divider separating sidebar from main content pane.
            let edge_x = if state.rtl { lb.rect.x } else { lb.rect.right() - 1 };
            canvas.blend_rect(Rect::new(edge_x, lb.rect.y, 1, lb.rect.h), th.divider_hairline);
            if let Some(t) = title {
                let ts = TypeRamp::FOOTNOTE;
                let tx = if state.rtl {
                    let (tw, _) = measure_text(ts.family, ts.size_px, ts.weight, t);
                    lb.rect.right() - 16 - tw as i32
                } else {
                    lb.rect.x + 16
                };
                draw_text(canvas, atlas, tx, lb.rect.y + 14, ts.family, ts.size_px, ts.weight, th.text_muted, t);
            }
            let ts = TypeRamp::BODY_MEDIUM;
            for (i, (it, &r)) in items.iter().zip(lb.sub_rects.iter()).enumerate() {
                let is_sel = *selected == Some(it.id);
                let is_sh = state.hovered_sub == Some((node.id, i));
                if is_sel {
                    fill_rounded_rect(canvas, r, Radii::CONTROL as f32, th.accent_tint);
                } else if is_sh {
                    fill_rounded_rect(
                        canvas,
                        r,
                        Radii::CONTROL as f32,
                        Color::rgba(th.divider_hairline.r, th.divider_hairline.g, th.divider_hairline.b, 20),
                    );
                }
                let fg = if is_sel { th.accent_primary } else { th.text_primary };
                let ic_col = if is_sel { th.accent_primary } else { th.text_secondary };
                let iy = r.y + ((r.h.saturating_sub(16)) / 2) as i32;
                let (_, th_px) = measure_text(ts.family, ts.size_px, ts.weight, &it.label);
                let ty = r.y + ((r.h as i32 - th_px as i32) / 2);
                if state.rtl {
                    draw_svg_icon(canvas, it.icon, Rect::new(r.right() - 26, iy, 16, 16), ic_col);
                    let avail = r.w.saturating_sub(42);
                    let (tw, _) = measure_text(ts.family, ts.size_px, ts.weight, &it.label);
                    let tx = r.right() - 34 - tw.min(avail) as i32;
                    draw_text_truncated(canvas, atlas, tx, ty, avail, ts.family, ts.size_px, ts.weight, fg, &it.label);
                } else {
                    draw_svg_icon(canvas, it.icon, Rect::new(r.x + 10, iy, 16, 16), ic_col);
                    let badge_w = it.badge.as_ref().map_or(0, |b| {
                        measure_text(TypeRamp::CAPTION.family, TypeRamp::CAPTION.size_px, TypeRamp::CAPTION.weight, b).0 + 18
                    });
                    draw_text_truncated(
                        canvas,
                        atlas,
                        r.x + 34,
                        ty,
                        r.w.saturating_sub(44 + badge_w),
                        ts.family,
                        ts.size_px,
                        ts.weight,
                        fg,
                        &it.label,
                    );
                    if let Some(b) = &it.badge {
                        let bts = TypeRamp::CAPTION;
                        let (bw, bh) = measure_text(bts.family, bts.size_px, bts.weight, b);
                        let br = Rect::new(r.right() - (bw + 16) as i32, r.y + ((r.h.saturating_sub(18)) / 2) as i32, bw + 12, 18);
                        fill_rounded_rect(canvas, br, 9.0, th.surface_elevated);
                        draw_text(
                            canvas,
                            atlas,
                            br.x + 6,
                            br.y + ((18 - bh as i32) / 2),
                            bts.family,
                            bts.size_px,
                            bts.weight,
                            th.text_secondary,
                            b,
                        );
                    }
                }
            }
        }
        Widget::Card { title, grouped_dividers, children } => {
            if visible && !lb.rect.is_empty() {
                let rad = (node.style.radius as f32).max(Radii::CARD as f32);
                let fill = node.style.background.unwrap_or(th.surface_elevated);
                let border = node.style.border.unwrap_or(th.glass_border);
                fill_rounded_rect_bordered(canvas, lb.rect, rad, fill, border, 1.0);
                if let Some(t) = title {
                    let ts = TypeRamp::TITLE_3;
                    let tx = if state.rtl {
                        let (tw, _) = measure_text(ts.family, ts.size_px, ts.weight, t);
                        lb.content_rect.right() - tw as i32
                    } else {
                        lb.content_rect.x
                    };
                    draw_text_truncated(
                        canvas,
                        atlas,
                        tx,
                        lb.content_rect.y,
                        lb.content_rect.w,
                        ts.family,
                        ts.size_px,
                        ts.weight,
                        th.text_primary,
                        t,
                    );
                }
            }
            for (i, child) in children.iter().enumerate() {
                if *grouped_dividers
                    && i > 0
                    && visible
                    && let Some(child_lb) = layout.boxes.get(*cursor)
                {
                    canvas.blend_rect(Rect::new(lb.content_rect.x, child_lb.rect.y - 1, lb.content_rect.w, 1), th.divider_hairline);
                }
                paint_node(canvas, atlas, child, layout, cursor, th, state);
            }
        }
        Widget::TitleBar { title, subtitle, leading, trailing, show_window_controls, .. } => {
            if visible && !lb.rect.is_empty() {
                canvas.blend_rect(Rect::new(lb.rect.x, lb.rect.bottom() - 1, lb.rect.w, 1), th.divider_hairline);
                if !lb.drag_rect.is_empty() {
                    let ts = TypeRamp::BODY_MEDIUM;
                    let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, title);
                    if let Some(sub) = subtitle {
                        let sts = TypeRamp::CAPTION;
                        let (sw, sh) = measure_text(sts.family, sts.size_px, sts.weight, sub);
                        let tx = lb.drag_rect.x + ((lb.drag_rect.w.saturating_sub(tw.min(lb.drag_rect.w))) / 2) as i32;
                        let sx = lb.drag_rect.x + ((lb.drag_rect.w.saturating_sub(sw.min(lb.drag_rect.w))) / 2) as i32;
                        let total_h = th_px + sh;
                        let top_y = lb.drag_rect.y + ((lb.drag_rect.h.saturating_sub(total_h)) / 2) as i32;
                        draw_text_truncated(
                            canvas,
                            atlas,
                            tx,
                            top_y,
                            lb.drag_rect.w,
                            ts.family,
                            ts.size_px,
                            ts.weight,
                            th.text_primary,
                            title,
                        );
                        draw_text_truncated(
                            canvas,
                            atlas,
                            sx,
                            top_y + th_px as i32,
                            lb.drag_rect.w,
                            sts.family,
                            sts.size_px,
                            sts.weight,
                            th.text_secondary,
                            sub,
                        );
                    } else {
                        let tx = lb.drag_rect.x + ((lb.drag_rect.w.saturating_sub(tw.min(lb.drag_rect.w))) / 2) as i32;
                        let ty = lb.drag_rect.y + ((lb.drag_rect.h as i32 - th_px as i32) / 2);
                        draw_text_truncated(
                            canvas,
                            atlas,
                            tx,
                            ty,
                            lb.drag_rect.w,
                            ts.family,
                            ts.size_px,
                            ts.weight,
                            th.text_primary,
                            title,
                        );
                    }
                }
                if *show_window_controls {
                    let icons = [SvgIcon::Minimize, SvgIcon::Split, SvgIcon::Expand, SvgIcon::Close];
                    for (i, (&r, &ic)) in lb.sub_rects.iter().zip(icons.iter()).enumerate() {
                        let sh = state.hovered_sub == Some((node.id, i));
                        let sp = state.pressed_sub == Some((node.id, i));
                        let is_close = i == 3;
                        let (bg, fg) = if is_close && (sh || sp) {
                            (th.status_danger, th.text_on_accent)
                        } else if sp {
                            (th.selection_bg, th.text_primary)
                        } else if sh {
                            (th.accent_tint, th.text_primary)
                        } else {
                            (Color::rgba(th.surface_elevated.r, th.surface_elevated.g, th.surface_elevated.b, 140), th.text_secondary)
                        };
                        let rad = (r.w.min(r.h) as f32) * 0.5;
                        fill_rounded_rect_bordered(canvas, r, rad, bg, th.glass_border, 1.0);
                        draw_svg_icon(canvas, ic, r.inset(6), fg);
                    }
                }
            }
            for child in leading {
                paint_node(canvas, atlas, child, layout, cursor, th, state);
            }
            for child in trailing.iter().rev() {
                paint_node(canvas, atlas, child, layout, cursor, th, state);
            }
        }
        Widget::Menu { items } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let rad = (node.style.radius as f32).max(Radii::CARD as f32);
            if !state.compositor_glass {
                fill_rounded_rect_bordered(canvas, lb.rect, rad, th.glass_fill, th.glass_border, 1.0);
            } else {
                stroke_rounded_rect(canvas, lb.rect, rad, 1.0, th.glass_border);
            }
            let ts = TypeRamp::BODY;
            let sts = TypeRamp::FOOTNOTE;
            for (i, (it, &r)) in items.iter().zip(lb.sub_rects.iter()).enumerate() {
                let sh = state.hovered_sub == Some((node.id, i)) && !it.disabled;
                if sh {
                    fill_rounded_rect(canvas, r, 6.0, if it.destructive { th.status_danger } else { th.accent_primary });
                }
                let fg = if it.disabled {
                    th.disabled_text
                } else if sh {
                    th.text_on_accent
                } else if it.destructive {
                    th.status_danger
                } else {
                    th.text_primary
                };
                let mut tx = r.x + 10;
                if let Some(ic) = it.icon {
                    let iy = r.y + ((r.h.saturating_sub(14)) / 2) as i32;
                    draw_svg_icon(canvas, ic, Rect::new(tx, iy, 14, 14), fg);
                    tx += 22;
                }
                let (_, th_px) = measure_text(ts.family, ts.size_px, ts.weight, &it.label);
                let ty = r.y + ((r.h as i32 - th_px as i32) / 2);
                draw_text_truncated(
                    canvas,
                    atlas,
                    tx,
                    ty,
                    r.right().saturating_sub(tx + 10).max(0) as u32,
                    ts.family,
                    ts.size_px,
                    ts.weight,
                    fg,
                    &it.label,
                );
                if let Some(sc) = &it.shortcut {
                    let (sw, sh_px) = measure_text(sts.family, sts.size_px, sts.weight, sc);
                    let sy = r.y + ((r.h as i32 - sh_px as i32) / 2);
                    let scol = if sh { th.text_on_accent } else { th.text_muted };
                    draw_text(canvas, atlas, r.right() - 10 - sw as i32, sy, sts.family, sts.size_px, sts.weight, scol, sc);
                }
                if it.separator_after {
                    canvas.blend_rect(Rect::new(r.x + 8, r.bottom() + 4, r.w.saturating_sub(16), 1), th.divider_hairline);
                }
            }
        }
        Widget::Sheet { title, content, primary_label, primary_destructive, cancel_label, .. } => {
            if visible {
                // Dim modal scrim
                canvas.blend_rect(lb.rect, Color::rgba(0, 0, 0, if th.kind.is_dark() { 132 } else { 88 }));
                let dlg = lb.sub_rects.first().copied().unwrap_or(lb.rect);
                draw_elevation_shadow_outside(canvas, dlg, Radii::WINDOW as f32, Elevation::Level3, th.kind.is_dark());
                fill_rounded_rect_bordered(canvas, dlg, Radii::WINDOW as f32, th.surface_primary, th.glass_border, 1.0);
                let t_ts = TypeRamp::TITLE_2;
                draw_text_truncated(
                    canvas,
                    atlas,
                    dlg.x + 20,
                    dlg.y + 20,
                    dlg.w.saturating_sub(40),
                    t_ts.family,
                    t_ts.size_px,
                    t_ts.weight,
                    th.text_primary,
                    title,
                );
                let mut by = dlg.y + 52;
                let b_ts = TypeRamp::BODY;
                for line in &lb.wrapped_lines {
                    draw_text(canvas, atlas, dlg.x + 20, by, b_ts.family, b_ts.size_px, b_ts.weight, th.text_secondary, line);
                    by += b_ts.line_height as i32;
                }
                if let Some(&pr) = lb.sub_rects.get(1)
                    && !pr.is_empty()
                {
                    let sh = state.hovered_sub == Some((node.id, 1));
                    let fill = if *primary_destructive {
                        th.status_danger
                    } else if sh {
                        th.accent_hover
                    } else {
                        th.accent_primary
                    };
                    fill_rounded_rect(canvas, pr, Radii::CONTROL as f32, fill);
                    let pts = TypeRamp::BODY_MEDIUM;
                    let (tw, th_px) = measure_text(pts.family, pts.size_px, pts.weight, primary_label);
                    draw_text(
                        canvas,
                        atlas,
                        pr.x + ((pr.w.saturating_sub(tw)) / 2) as i32,
                        pr.y + ((pr.h as i32 - th_px as i32) / 2),
                        pts.family,
                        pts.size_px,
                        pts.weight,
                        th.text_on_accent,
                        primary_label,
                    );
                }
                if let (Some(clbl), Some(&cr)) = (cancel_label.as_deref(), lb.sub_rects.get(2))
                    && !cr.is_empty()
                {
                    let sh = state.hovered_sub == Some((node.id, 2));
                    let fill = if sh { th.accent_tint } else { th.surface_elevated };
                    fill_rounded_rect_bordered(canvas, cr, Radii::CONTROL as f32, fill, th.glass_border, 1.0);
                    let pts = TypeRamp::BODY_MEDIUM;
                    let (tw, th_px) = measure_text(pts.family, pts.size_px, pts.weight, clbl);
                    draw_text(
                        canvas,
                        atlas,
                        cr.x + ((cr.w.saturating_sub(tw)) / 2) as i32,
                        cr.y + ((cr.h as i32 - th_px as i32) / 2),
                        pts.family,
                        pts.size_px,
                        pts.weight,
                        th.text_primary,
                        clbl,
                    );
                }
            }
            for child in content {
                paint_node(canvas, atlas, child, layout, cursor, th, state);
            }
        }
        Widget::ProgressBar { permille, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let rad = (lb.rect.h as f32) * 0.5;
            fill_rounded_rect(canvas, lb.rect, rad, th.slider_track);
            let fill_w = ((lb.rect.w as u64 * (*permille).min(1000) as u64) / 1000) as u32;
            if fill_w > 0 {
                let fx = if state.rtl { lb.rect.right() - fill_w as i32 } else { lb.rect.x };
                fill_rounded_rect(canvas, Rect::new(fx, lb.rect.y, fill_w, lb.rect.h), rad, th.accent_primary);
            }
        }
        Widget::Spinner { size, phase_deg, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let r = ((*size as f32) * 0.5 - 2.0).max(4.0);
            let cx = (lb.rect.x as f32) + (lb.rect.w as f32) * 0.5;
            let cy = (lb.rect.y as f32) + (lb.rect.h as f32) * 0.5;
            stroke_circle(canvas, cx, cy, r, 2.0, th.slider_track);
            // Draw a smooth 110-degree arc rotated by `phase_deg`.
            let steps = 16;
            let start_rad = (*phase_deg as f32) * (core::f32::consts::PI / 180.0);
            let sweep = 1.92f32; // ~110 degrees
            for i in 0..steps {
                let a0 = start_rad + (i as f32 / steps as f32) * sweep;
                let a1 = start_rad + ((i + 1) as f32 / steps as f32) * sweep;
                let x0 = cx + cos_f32(a0) * r;
                let y0 = cy + sin_f32(a0) * r;
                let x1 = cx + cos_f32(a1) * r;
                let y1 = cy + sin_f32(a1) * r;
                draw_line_aa(canvas, x0, y0, x1, y1, 2.2, th.accent_primary);
            }
        }
        Widget::Tooltip { text } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let rad = (lb.rect.h as f32) * 0.5;
            if !state.compositor_glass {
                fill_rounded_rect_bordered(canvas, lb.rect, rad, th.glass_fill, th.glass_border, 1.0);
            } else {
                stroke_rounded_rect(canvas, lb.rect, rad, 1.0, th.glass_border);
            }
            let ts = TypeRamp::FOOTNOTE;
            let (tw, th_px) = measure_text(ts.family, ts.size_px, ts.weight, text);
            draw_text(
                canvas,
                atlas,
                lb.rect.x + ((lb.rect.w.saturating_sub(tw)) / 2) as i32,
                lb.rect.y + ((lb.rect.h as i32 - th_px as i32) / 2),
                ts.family,
                ts.size_px,
                ts.weight,
                th.text_primary,
                text,
            );
        }
        Widget::EmptyState { icon, title, action_label, .. } => {
            if !visible || lb.rect.is_empty() {
                return;
            }
            let block = lb.sub_rects.first().copied().unwrap_or(lb.rect);
            let mut y = block.y;
            let ic_r = Rect::new(lb.rect.x + ((lb.rect.w.saturating_sub(32)) / 2) as i32, y, 32, 32);
            draw_svg_icon(canvas, *icon, ic_r, th.text_muted);
            y += 40;
            let t_ts = TypeRamp::TITLE_3;
            let (tw, _) = measure_text(t_ts.family, t_ts.size_px, t_ts.weight, title);
            draw_text_truncated(
                canvas,
                atlas,
                lb.rect.x + ((lb.rect.w.saturating_sub(tw.min(lb.rect.w))) / 2) as i32,
                y,
                lb.rect.w.saturating_sub(24),
                t_ts.family,
                t_ts.size_px,
                t_ts.weight,
                th.text_primary,
                title,
            );
            y += 28;
            let b_ts = TypeRamp::BODY;
            for line in &lb.wrapped_lines {
                let (lw, _) = measure_text(b_ts.family, b_ts.size_px, b_ts.weight, line);
                draw_text(
                    canvas,
                    atlas,
                    lb.rect.x + ((lb.rect.w.saturating_sub(lw)) / 2) as i32,
                    y,
                    b_ts.family,
                    b_ts.size_px,
                    b_ts.weight,
                    th.text_secondary,
                    line,
                );
                y += b_ts.line_height as i32;
            }
            if let (Some(albl), Some(&ar)) = (action_label.as_deref(), lb.sub_rects.get(1))
                && !ar.is_empty()
            {
                let fill = if is_press {
                    th.accent_pressed
                } else if is_hov {
                    th.accent_hover
                } else {
                    th.accent_primary
                };
                fill_rounded_rect(canvas, ar, Radii::CONTROL as f32, fill);
                let pts = TypeRamp::BODY_MEDIUM;
                let (aw, ah) = measure_text(pts.family, pts.size_px, pts.weight, albl);
                draw_text(
                    canvas,
                    atlas,
                    ar.x + ((ar.w.saturating_sub(aw)) / 2) as i32,
                    ar.y + ((ar.h as i32 - ah as i32) / 2),
                    pts.family,
                    pts.size_px,
                    pts.weight,
                    th.text_on_accent,
                    albl,
                );
            }
        }
        Widget::Divider => {
            if visible && !lb.rect.is_empty() {
                canvas.blend_rect(lb.rect, th.divider_hairline);
            }
        }
        Widget::Spacer => {}
    }
}
