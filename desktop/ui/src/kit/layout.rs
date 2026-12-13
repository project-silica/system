//! Two-pass flexbox/stack layout engine with UAX #14 text wrapping, virtualized
//! table row slicing, and RTL mirroring (`crate::l10n::mirror_rect`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use crate::font::measure_text;
use crate::gamma::Rect;
use crate::grapheme::grapheme_boundaries;
use crate::l10n::mirror_rect;
use crate::linebreak::{BreakKind, line_breaks};
use crate::tokens::{Metrics, TypeRamp, TypeStyle};

use super::node::{Align, Direction, Justify, Length, Node, NodeId, TableColumn, TextOverflow, Widget};

/// Minimum vertical scrollbar width reserved inside scrollable viewports.
pub const SCROLLBAR_W: u32 = 8;

/// Computed layout geometry for one [`Node`] in preorder traversal.
#[derive(Clone, Debug)]
pub struct LayoutBox {
    pub id: NodeId,
    pub rect: Rect,
    pub content_rect: Rect,
    pub clip_rect: Rect,
    /// Wrapped lines for `Widget::Label` with `TextOverflow::Wrap` (or `Sheet`/`EmptyState` body).
    pub wrapped_lines: Vec<String>,
    /// Total scrollable content height (for `Scroll`, `Table`, `Sidebar`).
    pub scroll_content_h: u32,
    /// Visible row index range for virtualized `Widget::Table`.
    pub visible_rows: Range<usize>,
    /// Resolved pixel widths for `Widget::Table` columns.
    pub column_widths: Vec<u32>,
    /// Sub-control hit rectangles (e.g., segments, tabs, stepper +/-, titlebar controls,
    /// sidebar items, menu items, sheet buttons, empty-state action).
    pub sub_rects: Vec<Rect>,
    /// Scrollbar track rect for `Scroll` / `Table` when content exceeds viewport.
    pub scrollbar_rect: Rect,
    /// Explicit drag region for `TitleBar` (excluding leading/trailing/window controls).
    pub drag_rect: Rect,
}

impl LayoutBox {
    fn empty(id: NodeId, rect: Rect, clip_rect: Rect) -> Self {
        Self {
            id,
            rect,
            content_rect: rect,
            clip_rect,
            wrapped_lines: Vec::new(),
            scroll_content_h: 0,
            visible_rows: 0..0,
            column_widths: Vec::new(),
            sub_rects: Vec::new(),
            scrollbar_rect: Rect::EMPTY,
            drag_rect: Rect::EMPTY,
        }
    }
}

/// Flattened preorder layout tree paired 1:1 with the declarative [`Node`] tree.
#[derive(Clone, Debug, Default)]
pub struct LayoutTree {
    pub boxes: Vec<LayoutBox>,
}

impl LayoutTree {
    /// Look up the first laid-out box with `id`.
    pub fn find(&self, id: NodeId) -> Option<&LayoutBox> {
        self.boxes.iter().find(|b| b.id == id)
    }

    /// Compute the complete two-pass layout of `root` inside `viewport`.
    pub fn compute<M, F>(root: &Node<M>, viewport: Rect, rtl: bool, mut scroll_offset: F) -> Self
    where
        F: FnMut(NodeId) -> u32,
    {
        let mut tree = Self { boxes: Vec::with_capacity(32) };
        let measured = measure_node(root, viewport.w, viewport.h);
        let root_w = match root.style.width {
            Length::Fill(_) => viewport.w,
            Length::Fixed(w) => w.min(viewport.w),
            Length::Fit => measured.0.min(viewport.w),
        };
        let root_h = match root.style.height {
            Length::Fill(_) => viewport.h,
            Length::Fixed(h) => h.min(viewport.h),
            Length::Fit => measured.1.min(viewport.h),
        };
        let root_rect = Rect::new(viewport.x, viewport.y, root_w, root_h);
        arrange_node(root, root_rect, viewport, rtl, &mut scroll_offset, &mut tree.boxes);
        tree
    }
}

/// Wrap `text` into lines fitting within `max_width` logical pixels using UAX #14
/// line break opportunities and grapheme-cluster fallback for overlong tokens.
pub fn wrap_text_lines(text: &str, style: TypeStyle, max_width: u32) -> Vec<String> {
    if text.is_empty() {
        return vec![String::new()];
    }
    if max_width == 0 || max_width == u32::MAX {
        return text.split('\n').map(String::from).collect();
    }

    let breaks = line_breaks(text);
    let mut lines: Vec<String> = Vec::new();
    let mut line_start = 0usize;
    let mut last_fit_end = 0usize;

    for brk in breaks {
        let cand_end = brk.byte_offset;
        let raw_slice = &text[line_start..cand_end];
        let trimmed = raw_slice.trim_end_matches(['\r', '\n']);
        let display = trimmed.trim_end_matches(' ');
        let (w, _) = measure_text(style.family, style.size_px, style.weight, display);

        if w <= max_width {
            last_fit_end = cand_end;
            if brk.kind == BreakKind::Mandatory {
                lines.push(String::from(display));
                line_start = cand_end;
                last_fit_end = cand_end;
            }
            continue;
        }

        // Candidate exceeded `max_width`. Flush previous fitting opportunity if any.
        if last_fit_end > line_start {
            let prev = text[line_start..last_fit_end].trim_end_matches(['\r', '\n', ' ']);
            lines.push(String::from(prev));
            line_start = last_fit_end;
            while line_start < cand_end && text.as_bytes()[line_start] == b' ' {
                line_start += 1;
            }
            last_fit_end = line_start;
        }

        // Re-check remaining token [line_start..cand_end]; if a single token exceeds
        // `max_width`, split cleanly on grapheme cluster boundaries.
        let rem = text[line_start..cand_end].trim_end_matches(['\r', '\n']);
        let (rem_w, _) = measure_text(style.family, style.size_px, style.weight, rem.trim_end_matches(' '));
        if rem_w <= max_width {
            last_fit_end = cand_end;
            if brk.kind == BreakKind::Mandatory {
                lines.push(String::from(rem.trim_end_matches(' ')));
                line_start = cand_end;
                last_fit_end = cand_end;
            }
        } else {
            let mut seg_start = line_start;
            let seg_end_limit = line_start + rem.len();
            while seg_start < seg_end_limit {
                let slice = &text[seg_start..seg_end_limit];
                let gbounds = grapheme_boundaries(slice);
                let mut best = 1usize.min(gbounds.len().saturating_sub(1));
                for (gi, &b) in gbounds.iter().enumerate().skip(1) {
                    let (gw, _) = measure_text(style.family, style.size_px, style.weight, &slice[..b]);
                    if gw <= max_width {
                        best = gi;
                    } else {
                        break;
                    }
                }
                let cut = gbounds.get(best).copied().unwrap_or(slice.len()).max(1);
                let chunk = &slice[..cut];
                seg_start += cut;
                if seg_start < seg_end_limit || brk.kind == BreakKind::Mandatory {
                    lines.push(String::from(chunk.trim_end_matches(' ')));
                } else {
                    line_start = seg_start - cut;
                    last_fit_end = cand_end;
                    break;
                }
            }
            if seg_start >= seg_end_limit {
                line_start = cand_end;
                last_fit_end = cand_end;
            }
        }
    }

    if line_start < text.len() {
        let tail = text[line_start..].trim_end_matches(['\r', '\n', ' ']);
        if !tail.is_empty() {
            lines.push(String::from(tail));
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn clamp_size<M>(node: &Node<M>, mut w: u32, mut h: u32) -> (u32, u32) {
    if let Length::Fixed(fw) = node.style.width {
        w = fw;
    }
    if let Length::Fixed(fh) = node.style.height {
        h = fh;
    }
    w = w.clamp(node.style.min_width, node.style.max_width);
    h = h.clamp(node.style.min_height, node.style.max_height);
    (w, h)
}

/// Measure intrinsic `(width, height)` of `node` given maximum available space `(avail_w, avail_h)`.
pub fn measure_node<M>(node: &Node<M>, avail_w: u32, avail_h: u32) -> (u32, u32) {
    let eff_avail_w = match node.style.width {
        Length::Fixed(w) => w,
        _ => avail_w.min(node.style.max_width),
    };
    let eff_avail_h = match node.style.height {
        Length::Fixed(h) => h,
        _ => avail_h.min(node.style.max_height),
    };
    let pad = node.style.padding;
    let inner_w = eff_avail_w.saturating_sub(pad.horiz());
    let inner_h = eff_avail_h.saturating_sub(pad.vert());

    let (w, h) = match &node.widget {
        Widget::Container { direction, children } => {
            if children.is_empty() {
                (pad.horiz(), pad.vert())
            } else {
                let gaps = node.style.gap.saturating_mul((children.len() - 1) as u32);
                match direction {
                    Direction::Column => {
                        let mut max_w = 0u32;
                        let mut sum_h = gaps;
                        for child in children {
                            let (cw, ch) = measure_node(child, inner_w, inner_h);
                            max_w = max_w.max(cw);
                            sum_h = sum_h.saturating_add(ch);
                        }
                        (max_w.saturating_add(pad.horiz()), sum_h.saturating_add(pad.vert()))
                    }
                    Direction::Row => {
                        let mut sum_w = gaps;
                        let mut max_h = 0u32;
                        for child in children {
                            let (cw, ch) = measure_node(child, inner_w, inner_h);
                            sum_w = sum_w.saturating_add(cw);
                            max_h = max_h.max(ch);
                        }
                        (sum_w.saturating_add(pad.horiz()), max_h.saturating_add(pad.vert()))
                    }
                    Direction::Overlay => {
                        let mut max_w = 0u32;
                        let mut max_h = 0u32;
                        for child in children {
                            let (cw, ch) = measure_node(child, inner_w, inner_h);
                            max_w = max_w.max(cw);
                            max_h = max_h.max(ch);
                        }
                        (max_w.saturating_add(pad.horiz()), max_h.saturating_add(pad.vert()))
                    }
                }
            }
        }
        Widget::Scroll { child } => {
            let (cw, ch) = measure_node(child, inner_w.saturating_sub(SCROLLBAR_W + 4), u32::MAX / 2);
            (cw.min(eff_avail_w), ch.min(eff_avail_h))
        }
        Widget::Label { text, style, overflow, .. } => match overflow {
            TextOverflow::Wrap => {
                let lines = wrap_text_lines(text, *style, inner_w);
                let mut widest = 0u32;
                for line in &lines {
                    let (lw, _) = measure_text(style.family, style.size_px, style.weight, line);
                    widest = widest.max(lw);
                }
                let total_h = (lines.len() as u32).saturating_mul(style.line_height.max(style.size_px as u32));
                (widest.saturating_add(pad.horiz()), total_h.saturating_add(pad.vert()))
            }
            TextOverflow::Ellipsis | TextOverflow::Clip => {
                let (tw, th) = measure_text(style.family, style.size_px, style.weight, text);
                let line_h = th.max(style.line_height);
                (tw.min(inner_w).saturating_add(pad.horiz()), line_h.saturating_add(pad.vert()))
            }
        },
        Widget::Button { label, icon, .. } => {
            let ts = TypeRamp::BODY_MEDIUM;
            let (tw, _) = measure_text(ts.family, ts.size_px, ts.weight, label);
            let icon_w = if icon.is_some() { 16 + 6 } else { 0 };
            let w = tw.saturating_add(icon_w).saturating_add(28).max(64);
            (w, Metrics::CONTROL_H_MD.max(32))
        }
        Widget::IconButton { circular, .. } => {
            let sz = if *circular { 28 } else { 30 };
            (sz, sz)
        }
        Widget::Toggle { label, .. } => {
            let ts = TypeRamp::BODY;
            let (tw, _) = if label.is_empty() { (0, 0) } else { measure_text(ts.family, ts.size_px, ts.weight, label) };
            let w = if label.is_empty() { 44 } else { 44 + 10 + tw };
            (w, 26)
        }
        Widget::Checkbox { label, .. } | Widget::Radio { label, .. } => {
            let ts = TypeRamp::BODY;
            let (tw, _) = if label.is_empty() { (0, 0) } else { measure_text(ts.family, ts.size_px, ts.weight, label) };
            let w = if label.is_empty() { 20 } else { 20 + 8 + tw };
            (w, 26)
        }
        Widget::Slider { .. } => (160u32.min(eff_avail_w).max(80), 28),
        Widget::Stepper { .. } => (108, 30),
        Widget::TextField { search, .. } => (200u32.min(eff_avail_w).max(120), if *search { 32 } else { 34 }),
        Widget::SegmentedControl { options, .. } => {
            let ts = TypeRamp::BODY_MEDIUM;
            let mut max_seg = 44u32;
            for opt in options {
                let (ow, _) = measure_text(ts.family, ts.size_px, ts.weight, opt);
                max_seg = max_seg.max(ow.saturating_add(24));
            }
            let total_w = max_seg.saturating_mul(options.len().max(1) as u32).saturating_add(4);
            (total_w.min(eff_avail_w), 30)
        }
        Widget::Tabs { labels, .. } => {
            let ts = TypeRamp::BODY_MEDIUM;
            let mut sum = 0u32;
            for lbl in labels {
                let (lw, _) = measure_text(ts.family, ts.size_px, ts.weight, lbl);
                sum = sum.saturating_add(lw.saturating_add(28));
            }
            (sum.min(eff_avail_w), 34)
        }
        Widget::Table { rows, row_height, show_header, .. } => {
            let hdr_h: u32 = if *show_header { 30 } else { 0 };
            let body_h = (rows.len() as u32).saturating_mul((*row_height).max(24));
            (eff_avail_w, hdr_h.saturating_add(body_h).min(eff_avail_h))
        }
        Widget::Sidebar { title, items, .. } => {
            let hdr_h: u32 = if title.is_some() { 34 } else { 8 };
            let h = hdr_h.saturating_add((items.len() as u32).saturating_mul(36)).saturating_add(16);
            (Metrics::SIDEBAR_W, h.min(eff_avail_h))
        }
        Widget::Card { title, grouped_dividers, children } => {
            let title_h: u32 = if title.is_some() { 32 } else { 0 };
            let mut sum_h: u32 = title_h;
            let mut max_w = 0u32;
            for (idx, child) in children.iter().enumerate() {
                if idx > 0 {
                    sum_h = sum_h.saturating_add(if *grouped_dividers { 1 } else { node.style.gap });
                }
                let (cw, ch) = measure_node(child, inner_w, inner_h);
                max_w = max_w.max(cw);
                sum_h = sum_h.saturating_add(ch);
            }
            (max_w.saturating_add(pad.horiz()), sum_h.saturating_add(pad.vert()))
        }
        Widget::TitleBar { .. } => (eff_avail_w, 44),
        Widget::Menu { items } => {
            let ts = TypeRamp::BODY;
            let mut max_w = 180u32;
            let mut sum_h = pad.vert();
            for item in items {
                let (lw, _) = measure_text(ts.family, ts.size_px, ts.weight, &item.label);
                let sw = item
                    .shortcut
                    .as_deref()
                    .map(|s| measure_text(TypeRamp::FOOTNOTE.family, TypeRamp::FOOTNOTE.size_px, TypeRamp::FOOTNOTE.weight, s).0 + 20)
                    .unwrap_or(0);
                let icon_w = if item.icon.is_some() { 24 } else { 0 };
                max_w = max_w.max(lw.saturating_add(sw).saturating_add(icon_w).saturating_add(36));
                sum_h = sum_h.saturating_add(30);
                if item.separator_after {
                    sum_h = sum_h.saturating_add(9);
                }
            }
            (max_w.min(320).saturating_add(pad.horiz()), sum_h)
        }
        Widget::Sheet { .. } => (eff_avail_w, eff_avail_h),
        Widget::ProgressBar { .. } => (140u32.min(eff_avail_w).max(60), 8),
        Widget::Spinner { size, .. } => (*size, *size),
        Widget::Tooltip { text } => {
            let ts = TypeRamp::FOOTNOTE;
            let (tw, th) = measure_text(ts.family, ts.size_px, ts.weight, text);
            (tw.saturating_add(16), th.max(16).saturating_add(8))
        }
        Widget::EmptyState { .. } => (eff_avail_w.min(360), eff_avail_h.min(220)),
        Widget::Spacer => (0, 0),
        Widget::Divider => (1, 1),
    };

    clamp_size(node, w, h)
}

fn resolve_table_columns(columns: &[TableColumn], total_w: u32) -> Vec<u32> {
    if columns.is_empty() {
        return Vec::new();
    }
    let mut fixed_sum = 0u32;
    let mut total_weight = 0u32;
    for col in columns {
        match col.width {
            Length::Fixed(w) => fixed_sum = fixed_sum.saturating_add(w),
            Length::Fit => fixed_sum = fixed_sum.saturating_add(96),
            Length::Fill(wt) => total_weight = total_weight.saturating_add(wt.max(1) as u32),
        }
    }
    let rem = total_w.saturating_sub(fixed_sum);
    let mut widths = Vec::with_capacity(columns.len());
    let mut used = 0u32;
    for (idx, col) in columns.iter().enumerate() {
        let w = match col.width {
            Length::Fixed(w) => w,
            Length::Fit => 96,
            Length::Fill(wt) => {
                if total_weight == 0 {
                    0
                } else {
                    ((rem as u64 * wt.max(1) as u64) / total_weight as u64) as u32
                }
            }
        };
        let clamped = if idx + 1 == columns.len() { total_w.saturating_sub(used) } else { w.min(total_w.saturating_sub(used)) };
        used = used.saturating_add(clamped);
        widths.push(clamped);
    }
    widths
}

fn arrange_node<M, F>(node: &Node<M>, rect: Rect, clip: Rect, rtl: bool, scroll_offset: &mut F, out: &mut Vec<LayoutBox>)
where
    F: FnMut(NodeId) -> u32,
{
    let pad = node.style.padding;
    let content = Rect::new(
        rect.x.saturating_add(pad.left as i32),
        rect.y.saturating_add(pad.top as i32),
        rect.w.saturating_sub(pad.horiz()),
        rect.h.saturating_sub(pad.vert()),
    );
    let my_idx = out.len();
    let mut bx = LayoutBox::empty(node.id, rect, clip);
    bx.content_rect = content;
    out.push(bx);

    match &node.widget {
        Widget::Container { direction, children } => {
            if children.is_empty() {
                return;
            }
            let gap = node.style.gap;
            let total_gaps = gap.saturating_mul((children.len() - 1) as u32);
            match direction {
                Direction::Column => {
                    let mut fixed_h = total_gaps;
                    let mut flex_total = 0u32;
                    let mut child_measures: Vec<(u32, u32)> = Vec::with_capacity(children.len());
                    for child in children {
                        let m = measure_node(child, content.w, content.h);
                        child_measures.push(m);
                        match child.style.height {
                            Length::Fill(w) => flex_total = flex_total.saturating_add(w.max(1) as u32),
                            _ => fixed_h = fixed_h.saturating_add(m.1),
                        }
                    }
                    let extra_h = content.h.saturating_sub(fixed_h);
                    let mut heights: Vec<u32> = Vec::with_capacity(children.len());
                    let mut used_h = total_gaps;
                    for (child, &(_, mh)) in children.iter().zip(child_measures.iter()) {
                        let h = match child.style.height {
                            Length::Fill(w) if flex_total > 0 => ((extra_h as u64 * w.max(1) as u64) / flex_total as u64) as u32,
                            Length::Fill(_) => 0,
                            _ => mh,
                        };
                        let h = h.clamp(child.style.min_height, child.style.max_height);
                        used_h = used_h.saturating_add(h);
                        heights.push(h);
                    }
                    let leftover = content.h.saturating_sub(used_h);
                    let (mut y, step_extra) = match node.style.justify {
                        Justify::Start => (content.y, 0u32),
                        Justify::Center => (content.y + (leftover / 2) as i32, 0),
                        Justify::End => (content.y + leftover as i32, 0),
                        Justify::SpaceBetween if children.len() > 1 => (content.y, leftover / (children.len() - 1) as u32),
                        Justify::SpaceBetween => (content.y, 0),
                    };

                    for (i, child) in children.iter().enumerate() {
                        let cw = match child.style.width {
                            Length::Fill(_) => content.w,
                            Length::Fixed(fw) => fw.min(content.w),
                            Length::Fit => {
                                if node.style.align == Align::Stretch {
                                    content.w
                                } else {
                                    child_measures[i].0.min(content.w)
                                }
                            }
                        }
                        .clamp(child.style.min_width, child.style.max_width.min(content.w));
                        let ch = heights[i];
                        let x_ltr = match node.style.align {
                            Align::Start | Align::Stretch => content.x,
                            Align::Center => content.x + ((content.w.saturating_sub(cw)) / 2) as i32,
                            Align::End => content.right() - cw as i32,
                        };
                        let mut cr = Rect::new(x_ltr, y, cw, ch);
                        if rtl {
                            cr = mirror_rect(content, cr);
                        }
                        arrange_node(child, cr, clip, rtl, scroll_offset, out);
                        y = y.saturating_add((ch + gap + step_extra) as i32);
                    }
                }
                Direction::Row => {
                    let mut fixed_w = total_gaps;
                    let mut flex_total = 0u32;
                    let mut child_measures: Vec<(u32, u32)> = Vec::with_capacity(children.len());
                    for child in children {
                        let m = measure_node(child, content.w, content.h);
                        child_measures.push(m);
                        match child.style.width {
                            Length::Fill(w) => flex_total = flex_total.saturating_add(w.max(1) as u32),
                            _ => fixed_w = fixed_w.saturating_add(m.0),
                        }
                    }
                    let extra_w = content.w.saturating_sub(fixed_w);
                    let mut widths: Vec<u32> = Vec::with_capacity(children.len());
                    let mut used_w = total_gaps;
                    for (child, &(mw, _)) in children.iter().zip(child_measures.iter()) {
                        let w = match child.style.width {
                            Length::Fill(wt) if flex_total > 0 => ((extra_w as u64 * wt.max(1) as u64) / flex_total as u64) as u32,
                            Length::Fill(_) => 0,
                            _ => mw,
                        };
                        let w = w.clamp(child.style.min_width, child.style.max_width);
                        used_w = used_w.saturating_add(w);
                        widths.push(w);
                    }
                    let leftover = content.w.saturating_sub(used_w);
                    let (mut x, step_extra) = match node.style.justify {
                        Justify::Start => (content.x, 0u32),
                        Justify::Center => (content.x + (leftover / 2) as i32, 0),
                        Justify::End => (content.x + leftover as i32, 0),
                        Justify::SpaceBetween if children.len() > 1 => (content.x, leftover / (children.len() - 1) as u32),
                        Justify::SpaceBetween => (content.x, 0),
                    };

                    for (i, child) in children.iter().enumerate() {
                        let cw = widths[i];
                        let ch = match child.style.height {
                            Length::Fill(_) => content.h,
                            Length::Fixed(fh) => fh.min(content.h),
                            Length::Fit => {
                                if node.style.align == Align::Stretch {
                                    content.h
                                } else {
                                    child_measures[i].1.min(content.h)
                                }
                            }
                        }
                        .clamp(child.style.min_height, child.style.max_height.min(content.h));
                        let y = match node.style.align {
                            Align::Start | Align::Stretch => content.y,
                            Align::Center => content.y + ((content.h.saturating_sub(ch)) / 2) as i32,
                            Align::End => content.bottom() - ch as i32,
                        };
                        let mut cr = Rect::new(x, y, cw, ch);
                        if rtl {
                            cr = mirror_rect(content, cr);
                        }
                        arrange_node(child, cr, clip, rtl, scroll_offset, out);
                        x = x.saturating_add((cw + gap + step_extra) as i32);
                    }
                }
                Direction::Overlay => {
                    for child in children {
                        let (mw, mh) = measure_node(child, content.w, content.h);
                        let cw = match child.style.width {
                            Length::Fill(_) => content.w,
                            Length::Fixed(fw) => fw.min(content.w),
                            Length::Fit => mw.min(content.w),
                        };
                        let ch = match child.style.height {
                            Length::Fill(_) => content.h,
                            Length::Fixed(fh) => fh.min(content.h),
                            Length::Fit => mh.min(content.h),
                        };
                        let cx = match node.style.align {
                            Align::Center => content.x + ((content.w.saturating_sub(cw)) / 2) as i32,
                            Align::End => content.right() - cw as i32,
                            _ => content.x,
                        };
                        let cy = match node.style.justify {
                            Justify::Center => content.y + ((content.h.saturating_sub(ch)) / 2) as i32,
                            Justify::End => content.bottom() - ch as i32,
                            _ => content.y,
                        };
                        let mut cr = Rect::new(cx, cy, cw, ch);
                        if rtl {
                            cr = mirror_rect(content, cr);
                        }
                        arrange_node(child, cr, clip, rtl, scroll_offset, out);
                    }
                }
            }
        }
        Widget::Scroll { child } => {
            let child_clip = clip.intersect(content);
            let avail_child_w = content.w.saturating_sub(SCROLLBAR_W + 4);
            let (_, ch) = measure_node(child, avail_child_w, u32::MAX / 2);
            let needs_sb = ch > content.h;
            let inner_w = if needs_sb { avail_child_w } else { content.w };
            let off = scroll_offset(node.id).min(ch.saturating_sub(content.h));
            out[my_idx].scroll_content_h = ch;
            if needs_sb {
                let sb_x = if rtl { content.x } else { content.right() - SCROLLBAR_W as i32 };
                out[my_idx].scrollbar_rect = Rect::new(sb_x, content.y + 2, SCROLLBAR_W, content.h.saturating_sub(4));
            }
            let child_x = if needs_sb && rtl { content.x + (SCROLLBAR_W + 4) as i32 } else { content.x };
            let child_rect = Rect::new(child_x, content.y - off as i32, inner_w, ch.max(content.h));
            arrange_node(child, child_rect, child_clip, rtl, scroll_offset, out);
        }
        Widget::Label { text, style, overflow, .. } => {
            if *overflow == TextOverflow::Wrap {
                out[my_idx].wrapped_lines = wrap_text_lines(text, *style, content.w);
            }
        }
        Widget::Stepper { .. } => {
            let btn_w = 30u32;
            let mut minus = Rect::new(rect.x, rect.y, btn_w, rect.h);
            let mut plus = Rect::new(rect.right() - btn_w as i32, rect.y, btn_w, rect.h);
            if rtl {
                minus = mirror_rect(rect, minus);
                plus = mirror_rect(rect, plus);
            }
            out[my_idx].sub_rects = vec![minus, plus];
        }
        Widget::SegmentedControl { options, .. } => {
            let n = options.len().max(1) as u32;
            let inner = rect.inset(2);
            let seg_w = inner.w / n;
            let mut subs = Vec::with_capacity(options.len());
            for i in 0..options.len() {
                let x = inner.x + (i as u32 * seg_w) as i32;
                let w = if i + 1 == options.len() { inner.right() - x } else { seg_w as i32 }.max(0) as u32;
                let mut r = Rect::new(x, inner.y, w, inner.h);
                if rtl {
                    r = mirror_rect(inner, r);
                }
                subs.push(r);
            }
            out[my_idx].sub_rects = subs;
        }
        Widget::Tabs { labels, .. } => {
            let ts = TypeRamp::BODY_MEDIUM;
            let mut x = rect.x;
            let mut subs = Vec::with_capacity(labels.len());
            for lbl in labels {
                let (lw, _) = measure_text(ts.family, ts.size_px, ts.weight, lbl);
                let w = lw.saturating_add(28).min(rect.right().saturating_sub(x).max(0) as u32);
                let mut r = Rect::new(x, rect.y, w, rect.h);
                if rtl {
                    r = mirror_rect(rect, r);
                }
                subs.push(r);
                x = x.saturating_add(w as i32);
            }
            out[my_idx].sub_rects = subs;
        }
        Widget::Table { columns, rows, row_height, show_header, .. } => {
            let rh = (*row_height).max(24);
            let hdr_h = if *show_header { 30 } else { 0 };
            let body_rect = Rect::new(content.x, content.y + hdr_h as i32, content.w, content.h.saturating_sub(hdr_h));
            let total_body_h = (rows.len() as u32).saturating_mul(rh);
            let needs_sb = total_body_h > body_rect.h;
            let table_w = if needs_sb { body_rect.w.saturating_sub(SCROLLBAR_W + 4) } else { body_rect.w };
            let off = scroll_offset(node.id).min(total_body_h.saturating_sub(body_rect.h));
            let first = (off / rh) as usize;
            let vis_count = (body_rect.h / rh) as usize + 2;
            let end = first.saturating_add(vis_count).min(rows.len());
            out[my_idx].scroll_content_h = total_body_h;
            out[my_idx].visible_rows = first..end;
            out[my_idx].column_widths = resolve_table_columns(columns, table_w);
            if needs_sb {
                let sb_x = if rtl { body_rect.x } else { body_rect.right() - SCROLLBAR_W as i32 };
                out[my_idx].scrollbar_rect = Rect::new(sb_x, body_rect.y + 2, SCROLLBAR_W, body_rect.h.saturating_sub(4));
            }
        }
        Widget::Sidebar { title, items, .. } => {
            let mut y = rect.y + if title.is_some() { 38 } else { 10 };
            let mut subs = Vec::with_capacity(items.len());
            for _ in items {
                subs.push(Rect::new(rect.x + 8, y, rect.w.saturating_sub(16), 32));
                y += 36;
            }
            out[my_idx].sub_rects = subs;
            out[my_idx].scroll_content_h = (y - rect.y).max(0) as u32;
        }
        Widget::Card { title, grouped_dividers, children } => {
            let title_h = if title.is_some() { 32 } else { 0 };
            let mut y = content.y + title_h;
            for (idx, child) in children.iter().enumerate() {
                if idx > 0 {
                    y += if *grouped_dividers { 1 } else { node.style.gap as i32 };
                }
                let (mw, mh) = measure_node(child, content.w, content.bottom().saturating_sub(y).max(0) as u32);
                let cw = match child.style.width {
                    Length::Fill(_) => content.w,
                    Length::Fixed(fw) => fw.min(content.w),
                    Length::Fit => mw.min(content.w),
                };
                let mut cr = Rect::new(content.x, y, cw, mh);
                if rtl {
                    cr = mirror_rect(content, cr);
                }
                arrange_node(child, cr, clip, rtl, scroll_offset, out);
                y += mh as i32;
            }
        }
        Widget::TitleBar { leading, trailing, show_window_controls, .. } => {
            let pad_x = 12i32;
            let ctrl_sz = 26u32;
            let ctrl_gap = 6u32;
            let ctrl_y = rect.y + ((rect.h.saturating_sub(ctrl_sz)) / 2) as i32;
            let mut lx = rect.x + pad_x;

            for child in leading {
                let (mw, mh) = measure_node(child, rect.w / 3, rect.h.saturating_sub(8));
                let cy = rect.y + ((rect.h.saturating_sub(mh)) / 2) as i32;
                let mut cr = Rect::new(lx, cy, mw, mh);
                if rtl {
                    cr = mirror_rect(rect, cr);
                }
                arrange_node(child, cr, clip, rtl, scroll_offset, out);
                lx += (mw + 8) as i32;
            }

            let mut rx = rect.right() - pad_x;
            let mut ctrl_rects = Vec::new();
            if *show_window_controls {
                // Arrange right-to-left: Close, Expand, Split, Minimize, then reverse into [Min, Split, Expand, Close].
                let mut rev = Vec::with_capacity(4);
                for _ in 0..4 {
                    rx -= ctrl_sz as i32;
                    let mut r = Rect::new(rx, ctrl_y, ctrl_sz, ctrl_sz);
                    if rtl {
                        r = mirror_rect(rect, r);
                    }
                    rev.push(r);
                    rx -= ctrl_gap as i32;
                }
                rev.reverse();
                ctrl_rects = rev;
                rx -= 6;
            }

            for child in trailing.iter().rev() {
                let (mw, mh) = measure_node(child, rect.w / 3, rect.h.saturating_sub(8));
                rx -= mw as i32;
                let cy = rect.y + ((rect.h.saturating_sub(mh)) / 2) as i32;
                let mut cr = Rect::new(rx, cy, mw, mh);
                if rtl {
                    cr = mirror_rect(rect, cr);
                }
                arrange_node(child, cr, clip, rtl, scroll_offset, out);
                rx -= 8;
            }

            let drag_w = (rx - lx).max(0) as u32;
            let mut drag = Rect::new(lx, rect.y, drag_w, rect.h);
            if rtl {
                drag = mirror_rect(rect, drag);
            }
            out[my_idx].sub_rects = ctrl_rects;
            out[my_idx].drag_rect = drag;
        }
        Widget::Menu { items } => {
            let mut y = content.y;
            let mut subs = Vec::with_capacity(items.len());
            for item in items {
                subs.push(Rect::new(content.x, y, content.w, 30));
                y += 30;
                if item.separator_after {
                    y += 9;
                }
            }
            out[my_idx].sub_rects = subs;
        }
        Widget::Sheet { body, content: body_children, primary_label, cancel_label, .. } => {
            let dialog_w = rect.w.saturating_sub(48).clamp(260, 440);
            let inner_w = dialog_w.saturating_sub(40);
            let lines = wrap_text_lines(body, TypeRamp::BODY, inner_w);
            let body_h = (lines.len() as u32).saturating_mul(TypeRamp::BODY.line_height);
            let mut extra_h = 0u32;
            for ch in body_children {
                let (_, h) = measure_node(ch, inner_w, rect.h / 2);
                extra_h = extra_h.saturating_add(h + 8);
            }
            let dialog_h = (24 + 26 + 8 + body_h + extra_h + 16 + 34 + 20).min(rect.h.saturating_sub(32));
            let dx = rect.x + ((rect.w.saturating_sub(dialog_w)) / 2) as i32;
            let dy = rect.y + ((rect.h.saturating_sub(dialog_h)) / 2) as i32;
            let dialog_rect = Rect::new(dx, dy, dialog_w, dialog_h);

            let mut cy = dy + 24 + 26 + 8 + body_h as i32 + 8;
            for ch in body_children {
                let (_, h) = measure_node(ch, inner_w, rect.h / 2);
                let cr = Rect::new(dx + 20, cy, inner_w, h);
                arrange_node(ch, cr, clip.intersect(dialog_rect), rtl, scroll_offset, out);
                cy += (h + 8) as i32;
            }

            let btn_y = dialog_rect.bottom() - 20 - 32;
            let pw = measure_text(TypeRamp::BODY_MEDIUM.family, TypeRamp::BODY_MEDIUM.size_px, TypeRamp::BODY_MEDIUM.weight, primary_label)
                .0
                .saturating_add(32)
                .max(84);
            let mut primary_r = Rect::new(dialog_rect.right() - 20 - pw as i32, btn_y, pw, 32);
            let mut cancel_r = if let Some(lbl) = cancel_label {
                let cw = measure_text(TypeRamp::BODY_MEDIUM.family, TypeRamp::BODY_MEDIUM.size_px, TypeRamp::BODY_MEDIUM.weight, lbl)
                    .0
                    .saturating_add(28)
                    .max(76);
                Rect::new(primary_r.x - 10 - cw as i32, btn_y, cw, 32)
            } else {
                Rect::EMPTY
            };
            if rtl {
                primary_r = mirror_rect(dialog_rect, primary_r);
                if !cancel_r.is_empty() {
                    cancel_r = mirror_rect(dialog_rect, cancel_r);
                }
            }
            out[my_idx].wrapped_lines = lines;
            out[my_idx].sub_rects = vec![dialog_rect, primary_r, cancel_r];
        }
        Widget::EmptyState { message, action_label, .. } => {
            let max_text_w = rect.w.saturating_sub(32).min(340);
            let lines = wrap_text_lines(message, TypeRamp::BODY, max_text_w);
            let msg_h = (lines.len() as u32).saturating_mul(TypeRamp::BODY.line_height);
            let act_h = if action_label.is_some() { 42 } else { 0 };
            let total_h = 32 + 8 + 24 + 4 + msg_h + act_h;
            let top_y = rect.y + ((rect.h.saturating_sub(total_h)) / 2) as i32;
            let action_r = if let Some(lbl) = action_label {
                let aw = measure_text(TypeRamp::BODY_MEDIUM.family, TypeRamp::BODY_MEDIUM.size_px, TypeRamp::BODY_MEDIUM.weight, lbl)
                    .0
                    .saturating_add(32)
                    .max(96);
                let ay = (top_y + (32 + 8 + 24 + 4 + msg_h + 10) as i32).min(rect.bottom().saturating_sub(32));
                Rect::new(rect.x + ((rect.w.saturating_sub(aw)) / 2) as i32, ay, aw, 32)
            } else {
                Rect::EMPTY
            };
            out[my_idx].wrapped_lines = lines;
            out[my_idx].sub_rects = vec![Rect::new(rect.x, top_y, rect.w, total_h.min(rect.h)), action_r];
        }
        _ => {}
    }
}
