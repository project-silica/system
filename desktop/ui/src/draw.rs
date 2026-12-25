//! Analytical signed-distance antialiased vector primitives and crisp `1.5 px`
//! monochrome geometric icons.

use crate::font::{FontFamily, GlyphAtlas, Weight, draw_text_truncated};
use crate::gamma::{BlendLut, Canvas, LIN_TO_SRGB, Rect, SRGB_TO_LIN, blend_pixel_linear};
use crate::math::{ceil_f32, cos_f32, floor_f32, round_f32, sin_f32, sqrt_f32};
use crate::tokens::{Color, Elevation};

/// Signed distance from point `(px, py)` to a rounded box centered at `(cx, cy)`
/// with half-extents `(hx, hy)` and corner radius `r`.
/// Negative inside, positive outside.
#[inline]
pub fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (hx - r);
    let qy = (py - cy).abs() - (hy - r);
    let ox = if qx > 0.0 { qx } else { 0.0 };
    let oy = if qy > 0.0 { qy } else { 0.0 };
    let outside = sqrt_f32(ox * ox + oy * oy);
    let inside = qx.max(qy).min(0.0);
    outside + inside - r
}

/// Signed distance from `(px, py)` to the line segment `(x0, y0)-(x1, y1)`.
#[inline]
fn dist_point_segment(px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32) -> f32 {
    let vx = x1 - x0;
    let vy = y1 - y0;
    let wx = px - x0;
    let wy = py - y0;
    let len_sq = vx * vx + vy * vy;
    let t = if len_sq <= 1e-6 { 0.0 } else { ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0) };
    let dx = wx - vx * t;
    let dy = wy - vy * t;
    sqrt_f32(dx * dx + dy * dy)
}

#[inline]
fn cov_from_sdf(d: f32) -> u8 {
    let c = (0.5 - d).clamp(0.0, 1.0);
    (c * 255.0 + 0.5) as u8
}

/// Pixels of a row whose coverage is worked out once for many rows.
const COLUMNS: usize = 64;

/// Blend `color` over `area` by the coverage `cov(x, y)` of an outline whose
/// corners and edges lie outside `inner`, and which covers nothing inside it.
///
/// Above and below `inner` such a coverage is the same in all of its columns,
/// and beside it in all of its rows: only the corners need every pixel's own.
fn blend_outline(canvas: &mut Canvas<'_>, area: Rect, inner: Rect, color: Color, cov: impl Fn(i32, i32) -> u8) {
    let stride = canvas.stride as usize;
    let place = |x: i32, y: i32| (y as usize) * stride + x as usize;
    let blend = |px: &mut u32, cov: u8| {
        if cov != 0 {
            *px = blend_pixel_linear(*px, color, cov);
        }
    };
    let x0 = inner.x.clamp(area.x, area.right());
    let x1 = inner.right().clamp(x0, area.right());
    let y0 = inner.y.clamp(area.y, area.bottom());
    let y1 = inner.bottom().clamp(y0, area.bottom());

    let mut lut: Option<(u8, BlendLut)> = None;
    for y in (area.y..y0).chain(y1..area.bottom()) {
        for x in (area.x..x0).chain(x1..area.right()) {
            blend(&mut canvas.pixels[place(x, y)], cov(x, y));
        }
        if x0 == x1 {
            continue;
        }
        // Rows next to each other often have the same alpha, too.
        let color = color.with_alpha(((color.a as u32 * cov(x0, y) as u32 + 127) / 255) as u8);
        let span = &mut canvas.pixels[place(x0, y)..][..(x1 - x0) as usize];
        if color.a == 255 {
            span.fill(color.to_bgra_u32());
        } else if color.a != 0 {
            if lut.as_ref().is_none_or(|(a, _)| *a != color.a) {
                lut = Some((color.a, BlendLut::new(color)));
            }
            if let Some((_, lut)) = &lut {
                lut.blend_span(span, color);
            }
        }
    }

    if y0 == y1 {
        return;
    }
    for (from, to) in [(area.x, x0), (x1, area.right())] {
        for x in (from..to).step_by(COLUMNS) {
            let n = COLUMNS.min((to - x) as usize);
            let covs: [u8; COLUMNS] = core::array::from_fn(|i| if i < n { cov(x + i as i32, y0) } else { 0 });
            if covs == [0; COLUMNS] {
                continue;
            }
            for y in y0..y1 {
                for (px, &cov) in canvas.pixels[place(x, y)..][..n].iter_mut().zip(&covs) {
                    blend(px, cov);
                }
            }
        }
    }
}

/// Fill an antialiased rounded rectangle using analytical SDF coverage and linear-light sRGB blending.
pub fn fill_rounded_rect(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, color: Color) {
    if color.a == 0 || rect.is_empty() {
        return;
    }
    let rect = canvas.to_phys_rect(rect);
    let radius = canvas.to_phys_f32(radius);
    let clipped = rect.intersect(canvas.clip);
    if clipped.is_empty() {
        return;
    }
    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let r = radius.clamp(0.0, hx.min(hy));
    if r <= 0.25 {
        canvas.blend_rect_phys(rect, color);
        return;
    }

    let cx = (rect.x as f32) + hx;
    let cy = (rect.y as f32) + hy;
    let ri = ceil_f32(r + 1.0) as i32;
    let inner_x0 = rect.x + ri;
    let inner_x1 = rect.right() - ri;
    let inner_y0 = rect.y + ri;
    let inner_y1 = rect.bottom() - ri;
    let stride = canvas.stride as usize;
    let opaque_px = color.with_alpha(255).to_bgra_u32();
    let blend_lut = (color.a < 255 && (clipped.w as usize).saturating_mul(clipped.h as usize) >= 64).then(|| BlendLut::new(color));

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let in_mid_y = y >= inner_y0 && y < inner_y1;
        let row = (y as usize) * stride;
        if in_mid_y && inner_x0 < inner_x1 {
            // Fast horizontal span in the strictly-interior middle band.
            let sx0 = clipped.x.max(rect.x) as usize;
            let sx1 = clipped.right().min(rect.right()) as usize;
            if color.a == 255 {
                canvas.pixels[row + sx0..row + sx1].fill(opaque_px);
            } else if let Some(ref lut) = blend_lut {
                lut.blend_span(&mut canvas.pixels[row + sx0..row + sx1], color);
            } else {
                for p in &mut canvas.pixels[row + sx0..row + sx1] {
                    *p = blend_pixel_linear(*p, color, 255);
                }
            }
            continue;
        }
        let mid_x0 = clipped.x.max(inner_x0);
        let mid_x1 = clipped.right().min(inner_x1);
        let has_mid_span = y > rect.y && y < rect.bottom() - 1 && mid_x0 < mid_x1;
        let left_end = if has_mid_span { mid_x0 } else { clipped.right() };
        for x in clipped.x..left_end {
            let px = (x as f32) + 0.5;
            let d = sd_rounded_box(px, py, cx, cy, hx, hy, r);
            let cov = cov_from_sdf(d);
            if cov != 0 {
                let p = &mut canvas.pixels[row + x as usize];
                *p = blend_pixel_linear(*p, color, cov);
            }
        }
        if has_mid_span {
            let span = &mut canvas.pixels[row + mid_x0 as usize..row + mid_x1 as usize];
            if color.a == 255 {
                span.fill(opaque_px);
            } else if let Some(ref lut) = blend_lut {
                lut.blend_span(span, color);
            } else {
                for p in span {
                    *p = blend_pixel_linear(*p, color, 255);
                }
            }
            for x in mid_x1..clipped.right() {
                let px = (x as f32) + 0.5;
                let d = sd_rounded_box(px, py, cx, cy, hx, hy, r);
                let cov = cov_from_sdf(d);
                if cov != 0 {
                    let p = &mut canvas.pixels[row + x as usize];
                    *p = blend_pixel_linear(*p, color, cov);
                }
            }
        }
    }
}

/// Stroke an antialiased rounded rectangle inset by logical `width_px` inside logical `rect`.
pub fn stroke_rounded_rect(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, width_px: f32, color: Color) {
    let phys_rect = canvas.to_phys_rect(rect);
    let phys_r = canvas.to_phys_f32(radius);
    let phys_w = canvas.to_phys_f32(width_px);
    stroke_rounded_rect_phys(canvas, phys_rect, phys_r, phys_w, color);
}

/// Stroke an antialiased rounded rectangle using physical coordinates directly.
pub(crate) fn stroke_rounded_rect_phys(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, width_px: f32, color: Color) {
    if color.a == 0 || rect.is_empty() || width_px <= 0.0 {
        return;
    }
    let clipped = rect.intersect(canvas.clip).intersect(canvas.bounds());
    if clipped.is_empty() {
        return;
    }
    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let r = radius.clamp(0.0, hx.min(hy));
    let cx = (rect.x as f32) + hx;
    let cy = (rect.y as f32) + hy;
    let half_w = width_px * 0.5;
    let margin = ceil_f32(r + width_px + 2.0) as i32;
    blend_outline(canvas, clipped, rect.inset(margin), color, |x, y| {
        let d_outer = sd_rounded_box(x as f32 + 0.5, y as f32 + 0.5, cx, cy, hx, hy, r);
        cov_from_sdf((d_outer + half_w).abs() - half_w)
    });
}

/// Fill an antialiased rounded rectangle with an inset `border_w`-pixel border in a single
/// analytical pass, eliminating double-coverage corner anti-aliasing seams.
pub fn fill_rounded_rect_bordered(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, fill: Color, border: Color, border_w: f32) {
    if rect.is_empty() {
        return;
    }
    if border.a == 0 || border_w <= 0.0 {
        fill_rounded_rect(canvas, rect, radius, fill);
        return;
    }
    if fill.a == 0 {
        stroke_rounded_rect(canvas, rect, radius, border_w, border);
        return;
    }
    let rect = canvas.to_phys_rect(rect);
    let radius = canvas.to_phys_f32(radius);
    let border_w = canvas.to_phys_f32(border_w);
    let clipped = rect.intersect(canvas.clip).intersect(canvas.bounds());
    if clipped.is_empty() {
        return;
    }

    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let r = radius.clamp(0.0, hx.min(hy));
    let cx = (rect.x as f32) + hx;
    let cy = (rect.y as f32) + hy;

    // Strictly interior fast-path band where inner_cov == 1.0 and border_cov == 0.0.
    let inner_margin = ceil_f32(r + border_w + 1.5) as i32;
    let edge_margin = ceil_f32(border_w + 1.5) as i32;
    let fast_y0 = rect.y + inner_margin;
    let fast_y1 = rect.bottom() - inner_margin;
    let fast_x0 = rect.x + edge_margin;
    let fast_x1 = rect.right() - edge_margin;
    let top_fast_x0 = rect.x + inner_margin;
    let top_fast_x1 = rect.right() - inner_margin;

    let fill_a_f = (fill.a as f32) * (1.0 / 255.0);
    let border_a_f = (border.a as f32) * (1.0 / 255.0);
    let fl_r = SRGB_TO_LIN[fill.r as usize] as f32;
    let fl_g = SRGB_TO_LIN[fill.g as usize] as f32;
    let fl_b = SRGB_TO_LIN[fill.b as usize] as f32;
    let bl_r = SRGB_TO_LIN[border.r as usize] as f32;
    let bl_g = SRGB_TO_LIN[border.g as usize] as f32;
    let bl_b = SRGB_TO_LIN[border.b as usize] as f32;
    let fill_opaque_px = fill.with_alpha(255).to_bgra_u32();
    let stride = canvas.stride as usize;

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let row = (y as usize) * stride;
        let in_mid_y = y >= fast_y0 && y < fast_y1;
        let in_vert_inner = y >= rect.y + edge_margin && y < rect.bottom() - edge_margin;
        for x in clipped.x..clipped.right() {
            if (in_mid_y && x >= fast_x0 && x < fast_x1) || (in_vert_inner && x >= top_fast_x0 && x < top_fast_x1) {
                let p = &mut canvas.pixels[row + x as usize];
                *p = if fill.a == 255 { fill_opaque_px } else { blend_pixel_linear(*p, fill, 255) };
                continue;
            }
            let px = (x as f32) + 0.5;
            let d_outer = sd_rounded_box(px, py, cx, cy, hx, hy, r);
            let outer_cov = (0.5 - d_outer).clamp(0.0, 1.0);
            if outer_cov <= 0.0 {
                continue;
            }
            let inner_cov = (0.5 - (d_outer + border_w)).clamp(0.0, 1.0);
            let border_cov = (outer_cov - inner_cov).clamp(0.0, 1.0);

            let a_fill = fill_a_f * inner_cov;
            let a_border = border_a_f * border_cov;
            let a_src = (a_fill + a_border).min(1.0);
            if a_src <= 0.0 {
                continue;
            }

            let dst = &mut canvas.pixels[row + x as usize];
            let dst_px = *dst;
            let dst_a = ((dst_px >> 24) & 0xFF) as f32 * (1.0 / 255.0);
            let inv_src = 1.0 - a_src;

            let src_r = fl_r * a_fill + bl_r * a_border;
            let src_g = fl_g * a_fill + bl_g * a_border;
            let src_b = fl_b * a_fill + bl_b * a_border;

            if dst_a >= 0.999 {
                let db = SRGB_TO_LIN[(dst_px & 0xFF) as usize] as f32;
                let dg = SRGB_TO_LIN[((dst_px >> 8) & 0xFF) as usize] as f32;
                let dr = SRGB_TO_LIN[((dst_px >> 16) & 0xFF) as usize] as f32;
                let or = LIN_TO_SRGB[((src_r + dr * inv_src + 0.5) as usize).min(4095)] as u32;
                let og = LIN_TO_SRGB[((src_g + dg * inv_src + 0.5) as usize).min(4095)] as u32;
                let ob = LIN_TO_SRGB[((src_b + db * inv_src + 0.5) as usize).min(4095)] as u32;
                *dst = 0xFF00_0000 | (or << 16) | (og << 8) | ob;
            } else {
                let dst_w = dst_a * inv_src;
                let out_a = (a_src + dst_w).min(1.0);
                if out_a <= 1e-6 {
                    continue;
                }
                let inv_out = 1.0 / out_a;
                let db = SRGB_TO_LIN[(dst_px & 0xFF) as usize] as f32;
                let dg = SRGB_TO_LIN[((dst_px >> 8) & 0xFF) as usize] as f32;
                let dr = SRGB_TO_LIN[((dst_px >> 16) & 0xFF) as usize] as f32;
                let or = LIN_TO_SRGB[(((src_r + dr * dst_w) * inv_out + 0.5) as usize).min(4095)] as u32;
                let og = LIN_TO_SRGB[(((src_g + dg * dst_w) * inv_out + 0.5) as usize).min(4095)] as u32;
                let ob = LIN_TO_SRGB[(((src_b + db * dst_w) * inv_out + 0.5) as usize).min(4095)] as u32;
                let oa = ((out_a * 255.0 + 0.5) as u32).min(255);
                *dst = (oa << 24) | (or << 16) | (og << 8) | ob;
            }
        }
    }
}

/// Fill an antialiased circle centered at logical `(cx, cy)` with logical radius `r`.
pub fn fill_circle(canvas: &mut Canvas<'_>, cx: f32, cy: f32, r: f32, color: Color) {
    if color.a == 0 || r <= 0.0 {
        return;
    }
    let cx = canvas.to_phys_f32(cx);
    let cy = canvas.to_phys_f32(cy);
    let r = canvas.to_phys_f32(r);
    let x0 = floor_f32(cx - r - 1.5) as i32;
    let y0 = floor_f32(cy - r - 1.5) as i32;
    let x1 = ceil_f32(cx + r + 1.5) as i32;
    let y1 = ceil_f32(cy + r + 1.5) as i32;
    let bbox = Rect::new(x0, y0, (x1 - x0).max(0) as u32, (y1 - y0).max(0) as u32).intersect(canvas.clip);
    if bbox.is_empty() {
        return;
    }
    let stride = canvas.stride as usize;
    for y in bbox.y..bbox.bottom() {
        let dy = (y as f32) + 0.5 - cy;
        let row = (y as usize) * stride;
        for x in bbox.x..bbox.right() {
            let dx = (x as f32) + 0.5 - cx;
            let d = sqrt_f32(dx * dx + dy * dy) - r;
            let cov = cov_from_sdf(d);
            if cov != 0 {
                let p = &mut canvas.pixels[row + x as usize];
                *p = blend_pixel_linear(*p, color, cov);
            }
        }
    }
}

/// Stroke an antialiased circle centered at logical `(cx, cy)` with logical radius `r` and stroke `width_px`.
pub fn stroke_circle(canvas: &mut Canvas<'_>, cx: f32, cy: f32, r: f32, width_px: f32, color: Color) {
    if color.a == 0 || r <= 0.0 || width_px <= 0.0 {
        return;
    }
    let cx = canvas.to_phys_f32(cx);
    let cy = canvas.to_phys_f32(cy);
    let r = canvas.to_phys_f32(r);
    let width_px = canvas.to_phys_f32(width_px);
    let half_w = width_px * 0.5;
    let pad = r + half_w + 1.5;
    let x0 = floor_f32(cx - pad) as i32;
    let y0 = floor_f32(cy - pad) as i32;
    let x1 = ceil_f32(cx + pad) as i32;
    let y1 = ceil_f32(cy + pad) as i32;
    let bbox = Rect::new(x0, y0, (x1 - x0).max(0) as u32, (y1 - y0).max(0) as u32).intersect(canvas.clip);
    if bbox.is_empty() {
        return;
    }
    let stride = canvas.stride as usize;
    for y in bbox.y..bbox.bottom() {
        let dy = (y as f32) + 0.5 - cy;
        let row = (y as usize) * stride;
        for x in bbox.x..bbox.right() {
            let dx = (x as f32) + 0.5 - cx;
            let d = (sqrt_f32(dx * dx + dy * dy) - r).abs() - half_w;
            let cov = cov_from_sdf(d);
            if cov != 0 {
                let p = &mut canvas.pixels[row + x as usize];
                *p = blend_pixel_linear(*p, color, cov);
            }
        }
    }
}

/// Snap an axis-aligned coordinate to pixel centers (for odd widths) or pixel edges (for even widths)
/// so crisp 1–2 px icon strokes never soften across adjacent pixel rows/columns.
#[inline]
fn snap_axis_coord(v: f32, thickness: f32) -> f32 {
    let odd_px = (round_f32(thickness) as i32) & 1 == 1;
    if odd_px { floor_f32(v) + 0.5 } else { round_f32(v) }
}

/// Draw an antialiased round-capped line segment from logical `(x0, y0)` to `(x1, y1)` with logical `thickness`.
/// Axis-aligned horizontal and vertical strokes are pixel-snapped for crisp rendering at 1x and 2x.
pub fn draw_line_aa(canvas: &mut Canvas<'_>, x0: f32, y0: f32, x1: f32, y1: f32, thickness: f32, color: Color) {
    if color.a == 0 || thickness <= 0.0 {
        return;
    }
    let mut x0 = canvas.to_phys_f32(x0);
    let mut y0 = canvas.to_phys_f32(y0);
    let mut x1 = canvas.to_phys_f32(x1);
    let mut y1 = canvas.to_phys_f32(y1);
    let thickness = canvas.to_phys_f32(thickness);
    if (x0 - x1).abs() < 0.05 {
        let sx = snap_axis_coord(0.5 * (x0 + x1), thickness);
        x0 = sx;
        x1 = sx;
    }
    if (y0 - y1).abs() < 0.05 {
        let sy = snap_axis_coord(0.5 * (y0 + y1), thickness);
        y0 = sy;
        y1 = sy;
    }
    let half_t = thickness * 0.5;
    let pad = half_t + 1.5;
    let min_x = floor_f32(x0.min(x1) - pad) as i32;
    let min_y = floor_f32(y0.min(y1) - pad) as i32;
    let max_x = ceil_f32(x0.max(x1) + pad) as i32;
    let max_y = ceil_f32(y0.max(y1) + pad) as i32;
    let bbox = Rect::new(min_x, min_y, (max_x - min_x).max(0) as u32, (max_y - min_y).max(0) as u32).intersect(canvas.clip);
    if bbox.is_empty() {
        return;
    }
    let stride = canvas.stride as usize;
    for y in bbox.y..bbox.bottom() {
        let py = (y as f32) + 0.5;
        let row = (y as usize) * stride;
        for x in bbox.x..bbox.right() {
            let px = (x as f32) + 0.5;
            let d = dist_point_segment(px, py, x0, y0, x1, y1) - half_t;
            let cov = cov_from_sdf(d);
            if cov != 0 {
                let p = &mut canvas.pixels[row + x as usize];
                *p = blend_pixel_linear(*p, color, cov);
            }
        }
    }
}

/// Draw a soft architectural elevation shadow strictly OUTSIDE logical rounded `rect`
/// (masking out pixels inside `rect` with complementary edge AA), so translucent glass panels
/// never receive interior shadow darkening.
pub(crate) fn draw_shadow_outside(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, color: Color, spread: i32, dy: i32) {
    if color.a == 0 || rect.is_empty() || spread <= 0 {
        return;
    }
    let rect = canvas.to_phys_rect(rect);
    let radius = canvas.to_phys_f32(radius);
    let spread = canvas.to_phys_i32(spread).max(1);
    let dy = canvas.to_phys_i32(dy);
    let sp = spread as f32;
    let outer = Rect::new(
        rect.x - spread,
        rect.y + dy - spread,
        rect.w.saturating_add((spread * 2) as u32),
        rect.h.saturating_add((spread * 2) as u32),
    )
    .intersect(canvas.clip)
    .intersect(canvas.bounds());
    if outer.is_empty() {
        return;
    }

    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let r = radius.clamp(0.0, hx.min(hy));
    let cx = (rect.x as f32) + hx;
    let cy_rect = (rect.y as f32) + hy;
    let cy_shad = cy_rect + (dy as f32);

    // Inside the panel and its shadow both, away from their corners, nothing shows.
    let core = rect.inset(ceil_f32(r + 1.0) as i32);
    let core = Rect::new(core.x, core.y + dy.max(0), core.w, core.h.saturating_sub(dy.unsigned_abs()));
    blend_outline(canvas, outer, core, color, |x, y| {
        let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
        // Exclude pixels strictly inside the casting panel rounded rect.
        let outside_mask = (sd_rounded_box(px, py, cx, cy_rect, hx, hy, r) + 0.5).clamp(0.0, 1.0);
        if outside_mask <= 0.0 {
            return 0;
        }
        let d = sd_rounded_box(px, py, cx, cy_shad, hx, hy, r);
        if d >= sp {
            return 0;
        }
        // Smooth cubic falloff outside the box edge.
        let t = (d / sp).clamp(0.0, 1.0);
        let falloff = (1.0 - t) * (1.0 - t) * (1.0 - 0.35 * t) * outside_mask;
        (falloff * 255.0 + 0.5) as u8
    });
}

/// Draw a layered ambient + directional key elevation shadow strictly outside logical `rect`
/// using a Silica Glass [`Elevation`] token.
pub fn draw_elevation_shadow_outside(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, elevation: Elevation, dark: bool) {
    let spec = elevation.spec(dark);
    if spec.ambient_spread > 0 && spec.ambient_alpha > 0 {
        let base = if dark { Color::rgba(0, 4, 10, spec.ambient_alpha) } else { Color::rgba(20, 24, 28, spec.ambient_alpha) };
        draw_shadow_outside(canvas, rect, radius, base, spec.ambient_spread as i32, spec.ambient_offset_y);
    }
    if spec.key_spread > 0 && spec.key_alpha > 0 {
        let key = if dark { Color::rgba(0, 2, 6, spec.key_alpha) } else { Color::rgba(16, 20, 24, spec.key_alpha) };
        draw_shadow_outside(canvas, rect, radius, key, spec.key_spread as i32, spec.key_offset_y);
    }
}

/// Draw a full-pill badge (`radius = height / 2`) with optional 1 px border and centered,
/// strictly clipped/truncated caption text.
pub fn draw_pill(
    canvas: &mut Canvas<'_>,
    rect: Rect,
    fill: Color,
    border: Option<Color>,
    text_opt: Option<(&mut GlyphAtlas, &str, Color)>,
) {
    if rect.is_empty() {
        return;
    }
    let radius = (rect.h as f32) * 0.5;
    if let Some(b) = border {
        fill_rounded_rect_bordered(canvas, rect, radius, fill, b, 1.0);
    } else {
        fill_rounded_rect(canvas, rect, radius, fill);
    }
    if let Some((atlas, label, text_color)) = text_opt {
        let pad = ((rect.h / 4) as i32).clamp(4, 8);
        let max_w = rect.w.saturating_sub((pad * 2) as u32);
        if max_w > 0 {
            let size = ((rect.h as i32) - 8).clamp(9, 13) as u16;
            let (tw, th) = atlas.measure_text(FontFamily::Sans, size, Weight::Medium, label);
            let tx = if tw <= max_w { rect.x + ((rect.w as i32 - tw as i32) / 2) } else { rect.x + pad };
            let ty = rect.y + ((rect.h as i32 - th as i32) / 2);
            let mut clipped = canvas.with_clip(rect.inset(1));
            draw_text_truncated(&mut clipped, atlas, tx, ty, max_w, FontFamily::Sans, size, Weight::Medium, text_color, label);
        }
    }
}

/// Crisp `1.5 px`-stroke geometric monochrome vector icons used across Silica OS chrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icon {
    Prism,
    Terminal,
    Files,
    Settings,
    Browser,
    Shield,
    Close,
    Minimize,
    Expand,
    Restore,
    Split,
    Back,
    Forward,
    Reload,
    Stop,
    Plus,
    Minus,
    ChevronRight,
    Folder,
    FolderPlus,
    File,
    Copy,
    Trash,
    Lock,
    Search,
    Volume,
    VolumeMuted,
    Check,
    Refresh,
    Sun,
    Moon,
}

/// Render geometric vector `icon` centered within `rect` in `color`.
pub fn draw_icon(canvas: &mut Canvas<'_>, icon: Icon, rect: Rect, color: Color) {
    if rect.is_empty() || color.a == 0 {
        return;
    }
    let s = (rect.w.min(rect.h) as f32).max(8.0);
    let cx = (rect.x as f32) + (rect.w as f32) * 0.5;
    let cy = (rect.y as f32) + (rect.h as f32) * 0.5;
    let stroke = (s * 0.082).clamp(1.25, 1.85);
    let r = s * 0.42;

    match icon {
        Icon::Prism => {
            // Faceted crystalline Silica prism: tall diamond + inner refraction edges.
            let top = (cx, cy - r);
            let right = (cx + r * 0.88, cy);
            let bot = (cx, cy + r);
            let left = (cx - r * 0.88, cy);
            let mid = (cx, cy - r * 0.12);
            draw_line_aa(canvas, top.0, top.1, right.0, right.1, stroke, color);
            draw_line_aa(canvas, right.0, right.1, bot.0, bot.1, stroke, color);
            draw_line_aa(canvas, bot.0, bot.1, left.0, left.1, stroke, color);
            draw_line_aa(canvas, left.0, left.1, top.0, top.1, stroke, color);
            // Internal prism facets (slightly softer for crystalline depth).
            let facet = color.with_alpha(((color.a as u32) * 165 / 255) as u8);
            draw_line_aa(canvas, left.0, left.1, mid.0, mid.1, stroke * 0.8, facet);
            draw_line_aa(canvas, right.0, right.1, mid.0, mid.1, stroke * 0.8, facet);
            draw_line_aa(canvas, top.0, top.1, mid.0, mid.1, stroke * 0.8, facet);
            draw_line_aa(canvas, bot.0, bot.1, mid.0, mid.1, stroke * 0.8, facet);
        }
        Icon::Terminal => {
            // Rounded terminal frame + `>_` prompt glyph.
            let bx = floor_f32(cx - r) as i32;
            let by = floor_f32(cy - r * 0.82) as i32;
            let bw = ceil_f32(r * 2.0) as u32;
            let bh = ceil_f32(r * 1.64) as u32;
            stroke_rounded_rect(canvas, Rect::new(bx, by, bw, bh), (s * 0.14).max(2.0), stroke, color);
            // `>` chevron
            let lx = cx - r * 0.52;
            let mx = cx - r * 0.12;
            draw_line_aa(canvas, lx, cy - r * 0.28, mx, cy, stroke, color);
            draw_line_aa(canvas, mx, cy, lx, cy + r * 0.28, stroke, color);
            // `_` cursor bar
            draw_line_aa(canvas, cx + r * 0.08, cy + r * 0.28, cx + r * 0.52, cy + r * 0.28, stroke, color);
        }
        Icon::Files | Icon::Folder => {
            // Architectural outline folder with top-left tab.
            let x0 = cx - r;
            let x1 = cx + r;
            let y0 = cy - r * 0.72;
            let y1 = cy + r * 0.74;
            let tab_x = cx - r * 0.18;
            let tab_y = y0 + r * 0.28;
            draw_line_aa(canvas, x0, y0, tab_x, y0, stroke, color);
            draw_line_aa(canvas, tab_x, y0, tab_x + r * 0.22, tab_y, stroke, color);
            draw_line_aa(canvas, tab_x + r * 0.22, tab_y, x1, tab_y, stroke, color);
            draw_line_aa(canvas, x1, tab_y, x1, y1, stroke, color);
            draw_line_aa(canvas, x1, y1, x0, y1, stroke, color);
            draw_line_aa(canvas, x0, y1, x0, y0, stroke, color);
            if matches!(icon, Icon::Files) {
                let crease = color.with_alpha(((color.a as u32) * 140 / 255) as u8);
                draw_line_aa(canvas, x0 + stroke, tab_y + r * 0.28, x1 - stroke, tab_y + r * 0.28, stroke * 0.75, crease);
            }
        }
        Icon::Settings => {
            // Crisp 8-tooth geometric gear.
            stroke_circle(canvas, cx, cy, r * 0.62, stroke, color);
            stroke_circle(canvas, cx, cy, r * 0.24, stroke * 0.9, color);
            for i in 0..8 {
                let ang = (i as f32) * (core::f32::consts::TAU / 8.0);
                let ca = cos_f32(ang);
                let sa = sin_f32(ang);
                draw_line_aa(canvas, cx + ca * r * 0.68, cy + sa * r * 0.68, cx + ca * r * 0.98, cy + sa * r * 0.98, stroke * 1.15, color);
            }
        }
        Icon::Browser => {
            // Minimalist monochrome globe: outer circle + equator + curved meridian arcs.
            let gr = r * 0.92;
            stroke_circle(canvas, cx, cy, gr, stroke, color);
            draw_line_aa(canvas, cx - gr, cy, cx + gr, cy, stroke * 0.85, color);
            for &sign in &[-1.0f32, 1.0f32] {
                let mx = gr * 0.44 * sign;
                let mut px = cx;
                let mut py = cy - gr;
                for step in 1..=8 {
                    let ang = -core::f32::consts::FRAC_PI_2 + (step as f32) * (core::f32::consts::PI / 8.0);
                    let nx = cx + cos_f32(ang) * mx;
                    let ny = cy + sin_f32(ang) * gr;
                    draw_line_aa(canvas, px, py, nx, ny, stroke * 0.85, color);
                    px = nx;
                    py = ny;
                }
            }
        }
        Icon::Shield => {
            // Minimalist capability shield outline.
            let x0 = cx - r * 0.78;
            let x1 = cx + r * 0.78;
            let y_top = cy - r * 0.92;
            let y_sh = cy - r * 0.62;
            let y_mid = cy + r * 0.12;
            let y_bot = cy + r * 0.96;
            draw_line_aa(canvas, cx, y_top, x1, y_sh, stroke, color);
            draw_line_aa(canvas, x1, y_sh, x1, y_mid, stroke, color);
            draw_line_aa(canvas, x1, y_mid, cx, y_bot, stroke, color);
            draw_line_aa(canvas, cx, y_bot, x0, y_mid, stroke, color);
            draw_line_aa(canvas, x0, y_mid, x0, y_sh, stroke, color);
            draw_line_aa(canvas, x0, y_sh, cx, y_top, stroke, color);
        }
        Icon::Close | Icon::Stop => {
            let d = if matches!(icon, Icon::Stop) { r * 0.68 } else { r * 0.76 };
            draw_line_aa(canvas, cx - d, cy - d, cx + d, cy + d, stroke, color);
            draw_line_aa(canvas, cx + d, cy - d, cx - d, cy + d, stroke, color);
        }
        Icon::Minimize => {
            let d = r * 0.78;
            let my = cy + r * 0.42;
            draw_line_aa(canvas, cx - d, my, cx + d, my, stroke, color);
        }
        Icon::Expand => {
            let d = r * 0.80;
            let bx = floor_f32(cx - d) as i32;
            let by = floor_f32(cy - d) as i32;
            let side = ceil_f32(d * 2.0) as u32;
            stroke_rounded_rect(canvas, Rect::new(bx, by, side, side), 1.5, stroke, color);
        }
        Icon::Restore => {
            // Front square (lower-left) + back overlapping L-edges (upper-right).
            let side_f = (r * 1.24).max(4.0);
            let off = r * 0.34;
            let fx = cx - r * 0.76;
            let fy = cy - r * 0.42;
            let side = ceil_f32(side_f) as u32;
            stroke_rounded_rect(canvas, Rect::new(floor_f32(fx) as i32, floor_f32(fy) as i32, side, side), 1.2, stroke, color);
            let bx0 = fx + off;
            let by0 = fy - off;
            let bx1 = bx0 + side_f;
            let by1 = by0 + side_f;
            draw_line_aa(canvas, bx0, by0, bx1, by0, stroke, color);
            draw_line_aa(canvas, bx1, by0, bx1, by1, stroke, color);
            draw_line_aa(canvas, bx0, by0, bx0, fy, stroke, color);
            draw_line_aa(canvas, fx + side_f, by1, bx1, by1, stroke, color);
        }
        Icon::Split => {
            let d = r * 0.82;
            let bx = floor_f32(cx - d) as i32;
            let by = floor_f32(cy - d * 0.88) as i32;
            let bw = ceil_f32(d * 2.0) as u32;
            let bh = ceil_f32(d * 1.76) as u32;
            stroke_rounded_rect(canvas, Rect::new(bx, by, bw, bh), 1.5, stroke, color);
            draw_line_aa(canvas, cx, (by as f32) + stroke, cx, (by as f32) + (bh as f32) - stroke, stroke * 0.9, color);
        }
        Icon::Back => {
            let lx = cx - r * 0.72;
            let rx = cx + r * 0.74;
            draw_line_aa(canvas, rx, cy, lx, cy, stroke, color);
            draw_line_aa(canvas, lx + r * 0.56, cy - r * 0.56, lx, cy, stroke, color);
            draw_line_aa(canvas, lx + r * 0.56, cy + r * 0.56, lx, cy, stroke, color);
        }
        Icon::Forward => {
            let lx = cx - r * 0.74;
            let rx = cx + r * 0.72;
            draw_line_aa(canvas, lx, cy, rx, cy, stroke, color);
            draw_line_aa(canvas, rx - r * 0.56, cy - r * 0.56, rx, cy, stroke, color);
            draw_line_aa(canvas, rx - r * 0.56, cy + r * 0.56, rx, cy, stroke, color);
        }
        Icon::Plus => {
            let d = r * 0.78;
            draw_line_aa(canvas, cx - d, cy, cx + d, cy, stroke, color);
            draw_line_aa(canvas, cx, cy - d, cx, cy + d, stroke, color);
        }
        Icon::Minus => {
            let d = r * 0.78;
            draw_line_aa(canvas, cx - d, cy, cx + d, cy, stroke, color);
        }
        Icon::ChevronRight => {
            let lx = cx - r * 0.30;
            let rx = cx + r * 0.38;
            draw_line_aa(canvas, lx, cy - r * 0.62, rx, cy, stroke, color);
            draw_line_aa(canvas, rx, cy, lx, cy + r * 0.62, stroke, color);
        }
        Icon::FolderPlus => {
            // Architectural outline folder + centered `+` inside.
            let x0 = cx - r;
            let x1 = cx + r;
            let y0 = cy - r * 0.72;
            let y1 = cy + r * 0.74;
            let tab_x = cx - r * 0.18;
            let tab_y = y0 + r * 0.28;
            draw_line_aa(canvas, x0, y0, tab_x, y0, stroke, color);
            draw_line_aa(canvas, tab_x, y0, tab_x + r * 0.22, tab_y, stroke, color);
            draw_line_aa(canvas, tab_x + r * 0.22, tab_y, x1, tab_y, stroke, color);
            draw_line_aa(canvas, x1, tab_y, x1, y1, stroke, color);
            draw_line_aa(canvas, x1, y1, x0, y1, stroke, color);
            draw_line_aa(canvas, x0, y1, x0, y0, stroke, color);
            let py = cy + r * 0.14;
            let pd = r * 0.34;
            draw_line_aa(canvas, cx - pd, py, cx + pd, py, stroke * 0.9, color);
            draw_line_aa(canvas, cx, py - pd, cx, py + pd, stroke * 0.9, color);
        }
        Icon::Copy => {
            // Front document + offset back document outline.
            let dw = ceil_f32(r * 1.12).max(4.0) as u32;
            let dh = ceil_f32(r * 1.32).max(5.0) as u32;
            let fx = floor_f32(cx - r * 0.24) as i32;
            let fy = floor_f32(cy - r * 0.36) as i32;
            stroke_rounded_rect(canvas, Rect::new(fx, fy, dw, dh), 1.5, stroke, color);
            let bx0 = cx - r * 0.72;
            let by0 = cy - r * 0.80;
            let bx1 = bx0 + r * 1.08;
            let by1 = by0 + r * 1.24;
            draw_line_aa(canvas, bx0, by0, bx1, by0, stroke, color);
            draw_line_aa(canvas, bx0, by0, bx0, by1, stroke, color);
            draw_line_aa(canvas, bx0, by1, fx as f32, by1, stroke, color);
            draw_line_aa(canvas, bx1, by0, bx1, fy as f32, stroke, color);
        }
        Icon::Trash => {
            // Lid + handle + slightly tapered bin + 2 vertical slats.
            let y_lid = cy - r * 0.56;
            draw_line_aa(canvas, cx - r * 0.84, y_lid, cx + r * 0.84, y_lid, stroke, color);
            draw_line_aa(canvas, cx - r * 0.30, y_lid, cx - r * 0.26, cy - r * 0.86, stroke, color);
            draw_line_aa(canvas, cx - r * 0.26, cy - r * 0.86, cx + r * 0.26, cy - r * 0.86, stroke, color);
            draw_line_aa(canvas, cx + r * 0.26, cy - r * 0.86, cx + r * 0.30, y_lid, stroke, color);
            let y_bot = cy + r * 0.86;
            draw_line_aa(canvas, cx - r * 0.64, y_lid, cx - r * 0.52, y_bot, stroke, color);
            draw_line_aa(canvas, cx - r * 0.52, y_bot, cx + r * 0.52, y_bot, stroke, color);
            draw_line_aa(canvas, cx + r * 0.52, y_bot, cx + r * 0.64, y_lid, stroke, color);
            draw_line_aa(canvas, cx - r * 0.20, y_lid + r * 0.28, cx - r * 0.16, y_bot - r * 0.24, stroke * 0.85, color);
            draw_line_aa(canvas, cx + r * 0.20, y_lid + r * 0.28, cx + r * 0.16, y_bot - r * 0.24, stroke * 0.85, color);
        }
        Icon::File => {
            let x0 = cx - r * 0.72;
            let x1 = cx + r * 0.72;
            let y0 = cy - r * 0.92;
            let y1 = cy + r * 0.92;
            let fold = r * 0.45;
            draw_line_aa(canvas, x0, y0, x1 - fold, y0, stroke, color);
            draw_line_aa(canvas, x1 - fold, y0, x1, y0 + fold, stroke, color);
            draw_line_aa(canvas, x1, y0 + fold, x1, y1, stroke, color);
            draw_line_aa(canvas, x1, y1, x0, y1, stroke, color);
            draw_line_aa(canvas, x0, y1, x0, y0, stroke, color);
            draw_line_aa(canvas, x1 - fold, y0, x1 - fold, y0 + fold, stroke * 0.85, color);
            draw_line_aa(canvas, x1 - fold, y0 + fold, x1, y0 + fold, stroke * 0.85, color);
        }
        Icon::Lock => {
            let bw = ceil_f32(r * 1.48) as u32;
            let bh = ceil_f32(r * 1.05) as u32;
            let bx = floor_f32(cx - (bw as f32) * 0.5) as i32;
            let by = floor_f32(cy - r * 0.12) as i32;
            stroke_rounded_rect(canvas, Rect::new(bx, by, bw, bh), 2.0, stroke, color);
            // Shackle arch (top semicircle + legs)
            let sr = r * 0.44;
            let sy = (by as f32) - sr * 0.25;
            let mut prev_x = cx - sr;
            let mut prev_y = by as f32;
            for step in 1..=8 {
                let ang = core::f32::consts::PI + (step as f32) * (core::f32::consts::PI / 8.0);
                let nx = cx + cos_f32(ang) * sr;
                let ny = sy + sin_f32(ang) * sr;
                draw_line_aa(canvas, prev_x, prev_y, nx, ny, stroke, color);
                prev_x = nx;
                prev_y = ny;
            }
            draw_line_aa(canvas, cx + sr, sy, cx + sr, by as f32, stroke, color);
        }
        Icon::Search => {
            let gc_x = cx - r * 0.18;
            let gc_y = cy - r * 0.18;
            let gr = r * 0.58;
            stroke_circle(canvas, gc_x, gc_y, gr, stroke, color);
            let h0 = gr * 0.72;
            draw_line_aa(canvas, gc_x + h0, gc_y + h0, cx + r * 0.85, cy + r * 0.85, stroke * 1.1, color);
        }
        Icon::Volume => {
            let x0 = cx - r * 0.82;
            let x1 = cx - r * 0.36;
            let x2 = cx + r * 0.06;
            draw_line_aa(canvas, x0, cy - r * 0.30, x1, cy - r * 0.30, stroke, color);
            draw_line_aa(canvas, x1, cy - r * 0.30, x2, cy - r * 0.72, stroke, color);
            draw_line_aa(canvas, x2, cy - r * 0.72, x2, cy + r * 0.72, stroke, color);
            draw_line_aa(canvas, x2, cy + r * 0.72, x1, cy + r * 0.30, stroke, color);
            draw_line_aa(canvas, x1, cy + r * 0.30, x0, cy + r * 0.30, stroke, color);
            draw_line_aa(canvas, x0, cy + r * 0.30, x0, cy - r * 0.30, stroke, color);
            // Two wave arcs on right
            for &(wr, span) in &[(r * 0.44, 0.75f32), (r * 0.78, 0.85f32)] {
                let mut px = x2 + cos_f32(-span) * wr;
                let mut py = cy + sin_f32(-span) * wr;
                for k in 1..=6 {
                    let a = -span + (k as f32) * (2.0 * span / 6.0);
                    let nx = x2 + cos_f32(a) * wr;
                    let ny = cy + sin_f32(a) * wr;
                    draw_line_aa(canvas, px, py, nx, ny, stroke * 0.85, color);
                    px = nx;
                    py = ny;
                }
            }
        }
        Icon::VolumeMuted => {
            let x0 = cx - r * 0.82;
            let x1 = cx - r * 0.36;
            let x2 = cx + r * 0.06;
            draw_line_aa(canvas, x0, cy - r * 0.30, x1, cy - r * 0.30, stroke, color);
            draw_line_aa(canvas, x1, cy - r * 0.30, x2, cy - r * 0.72, stroke, color);
            draw_line_aa(canvas, x2, cy - r * 0.72, x2, cy + r * 0.72, stroke, color);
            draw_line_aa(canvas, x2, cy + r * 0.72, x1, cy + r * 0.30, stroke, color);
            draw_line_aa(canvas, x1, cy + r * 0.30, x0, cy + r * 0.30, stroke, color);
            draw_line_aa(canvas, x0, cy + r * 0.30, x0, cy - r * 0.30, stroke, color);
            // Crisp mute X on right
            let mx = cx + r * 0.56;
            let md = r * 0.32;
            draw_line_aa(canvas, mx - md, cy - md, mx + md, cy + md, stroke, color);
            draw_line_aa(canvas, mx + md, cy - md, mx - md, cy + md, stroke, color);
        }
        Icon::Check => {
            draw_line_aa(canvas, cx - r * 0.78, cy + r * 0.04, cx - r * 0.16, cy + r * 0.62, stroke * 1.1, color);
            draw_line_aa(canvas, cx - r * 0.16, cy + r * 0.62, cx + r * 0.84, cy - r * 0.56, stroke * 1.1, color);
        }
        Icon::Refresh | Icon::Reload => {
            let rr = r * 0.74;
            let start = -core::f32::consts::FRAC_PI_4;
            let sweep = core::f32::consts::TAU * 0.78;
            let mut px = cx + cos_f32(start) * rr;
            let mut py = cy + sin_f32(start) * rr;
            for k in 1..=14 {
                let a = start + (k as f32) * (sweep / 14.0);
                let nx = cx + cos_f32(a) * rr;
                let ny = cy + sin_f32(a) * rr;
                draw_line_aa(canvas, px, py, nx, ny, stroke, color);
                px = nx;
                py = ny;
            }
            let ax = cx + cos_f32(start) * rr;
            let ay = cy + sin_f32(start) * rr;
            draw_line_aa(canvas, ax, ay, ax - r * 0.36, ay + r * 0.04, stroke, color);
            draw_line_aa(canvas, ax, ay, ax - r * 0.04, ay - r * 0.36, stroke, color);
        }
        Icon::Sun => {
            stroke_circle(canvas, cx, cy, r * 0.44, stroke, color);
            for i in 0..8 {
                let a = (i as f32) * (core::f32::consts::TAU / 8.0);
                let ca = cos_f32(a);
                let sa = sin_f32(a);
                draw_line_aa(canvas, cx + ca * r * 0.68, cy + sa * r * 0.68, cx + ca * r * 0.96, cy + sa * r * 0.96, stroke, color);
            }
        }
        Icon::Moon => {
            // Crisp SDF crescent moon: inside outer circle, outside shifted inner circle.
            let mr = r * 0.82;
            let cut_x = cx + mr * 0.42;
            let cut_y = cy - mr * 0.28;
            let cut_r = mr * 0.78;
            let bbox = rect.intersect(canvas.clip);
            let stride = canvas.stride as usize;
            for y in bbox.y..bbox.bottom() {
                let py = (y as f32) + 0.5;
                let row = (y as usize) * stride;
                for x in bbox.x..bbox.right() {
                    let px = (x as f32) + 0.5;
                    let d_out = sqrt_f32((px - cx) * (px - cx) + (py - cy) * (py - cy)) - mr;
                    let d_in = sqrt_f32((px - cut_x) * (px - cut_x) + (py - cut_y) * (py - cut_y)) - cut_r;
                    let d = d_out.max(-d_in);
                    let cov = cov_from_sdf(d);
                    if cov != 0 {
                        let p = &mut canvas.pixels[row + x as usize];
                        *p = blend_pixel_linear(*p, color, cov);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Shadows and borders work coverage out once for whole rows and columns.
    /// Drawn through a clip of one pixel there is nothing to share, so that
    /// draws what each pixel's own coverage gives.
    #[test]
    fn an_outline_is_drawn_as_its_pixels_are() {
        const W: u32 = 120;
        const H: u32 = 104;
        let base: Vec<u32> =
            (0..W * H).map(|i| [0xFF00_0000, 0xC000_0000, 0][i as usize / 7 % 3] | i.wrapping_mul(0x0001_0307) & 0xFF_FFFF).collect();
        let shadow = Color::rgba(0, 4, 10, 120);
        type Draw<'a> = &'a dyn Fn(&mut Canvas<'_>, Rect, f32);
        let outlines: [Draw<'_>; 5] = [
            &|c, rect, r| draw_shadow_outside(c, rect, r, shadow, 18, 6),
            &|c, rect, r| draw_shadow_outside(c, rect, r, shadow, 5, -9),
            &|c, rect, r| draw_shadow_outside(c, rect, r, Color::rgb(9, 8, 7), 1, 60),
            &|c, rect, r| stroke_rounded_rect_phys(c, rect, r, 1.0, shadow),
            &|c, rect, r| stroke_rounded_rect_phys(c, rect, r, 4.5, Color::rgb(200, 100, 50)),
        ];
        for rect in [Rect::new(20, 18, 81, 64), Rect::new(-9, 30, 90, 90), Rect::new(50, 10, 3, 80), Rect::new(10, 50, 100, 2)] {
            for radius in [0.0, 0.3, 7.5, 16.0] {
                for (which, draw) in outlines.iter().enumerate() {
                    let (mut whole, mut single) = (base.clone(), base.clone());
                    draw(&mut Canvas::new(&mut whole, W, H, W), rect, radius);
                    let mut canvas = Canvas::new(&mut single, W, H, W);
                    for (x, y) in (0..H as i32).flat_map(|y| (0..W as i32).map(move |x| (x, y))) {
                        draw(&mut canvas.with_clip_phys(Rect::new(x, y, 1, 1)), rect, radius);
                    }
                    assert!(whole == single, "outline {which} of {rect:?}, radius {radius}");
                }
            }
        }
    }
}
