//! Analytical signed-distance antialiased vector primitives and crisp `1.5 px`
//! monochrome geometric icons.

use crate::font::{FontFamily, GlyphAtlas, Weight, draw_text, measure_text};
use crate::gamma::{Canvas, Rect, blend_pixel_linear};
use crate::math::{ceil_f32, cos_f32, floor_f32, sin_f32, sqrt_f32};
use crate::tokens::Color;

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

/// Fill an antialiased rounded rectangle using analytical SDF coverage and gamma-2.2 blending.
pub fn fill_rounded_rect(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, color: Color) {
    if color.a == 0 || rect.is_empty() {
        return;
    }
    let clipped = rect.intersect(canvas.clip);
    if clipped.is_empty() {
        return;
    }
    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let r = radius.clamp(0.0, hx.min(hy));
    if r <= 0.25 {
        canvas.blend_rect(rect, color);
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

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let in_mid_y = y >= inner_y0 && y < inner_y1;
        let row = (y as usize) * stride;
        if in_mid_y && inner_x0 < inner_x1 {
            // Fast horizontal span in the strictly-interior middle band.
            let sx0 = clipped.x.max(rect.x);
            let sx1 = clipped.right().min(rect.right());
            if color.a == 255 {
                canvas.pixels[row + sx0 as usize..row + sx1 as usize].fill(opaque_px);
            } else {
                for p in &mut canvas.pixels[row + sx0 as usize..row + sx1 as usize] {
                    *p = blend_pixel_linear(*p, color, 255);
                }
            }
            continue;
        }
        for x in clipped.x..clipped.right() {
            if x >= inner_x0 && x < inner_x1 && y > rect.y && y < rect.bottom() - 1 {
                let p = &mut canvas.pixels[row + x as usize];
                *p = if color.a == 255 { opaque_px } else { blend_pixel_linear(*p, color, 255) };
                continue;
            }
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

/// Stroke an antialiased rounded rectangle inset by `width_px` inside `rect`.
pub fn stroke_rounded_rect(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, width_px: f32, color: Color) {
    if color.a == 0 || rect.is_empty() || width_px <= 0.0 {
        return;
    }
    let clipped = rect.intersect(canvas.clip);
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
    let skip_x0 = rect.x + margin;
    let skip_x1 = rect.right() - margin;
    let skip_y0 = rect.y + margin;
    let skip_y1 = rect.bottom() - margin;
    let stride = canvas.stride as usize;

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let skip_row = y >= skip_y0 && y < skip_y1 && skip_x0 < skip_x1;
        let row = (y as usize) * stride;
        let mut x = clipped.x;
        while x < clipped.right() {
            if skip_row && x == skip_x0 {
                x = skip_x1.min(clipped.right());
                continue;
            }
            let px = (x as f32) + 0.5;
            let d_outer = sd_rounded_box(px, py, cx, cy, hx, hy, r);
            let d_ring = (d_outer + half_w).abs() - half_w;
            let cov = cov_from_sdf(d_ring);
            if cov != 0 {
                let p = &mut canvas.pixels[row + x as usize];
                *p = blend_pixel_linear(*p, color, cov);
            }
            x += 1;
        }
    }
}

/// Fill an antialiased circle centered at `(cx, cy)` with radius `r`.
pub fn fill_circle(canvas: &mut Canvas<'_>, cx: f32, cy: f32, r: f32, color: Color) {
    if color.a == 0 || r <= 0.0 {
        return;
    }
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

/// Stroke an antialiased circle centered at `(cx, cy)` with radius `r` and stroke `width_px`.
pub fn stroke_circle(canvas: &mut Canvas<'_>, cx: f32, cy: f32, r: f32, width_px: f32, color: Color) {
    if color.a == 0 || r <= 0.0 || width_px <= 0.0 {
        return;
    }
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

/// Draw an antialiased round-capped line segment from `(x0, y0)` to `(x1, y1)` with `thickness`.
pub fn draw_line_aa(canvas: &mut Canvas<'_>, x0: f32, y0: f32, x1: f32, y1: f32, thickness: f32, color: Color) {
    if color.a == 0 || thickness <= 0.0 {
        return;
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

/// Draw a soft architectural elevation shadow under `rect` with corner `radius`,
/// blur `spread`, and vertical offset `dy`.
pub fn draw_shadow(canvas: &mut Canvas<'_>, rect: Rect, radius: f32, color: Color, spread: i32, dy: i32) {
    if color.a == 0 || rect.is_empty() || spread <= 0 {
        return;
    }
    let sp = spread as f32;
    let outer = Rect::new(
        rect.x - spread,
        rect.y + dy - spread,
        rect.w.saturating_add((spread * 2) as u32),
        rect.h.saturating_add((spread * 2) as u32),
    )
    .intersect(canvas.clip);
    if outer.is_empty() {
        return;
    }

    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let r = radius.clamp(0.0, hx.min(hy));
    let cx = (rect.x as f32) + hx;
    let cy = (rect.y as f32) + hy + (dy as f32);

    // Skip strictly inside the opaque inner core of the casting rect to save fill work.
    let core_margin = ceil_f32(r + 1.0) as i32;
    let core_x0 = rect.x + core_margin;
    let core_x1 = rect.right() - core_margin;
    let core_y0 = rect.y + core_margin;
    let core_y1 = rect.bottom() - core_margin;
    let stride = canvas.stride as usize;

    for y in outer.y..outer.bottom() {
        let py = (y as f32) + 0.5;
        let in_core_y = y >= core_y0 && y < core_y1 && core_x0 < core_x1;
        let row = (y as usize) * stride;
        let mut x = outer.x;
        while x < outer.right() {
            if in_core_y && x == core_x0 {
                x = core_x1.min(outer.right());
                continue;
            }
            let px = (x as f32) + 0.5;
            let d = sd_rounded_box(px, py, cx, cy, hx, hy, r);
            if d < sp {
                // Smooth cubic falloff outside the box edge; full opacity under the rim.
                let t = (d / sp).clamp(0.0, 1.0);
                let falloff = (1.0 - t) * (1.0 - t) * (1.0 - 0.35 * t);
                let cov = (falloff * 255.0 + 0.5) as u8;
                if cov != 0 {
                    let p = &mut canvas.pixels[row + x as usize];
                    *p = blend_pixel_linear(*p, color, cov);
                }
            }
            x += 1;
        }
    }
}

/// Draw a full-pill badge (`radius = height / 2`) with optional 1 px border and centered caption text.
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
    fill_rounded_rect(canvas, rect, radius, fill);
    if let Some(b) = border {
        stroke_rounded_rect(canvas, rect, radius, 1.0, b);
    }
    if let Some((atlas, label, text_color)) = text_opt {
        let size = ((rect.h as i32) - 8).clamp(9, 13) as u16;
        let (tw, th) = measure_text(FontFamily::Sans, size, Weight::Medium, label);
        let tx = rect.x + ((rect.w as i32 - tw as i32) / 2);
        let ty = rect.y + ((rect.h as i32 - th as i32) / 2);
        draw_text(canvas, atlas, tx, ty, FontFamily::Sans, size, Weight::Medium, text_color, label);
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
    Expand,
    Split,
    Folder,
    File,
    Lock,
    Search,
    Volume,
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
        Icon::Close => {
            let d = r * 0.76;
            draw_line_aa(canvas, cx - d, cy - d, cx + d, cy + d, stroke, color);
            draw_line_aa(canvas, cx + d, cy - d, cx - d, cy + d, stroke, color);
        }
        Icon::Expand => {
            let d = r * 0.80;
            let bx = floor_f32(cx - d) as i32;
            let by = floor_f32(cy - d) as i32;
            let side = ceil_f32(d * 2.0) as u32;
            stroke_rounded_rect(canvas, Rect::new(bx, by, side, side), 1.5, stroke, color);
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
        Icon::Check => {
            draw_line_aa(canvas, cx - r * 0.78, cy + r * 0.04, cx - r * 0.16, cy + r * 0.62, stroke * 1.1, color);
            draw_line_aa(canvas, cx - r * 0.16, cy + r * 0.62, cx + r * 0.84, cy - r * 0.56, stroke * 1.1, color);
        }
        Icon::Refresh => {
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
