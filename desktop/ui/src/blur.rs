//! Linear-light 2x-downsampled 3-pass Gaussian-approximating separable Kawase/box blur,
//! reusable [`BlurScratch`], optical glass panels with saturation, edge refraction,
//! specular rim, layered elevation shadows, zero-DC-bias Bayer dithering, and stationary
//! backdrop tile caching.

use alloc::vec::Vec;

use crate::draw::{draw_elevation_shadow_outside, draw_shadow_outside, sd_rounded_box, stroke_rounded_rect};
use crate::gamma::{Canvas, LIN_TO_SRGB, Rect, SRGB_TO_LIN, blend_pixel_linear, dither_bgra};
use crate::math::{ceil_f32, sqrt_f32};
use crate::tokens::{Color, MaterialKind, MaterialSpec, Theme, material_spec};

/// Default logical blur radius of glass panels.
pub const GLASS_BLUR_RADIUS: u32 = 10;

/// Packed 12-bit linear-light RGB pixel (`0..=4095` per channel).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LinRgb {
    r: u16,
    g: u16,
    b: u16,
}

/// Resize a scratch buffer to `len` without exponential doubling and releasing the old
/// allocation before growing, returning `false` cleanly if memory is exhausted.
fn resize_exact_lin(buf: &mut Vec<LinRgb>, len: usize) -> bool {
    buf.clear();
    if buf.capacity() < len {
        buf.shrink_to(0);
        if buf.try_reserve_exact(len).is_err() {
            return false;
        }
    }
    buf.resize(len, LinRgb::default());
    true
}

/// How far outside its target a blur of physical `radius` reads: all three separable
/// passes at half resolution, one half-resolution texel for bilinear upsampling,
/// and one pixel of alignment to the even 2x grid. A compositor that repaints part
/// of a frame recomposes this much around any glass it redraws, so the glass never
/// samples pixels from an earlier frame.
pub const fn backdrop_halo(radius: u32) -> i32 {
    let (r1, r2, r3) = blur_radii(radius);
    ((r1 + r2 + r3 + 2) * 2 + 1) as i32
}

const fn clamp_blur_rad(v: u32) -> usize {
    if v == 0 {
        1
    } else if v > 24 {
        24
    } else {
        v as usize
    }
}

/// Three separable half-resolution box radii approximating a smooth Gaussian kernel.
const fn blur_radii(radius: u32) -> (usize, usize, usize) {
    let half = radius.div_ceil(2);
    let r1 = clamp_blur_rad((half * 4).div_ceil(5));
    let r2 = clamp_blur_rad((half * 3).div_ceil(5));
    let r3 = clamp_blur_rad((half * 2).div_ceil(5));
    (r1, r2, r3)
}

/// Reusable scratch buffers for zero-allocation repeated 2x linear-light blur passes.
#[derive(Clone, Debug, Default)]
pub struct BlurScratch {
    half: Vec<LinRgb>,
    tmp: Vec<LinRgb>,
}

impl BlurScratch {
    /// Create an empty reusable blur scratch buffer.
    pub const fn new() -> Self {
        Self { half: Vec::new(), tmp: Vec::new() }
    }

    /// Release scratch memory.
    pub fn clear(&mut self) {
        self.half.clear();
        self.tmp.clear();
    }

    /// Apply a 2x-downsampled 3-pass linear-light Gaussian-approximating blur in-place on
    /// logical `rect`, reusing internal scratch allocations and padding sampling by the halo.
    pub fn blur_region_2x(&mut self, canvas: &mut Canvas<'_>, rect: Rect, radius: u32) {
        let phys_rect = canvas.to_phys_rect(rect);
        let phys_rad = canvas.to_phys_u32(radius);
        let r = phys_rect.intersect(canvas.clip).intersect(canvas.bounds());
        if r.is_empty() || phys_rad == 0 {
            return;
        }
        let Some((sample_rect, hw, hh)) = blur_to_half_tile_into(canvas, r, phys_rad, &mut self.half, &mut self.tmp) else {
            return;
        };
        let stride = canvas.stride as usize;
        let off_x = (r.x - sample_rect.x) as usize;
        let off_y = (r.y - sample_rect.y) as usize;
        let rx0 = r.x as usize;
        let ry0 = r.y as usize;
        for ly in 0..(r.h as usize) {
            let row = (ry0 + ly) * stride + rx0;
            let sy = off_y + ly;
            for lx in 0..(r.w as usize) {
                let lin = sample_half_bilinear_lin(&self.half, hw, hh, off_x + lx, sy);
                canvas.pixels[row + lx] = lin_to_bgra(lin);
            }
        }
    }

    /// Draw an optical glass panel at logical `rect`, reusing scratch allocations across calls.
    pub fn draw_glass_panel(&mut self, canvas: &mut Canvas<'_>, rect: Rect, radius: u32, theme: &Theme, shadow: bool) {
        if rect.is_empty() {
            return;
        }
        let phys_rect = canvas.to_phys_rect(rect);
        let phys_corner = canvas.to_phys_u32(radius);
        let phys_blur = canvas.to_phys_u32(GLASS_BLUR_RADIUS);
        let clipped = phys_rect.intersect(canvas.clip).intersect(canvas.bounds());
        if clipped.is_empty() {
            if shadow {
                draw_shadow_outside(canvas, rect, radius as f32, theme.shadow_ambient, 16, 6);
            }
            return;
        }
        // Sample clean backdrop BEFORE drawing elevation shadow so shadow is never baked into the glass blur.
        let blurred = blur_to_half_tile_into(canvas, clipped, phys_blur, &mut self.half, &mut self.tmp);
        if shadow {
            draw_shadow_outside(canvas, rect, radius as f32, theme.shadow_ambient, 16, 6);
        }
        let Some((sample_rect, hw, hh)) = blurred else {
            crate::draw::fill_rounded_rect(canvas, rect, radius as f32, theme.glass_fill);
            stroke_rounded_rect(canvas, rect, radius as f32, 1.0, theme.glass_border);
            return;
        };
        composite_glass_from_half(canvas, phys_rect, clipped, sample_rect, phys_corner, theme, None, hw, hh, &self.half);
    }

    /// Draw a Silica Glass material panel using a [`MaterialKind`] token (linear-light blur,
    /// saturation boost, edge refraction band, adaptive specular rim, and layered elevation shadow).
    pub fn draw_material_panel(&mut self, canvas: &mut Canvas<'_>, rect: Rect, kind: MaterialKind, theme: &Theme) {
        let spec = material_spec(kind, theme.kind);
        self.draw_material_panel_with_spec(canvas, rect, &spec, theme);
    }

    /// Draw a Silica Glass material panel using an explicit [`MaterialSpec`].
    pub fn draw_material_panel_with_spec(&mut self, canvas: &mut Canvas<'_>, rect: Rect, spec: &MaterialSpec, theme: &Theme) {
        if rect.is_empty() {
            return;
        }
        let phys_rect = canvas.to_phys_rect(rect);
        let phys_corner = canvas.to_phys_u32(spec.corner_radius);
        let phys_blur = canvas.to_phys_u32(spec.blur_radius);
        let clipped = phys_rect.intersect(canvas.clip).intersect(canvas.bounds());
        if clipped.is_empty() {
            draw_elevation_shadow_outside(canvas, rect, spec.corner_radius as f32, spec.elevation, theme.kind.is_dark());
            return;
        }
        let blurred = blur_to_half_tile_into(canvas, clipped, phys_blur, &mut self.half, &mut self.tmp);
        draw_elevation_shadow_outside(canvas, rect, spec.corner_radius as f32, spec.elevation, theme.kind.is_dark());
        let Some((sample_rect, hw, hh)) = blurred else {
            let tint = theme.glass_fill.with_alpha(spec.tint_alpha);
            crate::draw::fill_rounded_rect(canvas, rect, spec.corner_radius as f32, tint);
            stroke_rounded_rect(canvas, rect, spec.corner_radius as f32, 1.0, theme.glass_border);
            return;
        };
        composite_glass_from_half(canvas, phys_rect, clipped, sample_rect, phys_corner, theme, Some(spec), hw, hh, &self.half);
    }
}

/// Convert a 12-bit linear RGB pixel back into an opaque sRGB BGRA8888 pixel.
#[inline(always)]
fn lin_to_bgra(c: LinRgb) -> u32 {
    let r = LIN_TO_SRGB[(c.r as usize).min(4095)] as u32;
    let g = LIN_TO_SRGB[(c.g as usize).min(4095)] as u32;
    let b = LIN_TO_SRGB[(c.b as usize).min(4095)] as u32;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Apply a linear-light saturation adjustment (`sat = 1.0` neutral, `> 1.0` boost).
#[inline(always)]
fn saturate_lin(c: LinRgb, sat_q8: i32) -> LinRgb {
    if sat_q8 == 256 {
        return c;
    }
    // Rec.709 linear luminance weights (scaled to 1024: 218, 732, 74).
    let luma = ((218 * c.r as i32 + 732 * c.g as i32 + 74 * c.b as i32) + 512) >> 10;
    let adj = |v: u16| -> u16 { (luma + (((v as i32 - luma) * sat_q8 + 128) >> 8)).clamp(0, 4095) as u16 };
    LinRgb { r: adj(c.r), g: adj(c.g), b: adj(c.b) }
}

/// Separable horizontal + vertical O(w*h) running-sum box blur in 12-bit linear light.
fn box_blur_separable_lin(src: &mut [LinRgb], tmp: &mut [LinRgb], w: usize, h: usize, radius: usize) {
    if w == 0 || h == 0 || radius == 0 {
        return;
    }
    let rad = radius.min(24);
    let win = (2 * rad + 1) as u32;
    let half_win = win / 2;

    // Horizontal pass: src -> tmp
    for y in 0..h {
        let row = y * w;
        let first = src[row];
        let mut sr: u32 = (first.r as u32) * (rad as u32 + 1);
        let mut sg: u32 = (first.g as u32) * (rad as u32 + 1);
        let mut sb: u32 = (first.b as u32) * (rad as u32 + 1);
        for k in 1..=rad {
            let p = src[row + k.min(w - 1)];
            sr += p.r as u32;
            sg += p.g as u32;
            sb += p.b as u32;
        }
        for x in 0..w {
            tmp[row + x] = LinRgb {
                r: ((sr + half_win) / win).min(4095) as u16,
                g: ((sg + half_win) / win).min(4095) as u16,
                b: ((sb + half_win) / win).min(4095) as u16,
            };

            let out_idx = x.saturating_sub(rad);
            let in_idx = (x + rad + 1).min(w - 1);
            let p_out = src[row + out_idx];
            let p_in = src[row + in_idx];
            sr = sr + p_in.r as u32 - p_out.r as u32;
            sg = sg + p_in.g as u32 - p_out.g as u32;
            sb = sb + p_in.b as u32 - p_out.b as u32;
        }
    }

    // Vertical pass: tmp -> src
    for x in 0..w {
        let first = tmp[x];
        let mut sr: u32 = (first.r as u32) * (rad as u32 + 1);
        let mut sg: u32 = (first.g as u32) * (rad as u32 + 1);
        let mut sb: u32 = (first.b as u32) * (rad as u32 + 1);
        for k in 1..=rad {
            let p = tmp[k.min(h - 1) * w + x];
            sr += p.r as u32;
            sg += p.g as u32;
            sb += p.b as u32;
        }
        for y in 0..h {
            src[y * w + x] = LinRgb {
                r: ((sr + half_win) / win).min(4095) as u16,
                g: ((sg + half_win) / win).min(4095) as u16,
                b: ((sb + half_win) / win).min(4095) as u16,
            };

            let out_y = y.saturating_sub(rad);
            let in_y = (y + rad + 1).min(h - 1);
            let p_out = tmp[out_y * w + x];
            let p_in = tmp[in_y * w + x];
            sr = sr + p_in.r as u32 - p_out.r as u32;
            sg = sg + p_in.g as u32 - p_out.g as u32;
            sb = sb + p_in.b as u32 - p_out.b as u32;
        }
    }
}

/// Downsample physical `target_rect` padded by the 3-pass blur halo into 12-bit linear-light
/// `half_out` using `tmp_buf`, returning `(sample_rect, hw, hh)`.
fn blur_to_half_tile_into(
    canvas: &Canvas<'_>,
    target_rect: Rect,
    radius: u32,
    half_out: &mut Vec<LinRgb>,
    tmp_buf: &mut Vec<LinRgb>,
) -> Option<(Rect, usize, usize)> {
    let (r1, r2, r3) = blur_radii(radius);
    let halo_full = ((r1 + r2 + r3 + 2) * 2) as i32;
    let cw = canvas.width as i32;
    let ch = canvas.height as i32;
    let sx0 = (target_rect.x.saturating_sub(halo_full)).clamp(0, cw) & !1;
    let sy0 = (target_rect.y.saturating_sub(halo_full)).clamp(0, ch) & !1;
    let sx1 = (target_rect.right().saturating_add(halo_full)).clamp(sx0, cw);
    let sy1 = (target_rect.bottom().saturating_add(halo_full)).clamp(sy0, ch);
    let rw = (sx1 - sx0) as usize;
    let rh = (sy1 - sy0) as usize;
    if rw == 0 || rh == 0 {
        return None;
    }

    let hw = rw.div_ceil(2);
    let hh = rh.div_ceil(2);
    let total = hw.saturating_mul(hh);
    if total == 0 {
        return None;
    }

    if !resize_exact_lin(half_out, total) || !resize_exact_lin(tmp_buf, total) {
        return None;
    }

    let stride = canvas.stride as usize;
    let rx0 = sx0 as usize;
    let ry0 = sy0 as usize;

    // 2x2 linear-light box downsample (converts sRGB -> 12-bit linear BEFORE averaging).
    for hy in 0..hh {
        let py0 = ry0 + hy * 2;
        let py1 = ry0 + (hy * 2 + 1).min(rh - 1);
        let r0 = py0 * stride;
        let r1_row = py1 * stride;
        for hx in 0..hw {
            let px0 = rx0 + hx * 2;
            let px1 = rx0 + (hx * 2 + 1).min(rw - 1);
            let p00 = canvas.pixels[r0 + px0];
            let p10 = canvas.pixels[r0 + px1];
            let p01 = canvas.pixels[r1_row + px0];
            let p11 = canvas.pixels[r1_row + px1];

            let b = (SRGB_TO_LIN[(p00 & 0xFF) as usize] as u32
                + SRGB_TO_LIN[(p10 & 0xFF) as usize] as u32
                + SRGB_TO_LIN[(p01 & 0xFF) as usize] as u32
                + SRGB_TO_LIN[(p11 & 0xFF) as usize] as u32
                + 2)
                >> 2;
            let g = (SRGB_TO_LIN[((p00 >> 8) & 0xFF) as usize] as u32
                + SRGB_TO_LIN[((p10 >> 8) & 0xFF) as usize] as u32
                + SRGB_TO_LIN[((p01 >> 8) & 0xFF) as usize] as u32
                + SRGB_TO_LIN[((p11 >> 8) & 0xFF) as usize] as u32
                + 2)
                >> 2;
            let r = (SRGB_TO_LIN[((p00 >> 16) & 0xFF) as usize] as u32
                + SRGB_TO_LIN[((p10 >> 16) & 0xFF) as usize] as u32
                + SRGB_TO_LIN[((p01 >> 16) & 0xFF) as usize] as u32
                + SRGB_TO_LIN[((p11 >> 16) & 0xFF) as usize] as u32
                + 2)
                >> 2;
            half_out[hy * hw + hx] = LinRgb { r: r as u16, g: g as u16, b: b as u16 };
        }
    }

    // Three separable linear-light box passes converge cleanly to a Gaussian kernel.
    box_blur_separable_lin(half_out, tmp_buf, hw, hh, r1);
    box_blur_separable_lin(half_out, tmp_buf, hw, hh, r2);
    box_blur_separable_lin(half_out, tmp_buf, hw, hh, r3);
    Some((Rect::new(sx0, sy0, rw as u32, rh as u32), hw, hh))
}

/// Bilinearly sample a 2x-downsampled 12-bit linear tile at full-res local coordinate `(lx, ly)`.
#[inline]
fn sample_half_bilinear_lin(half: &[LinRgb], hw: usize, hh: usize, lx: usize, ly: usize) -> LinRgb {
    let hx0 = (lx >> 1).min(hw - 1);
    let hy0 = (ly >> 1).min(hh - 1);
    let hx1 = (hx0 + 1).min(hw - 1);
    let hy1 = (hy0 + 1).min(hh - 1);
    let fx = if (lx & 1) == 0 { 1u32 } else { 3u32 };
    let fy = if (ly & 1) == 0 { 1u32 } else { 3u32 };
    let ifx = 4 - fx;
    let ify = 4 - fy;

    let p00 = half[hy0 * hw + hx0];
    let p10 = half[hy0 * hw + hx1];
    let p01 = half[hy1 * hw + hx0];
    let p11 = half[hy1 * hw + hx1];

    let w00 = ifx * ify;
    let w10 = fx * ify;
    let w01 = ifx * fy;
    let w11 = fx * fy;

    let r = ((p00.r as u32) * w00 + (p10.r as u32) * w10 + (p01.r as u32) * w01 + (p11.r as u32) * w11 + 8) >> 4;
    let g = ((p00.g as u32) * w00 + (p10.g as u32) * w10 + (p01.g as u32) * w01 + (p11.g as u32) * w11 + 8) >> 4;
    let b = ((p00.b as u32) * w00 + (p10.b as u32) * w10 + (p01.b as u32) * w01 + (p11.b as u32) * w11 + 8) >> 4;
    LinRgb { r: r.min(4095) as u16, g: g.min(4095) as u16, b: b.min(4095) as u16 }
}

/// Apply a 2x-downsampled 3-pass linear-light blur in-place on logical `rect`.
pub fn blur_region_2x(canvas: &mut Canvas<'_>, rect: Rect, radius: u32) {
    let mut scratch = BlurScratch::new();
    scratch.blur_region_2x(canvas, rect, radius);
}

/// Composite an optical glass panel over physical `rect` using a pre-blurred 12-bit linear
/// half-resolution tile covering `sample_rect`.
#[allow(clippy::too_many_arguments)]
fn composite_glass_from_half(
    canvas: &mut Canvas<'_>,
    rect: Rect,
    clipped: Rect,
    sample_rect: Rect,
    radius: u32,
    theme: &Theme,
    spec: Option<&MaterialSpec>,
    hw: usize,
    hh: usize,
    half: &[LinRgb],
) {
    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let rf = (radius as f32).clamp(0.0, hx.min(hy));
    let cx = (rect.x as f32) + hx;
    let cy = (rect.y as f32) + hy;
    let stride = canvas.stride as usize;

    let glass_tint = match spec {
        Some(s) => theme.glass_fill.with_alpha(s.tint_alpha),
        None => theme.glass_fill,
    };
    let sat_q8: i32 = match spec {
        Some(s) => (s.saturation * 256.0 + 0.5) as i32,
        None => 256,
    };
    let refract_px: i32 = match spec {
        Some(s) => canvas.to_phys_u32(s.refraction_band_px) as i32,
        None => 0,
    };
    let rim_color = match spec {
        Some(s) => theme.glass_rim_top.with_alpha(s.rim_alpha),
        None => theme.glass_rim_top,
    };

    let eff_a = glass_tint.a as u32;
    let inv_a = 255 - eff_a;
    let tint_r = SRGB_TO_LIN[glass_tint.r as usize] as u32 * eff_a + 127;
    let tint_g = SRGB_TO_LIN[glass_tint.g as usize] as u32 * eff_a + 127;
    let tint_b = SRGB_TO_LIN[glass_tint.b as usize] as u32 * eff_a + 127;

    let max_lx = (sample_rect.w as i32).saturating_sub(1);
    let max_ly = (sample_rect.h as i32).saturating_sub(1);

    let is_square = rf <= 0.25 && refract_px == 0;
    let margin = (ceil_f32(rf + 1.0) as i32).max(refract_px + 1);
    let inner_x0 = rect.x + margin;
    let inner_x1 = rect.right() - margin;
    let inner_y0 = rect.y + margin;
    let inner_y1 = rect.bottom() - margin;

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let ly = y - sample_rect.y;
        let row = (y as usize) * stride;
        let in_mid_y = is_square || (y >= inner_y0 && y < inner_y1);
        let in_vert_inner = is_square || (y > rect.y + refract_px && y < rect.bottom() - 1 - refract_px);

        for x in clipped.x..clipped.right() {
            let lx = x - sample_rect.x;
            let fast_inside = is_square
                || (in_mid_y && x > rect.x + refract_px && x < rect.right() - 1 - refract_px)
                || (in_vert_inner && x >= inner_x0 && x < inner_x1);

            if fast_inside {
                let sampled = saturate_lin(sample_half_bilinear_lin(half, hw, hh, lx as usize, ly as usize), sat_q8);
                let lr = ((tint_r + sampled.r as u32 * inv_a) / 255).min(4095) as usize;
                let lg = ((tint_g + sampled.g as u32 * inv_a) / 255).min(4095) as usize;
                let lb = ((tint_b + sampled.b as u32 * inv_a) / 255).min(4095) as usize;
                let px = 0xFF00_0000 | ((LIN_TO_SRGB[lr] as u32) << 16) | ((LIN_TO_SRGB[lg] as u32) << 8) | (LIN_TO_SRGB[lb] as u32);
                canvas.pixels[row + x as usize] = dither_bgra(px, x, y);
                continue;
            }

            let px_f = (x as f32) + 0.5;
            let d = sd_rounded_box(px_f, py, cx, cy, hx, hy, rf);
            let cov = ((0.5 - d).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
            if cov == 0 {
                continue;
            }

            // Subtle inward refraction shift along the SDF normal inside the edge band.
            let (slx, sly) = if refract_px > 0 && d < 0.0 && (-d) < (refract_px as f32) {
                let gx = sd_rounded_box(px_f + 0.5, py, cx, cy, hx, hy, rf) - sd_rounded_box(px_f - 0.5, py, cx, cy, hx, hy, rf);
                let gy = sd_rounded_box(px_f, py + 0.5, cx, cy, hx, hy, rf) - sd_rounded_box(px_f, py - 0.5, cx, cy, hx, hy, rf);
                let glen = sqrt_f32(gx * gx + gy * gy).max(1e-4);
                let t = 1.0 - ((-d) / (refract_px as f32));
                let shift = t * 2.0;
                ((lx - (gx / glen * shift) as i32).clamp(0, max_lx) as usize, (ly - (gy / glen * shift) as i32).clamp(0, max_ly) as usize)
            } else {
                (lx.clamp(0, max_lx) as usize, ly.clamp(0, max_ly) as usize)
            };

            let sampled = saturate_lin(sample_half_bilinear_lin(half, hw, hh, slx, sly), sat_q8);
            let lr = ((tint_r + sampled.r as u32 * inv_a) / 255).min(4095) as usize;
            let lg = ((tint_g + sampled.g as u32 * inv_a) / 255).min(4095) as usize;
            let lb = ((tint_b + sampled.b as u32 * inv_a) / 255).min(4095) as usize;
            let glass = dither_bgra(
                0xFF00_0000 | ((LIN_TO_SRGB[lr] as u32) << 16) | ((LIN_TO_SRGB[lg] as u32) << 8) | (LIN_TO_SRGB[lb] as u32),
                x,
                y,
            );
            let dst = &mut canvas.pixels[row + x as usize];
            if cov == 255 {
                *dst = glass;
            } else {
                *dst = blend_pixel_linear(*dst, Color::from_bgra_u32(glass), cov);
            }
        }
    }

    // 1 logical px luminous top specular prism rim inside the rounded corners.
    let rim_h = canvas.to_phys_u32(1).max(1) as i32;
    let rim_y0 = rect.y + rim_h;
    let inset = (radius as i32).min((rect.w as i32) / 3).max(2);
    let rim_x0 = (rect.x + inset).max(clipped.x);
    let rim_x1 = (rect.right() - inset).min(clipped.right());
    for dy in 0..rim_h {
        let rim_y = rim_y0 + dy;
        if rim_y >= clipped.y && rim_y < clipped.bottom() && rim_x0 < rim_x1 {
            let row = (rim_y as usize) * stride;
            for x in rim_x0..rim_x1 {
                let dst = &mut canvas.pixels[row + x as usize];
                *dst = blend_pixel_linear(*dst, rim_color, 255);
            }
        }
    }

    // 1 logical px crisp outer glass border hairline (in physical coordinates directly).
    crate::draw::stroke_rounded_rect_phys(canvas, rect, rf, canvas.to_phys_f32(1.0), theme.glass_border);
}

/// Draw an optical glass panel at logical `rect` with corner radius `radius`.
pub fn draw_glass_panel(canvas: &mut Canvas<'_>, rect: Rect, radius: u32, theme: &Theme, shadow: bool) {
    let mut scratch = BlurScratch::new();
    scratch.draw_glass_panel(canvas, rect, radius, theme, shadow);
}

/// Draw a Silica Glass material panel using a [`MaterialKind`] token.
pub fn draw_material_panel(canvas: &mut Canvas<'_>, rect: Rect, kind: MaterialKind, theme: &Theme) {
    let mut scratch = BlurScratch::new();
    scratch.draw_material_panel(canvas, rect, kind, theme);
}

/// Cached 2x-blurred linear-light backdrop tile behind a stationary glass surface.
///
/// While the wallpaper / backdrop generation is unchanged and the panel has not moved,
/// re-compositing the glass panel (including partial-damage sub-rects) skips the blur pass completely.
#[derive(Clone, Debug, Default)]
pub struct BackdropCache {
    rect: Rect,
    sample_rect: Rect,
    generation: u64,
    blur_radius: u32,
    hw: usize,
    hh: usize,
    half: Vec<LinRgb>,
    tmp: Vec<LinRgb>,
}

impl BackdropCache {
    /// Create an empty backdrop cache.
    pub const fn new() -> Self {
        Self { rect: Rect::EMPTY, sample_rect: Rect::EMPTY, generation: 0, blur_radius: 0, hw: 0, hh: 0, half: Vec::new(), tmp: Vec::new() }
    }

    /// Drop any cached tile so the next draw re-samples and blurs the backdrop.
    pub fn invalidate(&mut self) {
        self.half.clear();
        self.rect = Rect::EMPTY;
        self.sample_rect = Rect::EMPTY;
        self.hw = 0;
        self.hh = 0;
    }

    /// Whether the cache already holds a valid blurred backdrop for `(rect, generation, blur_radius)`.
    pub fn is_valid(&self, rect: Rect, generation: u64, blur_radius: u32) -> bool {
        !self.half.is_empty() && self.rect == rect && self.generation == generation && self.blur_radius == blur_radius
    }

    /// Draw a glass panel at logical `rect`, reusing the cached blurred backdrop tile whenever
    /// `(rect, backdrop_gen)` matches (even across partial-damage clips).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_glass_panel(
        &mut self,
        canvas: &mut Canvas<'_>,
        rect: Rect,
        corner_radius: u32,
        blur_radius: u32,
        theme: &Theme,
        shadow: bool,
        backdrop_gen: u64,
    ) {
        if rect.is_empty() {
            return;
        }
        let phys_rect = canvas.to_phys_rect(rect);
        let phys_corner = canvas.to_phys_u32(corner_radius);
        let phys_blur = canvas.to_phys_u32(blur_radius);
        let panel_on_screen = phys_rect.intersect(canvas.bounds());
        let clipped = phys_rect.intersect(canvas.clip).intersect(canvas.bounds());
        if clipped.is_empty() {
            if shadow {
                draw_shadow_outside(canvas, rect, corner_radius as f32, theme.shadow_ambient, 16, 6);
            }
            return;
        }
        if !self.is_valid(panel_on_screen, backdrop_gen, phys_blur) {
            if let Some((sample_rect, hw, hh)) = blur_to_half_tile_into(canvas, panel_on_screen, phys_blur, &mut self.half, &mut self.tmp) {
                self.rect = panel_on_screen;
                self.sample_rect = sample_rect;
                self.generation = backdrop_gen;
                self.blur_radius = phys_blur;
                self.hw = hw;
                self.hh = hh;
            } else {
                self.invalidate();
            }
        }
        if shadow {
            draw_shadow_outside(canvas, rect, corner_radius as f32, theme.shadow_ambient, 16, 6);
        }
        if self.half.is_empty() {
            crate::draw::fill_rounded_rect(canvas, rect, corner_radius as f32, theme.glass_fill);
            stroke_rounded_rect(canvas, rect, corner_radius as f32, 1.0, theme.glass_border);
            return;
        }
        composite_glass_from_half(canvas, phys_rect, clipped, self.sample_rect, phys_corner, theme, None, self.hw, self.hh, &self.half);
    }
}
