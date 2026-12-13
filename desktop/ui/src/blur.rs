//! Bounded 2x-downsampled separable box/Kawase blur, reusable [`BlurScratch`],
//! halo-padded partial-damage glass panels with 1 px luminous top specular rim and
//! zero-DC-bias Bayer dithering, and stationary backdrop tile caching.

use alloc::vec::Vec;

use crate::draw::{draw_shadow_outside, sd_rounded_box, stroke_rounded_rect};
use crate::gamma::{Canvas, Rect, blend_pixel_linear, dither_bgra};
use crate::math::ceil_f32;
use crate::tokens::Theme;

/// Blur radius of every glass panel's backdrop.
pub const GLASS_BLUR_RADIUS: u32 = 10;

/// How far outside its target a blur of `radius` reads: both separable
/// passes at half resolution, one half-resolution texel for bilinear
/// upsampling, and one pixel of alignment to the even 2x grid. A compositor
/// that repaints part of a frame recomposes this much around any glass it
/// redraws, so the glass never samples what an earlier frame left there.
pub const fn backdrop_halo(radius: u32) -> i32 {
    let (eff_rad, eff_rad2) = blur_radii(radius);
    ((eff_rad + eff_rad2 + 2) * 2 + 1) as i32
}

/// The two separable passes' half-resolution radii for a blur of `radius`.
const fn blur_radii(radius: u32) -> (usize, usize) {
    let half = radius.div_ceil(2);
    let eff_rad = if half == 0 {
        1
    } else if half > 32 {
        32
    } else {
        half as usize
    };
    let e2 = eff_rad * 3 / 4;
    let eff_rad2 = if e2 == 0 {
        1
    } else if e2 > 32 {
        32
    } else {
        e2
    };
    (eff_rad, eff_rad2)
}

/// Reusable scratch buffers for zero-allocation repeated 2x separable blur passes.
#[derive(Clone, Debug, Default)]
pub struct BlurScratch {
    half: Vec<u32>,
    tmp: Vec<u32>,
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

    /// Apply a fast 2x-downsampled 2-pass separable box/Kawase blur in-place on `rect`,
    /// reusing internal scratch allocations and padding sampling by the blur halo.
    pub fn blur_region_2x(&mut self, canvas: &mut Canvas<'_>, rect: Rect, radius: u32) {
        let r = rect.intersect(canvas.clip).intersect(canvas.bounds());
        if r.is_empty() || radius == 0 {
            return;
        }
        let Some((sample_rect, hw, hh)) = blur_to_half_tile_into(canvas, r, radius, &mut self.half, &mut self.tmp) else {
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
                canvas.pixels[row + lx] = sample_half_bilinear(&self.half, hw, hh, off_x + lx, sy);
            }
        }
    }

    /// Draw an optical glass panel at `rect`, reusing scratch allocations across calls.
    pub fn draw_glass_panel(&mut self, canvas: &mut Canvas<'_>, rect: Rect, radius: u32, theme: &Theme, shadow: bool) {
        if rect.is_empty() {
            return;
        }
        let clipped = rect.intersect(canvas.clip).intersect(canvas.bounds());
        if clipped.is_empty() {
            if shadow {
                draw_shadow_outside(canvas, rect, radius as f32, theme.shadow_ambient, 16, 6);
            }
            return;
        }
        // Sample clean backdrop BEFORE drawing elevation shadow so shadow is never baked into the glass blur.
        let blurred = blur_to_half_tile_into(canvas, clipped, GLASS_BLUR_RADIUS, &mut self.half, &mut self.tmp);
        if shadow {
            draw_shadow_outside(canvas, rect, radius as f32, theme.shadow_ambient, 16, 6);
        }
        let Some((sample_rect, hw, hh)) = blurred else {
            crate::draw::fill_rounded_rect(canvas, rect, radius as f32, theme.glass_fill);
            stroke_rounded_rect(canvas, rect, radius as f32, 1.0, theme.glass_border);
            return;
        };
        composite_glass_from_half(canvas, rect, clipped, sample_rect, radius, theme, hw, hh, &self.half);
    }
}

/// Separable horizontal + vertical O(w*h) running-sum box blur on packed BGRA pixels.
fn box_blur_separable(src: &mut [u32], tmp: &mut [u32], w: usize, h: usize, radius: usize) {
    if w == 0 || h == 0 || radius == 0 {
        return;
    }
    let rad = radius.min(32);
    let win = (2 * rad + 1) as u32;
    let half_win = win / 2;

    // Horizontal pass: src -> tmp
    for y in 0..h {
        let row = y * w;
        let mut sb: u32 = 0;
        let mut sg: u32 = 0;
        let mut sr: u32 = 0;
        let first = src[row];
        let fb = first & 0xFF;
        let fg = (first >> 8) & 0xFF;
        let fr = (first >> 16) & 0xFF;
        // Left clamped wing + center
        sb += fb * (rad as u32 + 1);
        sg += fg * (rad as u32 + 1);
        sr += fr * (rad as u32 + 1);
        for k in 1..=rad {
            let p = src[row + k.min(w - 1)];
            sb += p & 0xFF;
            sg += (p >> 8) & 0xFF;
            sr += (p >> 16) & 0xFF;
        }
        for x in 0..w {
            let ob = (sb + half_win) / win;
            let og = (sg + half_win) / win;
            let or = (sr + half_win) / win;
            tmp[row + x] = 0xFF00_0000 | (or << 16) | (og << 8) | ob;

            let out_idx = x.saturating_sub(rad);
            let in_idx = (x + rad + 1).min(w - 1);
            let p_out = src[row + out_idx];
            let p_in = src[row + in_idx];
            sb = sb + (p_in & 0xFF) - (p_out & 0xFF);
            sg = sg + ((p_in >> 8) & 0xFF) - ((p_out >> 8) & 0xFF);
            sr = sr + ((p_in >> 16) & 0xFF) - ((p_out >> 16) & 0xFF);
        }
    }

    // Vertical pass: tmp -> src
    for x in 0..w {
        let mut sb: u32 = 0;
        let mut sg: u32 = 0;
        let mut sr: u32 = 0;
        let first = tmp[x];
        let fb = first & 0xFF;
        let fg = (first >> 8) & 0xFF;
        let fr = (first >> 16) & 0xFF;
        sb += fb * (rad as u32 + 1);
        sg += fg * (rad as u32 + 1);
        sr += fr * (rad as u32 + 1);
        for k in 1..=rad {
            let p = tmp[k.min(h - 1) * w + x];
            sb += p & 0xFF;
            sg += (p >> 8) & 0xFF;
            sr += (p >> 16) & 0xFF;
        }
        for y in 0..h {
            let ob = (sb + half_win) / win;
            let og = (sg + half_win) / win;
            let or = (sr + half_win) / win;
            src[y * w + x] = 0xFF00_0000 | (or << 16) | (og << 8) | ob;

            let out_y = y.saturating_sub(rad);
            let in_y = (y + rad + 1).min(h - 1);
            let p_out = tmp[out_y * w + x];
            let p_in = tmp[in_y * w + x];
            sb = sb + (p_in & 0xFF) - (p_out & 0xFF);
            sg = sg + ((p_in >> 8) & 0xFF) - ((p_out >> 8) & 0xFF);
            sr = sr + ((p_in >> 16) & 0xFF) - ((p_out >> 16) & 0xFF);
        }
    }
}

/// Downsample `target_rect` padded by the 2-pass blur halo (clamped to `canvas.bounds()` and
/// aligned to the global 2x grid) into `half_out` using `tmp_buf`, returning `(sample_rect, hw, hh)`.
fn blur_to_half_tile_into(
    canvas: &Canvas<'_>,
    target_rect: Rect,
    radius: u32,
    half_out: &mut Vec<u32>,
    tmp_buf: &mut Vec<u32>,
) -> Option<(Rect, usize, usize)> {
    let (eff_rad, eff_rad2) = blur_radii(radius);
    // Halo covers both separable passes plus 1 half-res texel for bilinear upsampling,
    // aligned to even full-res coordinates so partial-damage repaints share the exact 2x phase.
    let halo_full = ((eff_rad + eff_rad2 + 2) * 2) as i32;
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
    // Bounded by the canvas the caller already holds: a cap below it would
    // draw large glass flat in a full repaint and blurred in a partial one.
    if total == 0 {
        return None;
    }

    half_out.resize(total, 0);
    tmp_buf.resize(total, 0);

    let stride = canvas.stride as usize;
    let rx0 = sx0 as usize;
    let ry0 = sy0 as usize;

    // 2x2 box downsample (pure integer, zero floats).
    for hy in 0..hh {
        let py0 = ry0 + hy * 2;
        let py1 = ry0 + (hy * 2 + 1).min(rh - 1);
        let r0 = py0 * stride;
        let r1 = py1 * stride;
        for hx in 0..hw {
            let px0 = rx0 + hx * 2;
            let px1 = rx0 + (hx * 2 + 1).min(rw - 1);
            let p00 = canvas.pixels[r0 + px0];
            let p10 = canvas.pixels[r0 + px1];
            let p01 = canvas.pixels[r1 + px0];
            let p11 = canvas.pixels[r1 + px1];
            let b = ((p00 & 0xFF) + (p10 & 0xFF) + (p01 & 0xFF) + (p11 & 0xFF) + 2) >> 2;
            let g = (((p00 >> 8) & 0xFF) + ((p10 >> 8) & 0xFF) + ((p01 >> 8) & 0xFF) + ((p11 >> 8) & 0xFF) + 2) >> 2;
            let r = (((p00 >> 16) & 0xFF) + ((p10 >> 16) & 0xFF) + ((p01 >> 16) & 0xFF) + ((p11 >> 16) & 0xFF) + 2) >> 2;
            half_out[hy * hw + hx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
        }
    }

    // Two separable box passes approximate a smooth Gaussian/Kawase kernel.
    box_blur_separable(half_out, tmp_buf, hw, hh, eff_rad);
    box_blur_separable(half_out, tmp_buf, hw, hh, eff_rad2);
    Some((Rect::new(sx0, sy0, rw as u32, rh as u32), hw, hh))
}

/// Bilinearly sample a 2x-downsampled tile at full-res local coordinate `(lx, ly)`.
#[inline]
fn sample_half_bilinear(half: &[u32], hw: usize, hh: usize, lx: usize, ly: usize) -> u32 {
    let hx0 = (lx >> 1).min(hw - 1);
    let hy0 = (ly >> 1).min(hh - 1);
    let hx1 = (hx0 + 1).min(hw - 1);
    let hy1 = (hy0 + 1).min(hh - 1);
    let fx = if (lx & 1) == 0 { 1u32 } else { 3u32 }; // weights out of 4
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

    let b = ((p00 & 0xFF) * w00 + (p10 & 0xFF) * w10 + (p01 & 0xFF) * w01 + (p11 & 0xFF) * w11 + 8) >> 4;
    let g = (((p00 >> 8) & 0xFF) * w00 + ((p10 >> 8) & 0xFF) * w10 + ((p01 >> 8) & 0xFF) * w01 + ((p11 >> 8) & 0xFF) * w11 + 8) >> 4;
    let r = (((p00 >> 16) & 0xFF) * w00 + ((p10 >> 16) & 0xFF) * w10 + ((p01 >> 16) & 0xFF) * w01 + ((p11 >> 16) & 0xFF) * w11 + 8) >> 4;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Apply a fast 2x-downsampled 2-pass separable box/Kawase blur in-place on `rect`.
///
/// Strictly bounded to `rect.intersect(canvas.clip)` (with halo-padded sampling so partial
/// repaints have zero edge seams) and `O(w*h)` independent of `radius`.
pub fn blur_region_2x(canvas: &mut Canvas<'_>, rect: Rect, radius: u32) {
    let mut scratch = BlurScratch::new();
    scratch.blur_region_2x(canvas, rect, radius);
}

/// Composite an optical glass panel over `canvas` using a pre-blurred 2x half-resolution tile
/// covering `sample_rect`, with an interior fast-path that skips SDF/sqrt outside rounded corners.
#[allow(clippy::too_many_arguments)]
fn composite_glass_from_half(
    canvas: &mut Canvas<'_>,
    rect: Rect,
    clipped: Rect,
    sample_rect: Rect,
    radius: u32,
    theme: &Theme,
    hw: usize,
    hh: usize,
    half: &[u32],
) {
    let hx = (rect.w as f32) * 0.5;
    let hy = (rect.h as f32) * 0.5;
    let rf = (radius as f32).clamp(0.0, hx.min(hy));
    let cx = (rect.x as f32) + hx;
    let cy = (rect.y as f32) + hy;
    let stride = canvas.stride as usize;

    // Non-corner interior bounds where pixel coverage is guaranteed 255 (zero sqrt/SDF work).
    let is_square = rf <= 0.25;
    let ri = ceil_f32(rf + 1.0) as i32;
    let inner_x0 = rect.x + ri;
    let inner_x1 = rect.right() - ri;
    let inner_y0 = rect.y + ri;
    let inner_y1 = rect.bottom() - ri;

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let ly = (y - sample_rect.y) as usize;
        let row = (y as usize) * stride;
        let in_mid_y = is_square || (y >= inner_y0 && y < inner_y1);
        let in_vert_inner = is_square || (y > rect.y && y < rect.bottom() - 1);

        for x in clipped.x..clipped.right() {
            let lx = (x - sample_rect.x) as usize;
            let fast_inside =
                is_square || (in_mid_y && x > rect.x && x < rect.right() - 1) || (in_vert_inner && x >= inner_x0 && x < inner_x1);

            if fast_inside {
                let blurred = sample_half_bilinear(half, hw, hh, lx, ly);
                let glass = dither_bgra(blend_pixel_linear(blurred, theme.glass_fill, 255), x, y);
                canvas.pixels[row + x as usize] = glass;
                continue;
            }

            let px = (x as f32) + 0.5;
            let d = sd_rounded_box(px, py, cx, cy, hx, hy, rf);
            let cov = ((0.5 - d).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
            if cov == 0 {
                continue;
            }
            let blurred = sample_half_bilinear(half, hw, hh, lx, ly);
            let glass = dither_bgra(blend_pixel_linear(blurred, theme.glass_fill, 255), x, y);
            let dst = &mut canvas.pixels[row + x as usize];
            if cov == 255 {
                *dst = glass;
            } else {
                *dst = blend_pixel_linear(*dst, crate::tokens::Color::from_bgra_u32(glass), cov);
            }
        }
    }

    // 1 px luminous top specular prism rim inside the rounded corners.
    let rim_y = rect.y + 1;
    let inset = (radius as i32).min((rect.w as i32) / 3).max(2);
    let rim_x0 = (rect.x + inset).max(clipped.x);
    let rim_x1 = (rect.right() - inset).min(clipped.right());
    if rim_y >= clipped.y && rim_y < clipped.bottom() && rim_x0 < rim_x1 {
        let row = (rim_y as usize) * stride;
        for x in rim_x0..rim_x1 {
            let dst = &mut canvas.pixels[row + x as usize];
            *dst = blend_pixel_linear(*dst, theme.glass_rim_top, 255);
        }
    }

    // 1 px crisp outer glass border hairline.
    stroke_rounded_rect(canvas, rect, rf, 1.0, theme.glass_border);
}

/// Draw an optical glass panel at `rect` with corner radius `radius` (typically `8 px` or `12 px`).
///
/// 1. Blurs the clean halo-padded backdrop behind `rect` via 2x separable box/Kawase blur.
/// 2. Optionally renders a soft ambient elevation shadow strictly outside `rect` (`spread = 16`, `dy = 6`)
///    so `shadow_ambient` is never baked into the glass blur.
/// 3. Composites linear-blended `theme.glass_fill` + zero-DC-bias Bayer dither inside the rounded rect.
/// 4. Draws a 1 px luminous `theme.glass_rim_top` specular edge along the top rim.
/// 5. Strokes a 1 px `theme.glass_border` hairline around the outer edge.
pub fn draw_glass_panel(canvas: &mut Canvas<'_>, rect: Rect, radius: u32, theme: &Theme, shadow: bool) {
    let mut scratch = BlurScratch::new();
    scratch.draw_glass_panel(canvas, rect, radius, theme, shadow);
}

/// Cached 2x-blurred backdrop tile behind a stationary glass surface (such as the
/// bottom Telemetry Rail or a stationary window header strip).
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
    half: Vec<u32>,
    tmp: Vec<u32>,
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

    /// Draw a glass panel at `rect`, reusing the cached blurred backdrop tile whenever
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
        let panel_on_screen = rect.intersect(canvas.bounds());
        let clipped = rect.intersect(canvas.clip).intersect(canvas.bounds());
        if clipped.is_empty() {
            if shadow {
                draw_shadow_outside(canvas, rect, corner_radius as f32, theme.shadow_ambient, 16, 6);
            }
            return;
        }
        if !self.is_valid(panel_on_screen, backdrop_gen, blur_radius) {
            if let Some((sample_rect, hw, hh)) = blur_to_half_tile_into(canvas, panel_on_screen, blur_radius, &mut self.half, &mut self.tmp)
            {
                self.rect = panel_on_screen;
                self.sample_rect = sample_rect;
                self.generation = backdrop_gen;
                self.blur_radius = blur_radius;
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
        composite_glass_from_half(canvas, rect, clipped, self.sample_rect, corner_radius, theme, self.hw, self.hh, &self.half);
    }
}
