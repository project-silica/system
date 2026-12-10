//! Bounded 2x-downsampled separable box/Kawase blur, optical glass panels with
//! 1 px luminous top specular rim and Bayer dithering, and stationary backdrop tile caching.

use alloc::vec;
use alloc::vec::Vec;

use crate::draw::{sd_rounded_box, stroke_rounded_rect};
use crate::gamma::{Canvas, Rect, blend_pixel_linear, dither_bgra};
use crate::tokens::Theme;

/// Maximum downsampled pixels allocated for a single blur scratch buffer (~2 MiB cap).
const MAX_BLUR_HALF_PIXELS: usize = 512 * 512;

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

/// Downsample `rect` from `canvas` by 2x, run a 2-pass separable box/Kawase blur,
/// and return `(hw, hh, half_pixels)`.
fn blur_to_half_tile(canvas: &Canvas<'_>, rect: Rect, radius: u32) -> (usize, usize, Vec<u32>) {
    let hw = (rect.w as usize).div_ceil(2);
    let hh = (rect.h as usize).div_ceil(2);
    if hw == 0 || hh == 0 || hw.saturating_mul(hh) > MAX_BLUR_HALF_PIXELS {
        return (0, 0, Vec::new());
    }
    let mut half = vec![0u32; hw * hh];
    let stride = canvas.stride as usize;
    let rx0 = rect.x as usize;
    let ry0 = rect.y as usize;
    let rw = rect.w as usize;
    let rh = rect.h as usize;

    // 2x2 box downsample (pure integer, zero floats).
    for hy in 0..hh {
        let sy0 = ry0 + hy * 2;
        let sy1 = ry0 + (hy * 2 + 1).min(rh - 1);
        let r0 = sy0 * stride;
        let r1 = sy1 * stride;
        for hx in 0..hw {
            let sx0 = rx0 + hx * 2;
            let sx1 = rx0 + (hx * 2 + 1).min(rw - 1);
            let p00 = canvas.pixels[r0 + sx0];
            let p10 = canvas.pixels[r0 + sx1];
            let p01 = canvas.pixels[r1 + sx0];
            let p11 = canvas.pixels[r1 + sx1];
            let b = ((p00 & 0xFF) + (p10 & 0xFF) + (p01 & 0xFF) + (p11 & 0xFF) + 2) >> 2;
            let g = (((p00 >> 8) & 0xFF) + ((p10 >> 8) & 0xFF) + ((p01 >> 8) & 0xFF) + ((p11 >> 8) & 0xFF) + 2) >> 2;
            let r = (((p00 >> 16) & 0xFF) + ((p10 >> 16) & 0xFF) + ((p01 >> 16) & 0xFF) + ((p11 >> 16) & 0xFF) + 2) >> 2;
            half[hy * hw + hx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
        }
    }

    let eff_rad = radius.div_ceil(2).max(1) as usize;
    let mut tmp = vec![0u32; hw * hh];
    // Two separable box passes approximate a smooth Gaussian/Kawase kernel.
    box_blur_separable(&mut half, &mut tmp, hw, hh, eff_rad);
    box_blur_separable(&mut half, &mut tmp, hw, hh, (eff_rad * 3 / 4).max(1));
    (hw, hh, half)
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
/// Strictly bounded to `rect.intersect(canvas.clip)` and `O(w*h)` independent of `radius`.
pub fn blur_region_2x(canvas: &mut Canvas<'_>, rect: Rect, radius: u32) {
    let r = rect.intersect(canvas.clip).intersect(canvas.bounds());
    if r.is_empty() || radius == 0 {
        return;
    }
    let (hw, hh, half) = blur_to_half_tile(canvas, r, radius);
    if half.is_empty() {
        return;
    }
    let stride = canvas.stride as usize;
    let rx0 = r.x as usize;
    let ry0 = r.y as usize;
    for ly in 0..(r.h as usize) {
        let row = (ry0 + ly) * stride + rx0;
        for lx in 0..(r.w as usize) {
            canvas.pixels[row + lx] = sample_half_bilinear(&half, hw, hh, lx, ly);
        }
    }
}

/// Composite an optical glass panel over `canvas` using a pre-blurred 2x half-resolution tile.
#[allow(clippy::too_many_arguments)]
fn composite_glass_from_half(
    canvas: &mut Canvas<'_>,
    rect: Rect,
    clipped: Rect,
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

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let ly = (y - clipped.y) as usize;
        let row = (y as usize) * stride;
        for x in clipped.x..clipped.right() {
            let px = (x as f32) + 0.5;
            let d = sd_rounded_box(px, py, cx, cy, hx, hy, rf);
            let cov = ((0.5 - d).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
            if cov == 0 {
                continue;
            }
            let lx = (x - clipped.x) as usize;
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

/// Draw an optical glass panel at `rect` with corner radius `radius` (typically `8 px`).
///
/// 1. Optionally renders a soft ambient elevation shadow (`spread = 16`, `dy = 6`).
/// 2. Blurs strictly the backdrop behind `rect` via 2x separable box/Kawase blur.
/// 3. Composites linear-blended `theme.glass_fill` + 1-LSB Bayer dither inside the rounded rect.
/// 4. Draws a 1 px luminous `theme.glass_rim_top` specular edge along the top rim.
/// 5. Strokes a 1 px `theme.glass_border` hairline around the outer edge.
pub fn draw_glass_panel(canvas: &mut Canvas<'_>, rect: Rect, radius: u32, theme: &Theme, shadow: bool) {
    if rect.is_empty() {
        return;
    }
    if shadow {
        crate::draw::draw_shadow(canvas, rect, radius as f32, theme.shadow_ambient, 16, 6);
    }
    let clipped = rect.intersect(canvas.clip).intersect(canvas.bounds());
    if clipped.is_empty() {
        return;
    }
    let (hw, hh, half) = blur_to_half_tile(canvas, clipped, 10);
    if half.is_empty() {
        crate::draw::fill_rounded_rect(canvas, rect, radius as f32, theme.glass_fill);
        stroke_rounded_rect(canvas, rect, radius as f32, 1.0, theme.glass_border);
        return;
    }
    composite_glass_from_half(canvas, rect, clipped, radius, theme, hw, hh, &half);
}

/// Cached 2x-blurred backdrop tile behind a stationary glass surface (such as the
/// bottom Telemetry Rail or a stationary window header strip).
///
/// While the wallpaper / backdrop generation is unchanged and the panel has not moved,
/// re-compositing the glass panel skips the blur pass completely.
#[derive(Clone, Debug, Default)]
pub struct BackdropCache {
    rect: Rect,
    generation: u64,
    blur_radius: u32,
    hw: usize,
    hh: usize,
    half: Vec<u32>,
}

impl BackdropCache {
    /// Create an empty backdrop cache.
    pub const fn new() -> Self {
        Self { rect: Rect::EMPTY, generation: 0, blur_radius: 0, hw: 0, hh: 0, half: Vec::new() }
    }

    /// Drop any cached tile so the next draw re-samples and blurs the backdrop.
    pub fn invalidate(&mut self) {
        self.half.clear();
        self.rect = Rect::EMPTY;
        self.hw = 0;
        self.hh = 0;
    }

    /// Whether the cache already holds a valid blurred backdrop for `(rect, generation, blur_radius)`.
    pub fn is_valid(&self, rect: Rect, generation: u64, blur_radius: u32) -> bool {
        !self.half.is_empty() && self.rect == rect && self.generation == generation && self.blur_radius == blur_radius
    }

    /// Draw a glass panel at `rect`, reusing the cached blurred backdrop tile whenever
    /// `(rect, backdrop_gen)` matches.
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
        if shadow {
            crate::draw::draw_shadow(canvas, rect, corner_radius as f32, theme.shadow_ambient, 16, 6);
        }
        let clipped = rect.intersect(canvas.clip).intersect(canvas.bounds());
        if clipped.is_empty() {
            return;
        }
        if !self.is_valid(clipped, backdrop_gen, blur_radius) {
            let (hw, hh, half) = blur_to_half_tile(canvas, clipped, blur_radius);
            self.rect = clipped;
            self.generation = backdrop_gen;
            self.blur_radius = blur_radius;
            self.hw = hw;
            self.hh = hh;
            self.half = half;
        }
        if self.half.is_empty() {
            crate::draw::fill_rounded_rect(canvas, rect, corner_radius as f32, theme.glass_fill);
            stroke_rounded_rect(canvas, rect, corner_radius as f32, 1.0, theme.glass_border);
            return;
        }
        composite_glass_from_half(canvas, rect, clipped, corner_radius, theme, self.hw, self.hh, &self.half);
    }
}
