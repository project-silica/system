//! Linear-light 2x-downsampled 3-pass Gaussian-approximating separable Kawase/box blur,
//! reusable [`BlurScratch`], optical glass panels with saturation, edge refraction,
//! specular rim, layered elevation shadows, zero-DC-bias Bayer dithering, and stationary
//! backdrop tile caching.

use alloc::vec::Vec;

use crate::draw::{draw_elevation_shadow_outside, draw_shadow_outside, sd_rounded_box, stroke_rounded_rect};
use crate::gamma::{Canvas, LIN_TO_SRGB, Rect, SRGB_TO_LIN, blend_pixel_linear, dither_bgra, dither_span};
use crate::math::{ceil_f32, nearest, sqrt_f32};
use crate::tokens::{Color, MaterialKind, MaterialSpec, Theme, material_spec};

/// Default logical blur radius of glass panels.
pub const GLASS_BLUR_RADIUS: u32 = 10;

/// 12-bit linear-light red, green and blue (`0..=4095`), and a lane nothing
/// reads: whole pixels of four lanes are what every architecture's vectors hold.
type LinRgb = [u16; 4];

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
            let span = &mut canvas.pixels[row..][..r.w as usize];
            for_each_run(span, (&self.half, hw, hh), (off_x, sy), |run, out, _| {
                for (out, &lin) in out.iter_mut().zip(run.iter()) {
                    *out = lin_to_bgra(lin);
                }
            });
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
    let [r, g, b, _] = c.map(|v| LIN_TO_SRGB[v as usize & 0xFFF] as u32);
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

/// Apply a linear-light saturation adjustment (`sat_q8 = 256` neutral, more boosts).
#[inline(always)]
fn saturate_lin(run: &mut [LinRgb], sat_q8: i32) {
    if sat_q8 == 256 {
        return;
    }
    // Sixteen times is more than any material asks for, and what no product
    // below overflows with.
    let sat_q8 = sat_q8.clamp(0, 16 * 256);
    for run in run.chunks_mut(RUN) {
        // Rec.709 linear luminance weights (scaled to 1024: 218, 732, 74).
        let mut lumas = [0u16; RUN];
        for (luma, c) in lumas.iter_mut().zip(run.iter()) {
            *luma = ((218 * c[0] as u32 + 732 * c[1] as u32 + 74 * c[2] as u32 + 512) >> 10) as u16;
        }
        for (c, luma) in run.iter_mut().zip(lumas) {
            let luma = luma as i32;
            *c = c.map(|v| (luma + (((v as i32 - luma) * sat_q8 + 128) >> 8)).clamp(0, 4095) as u16);
        }
    }
}

/// Lay a tint over blurred samples in linear light: `tint` is its colour times
/// its alpha, and `inv_a` the share of 255 the samples keep.
#[inline(always)]
fn tint_lin(run: &mut [LinRgb], tint: [u32; 4], inv_a: u8) {
    for c in run {
        for (v, tint) in c.iter_mut().zip(tint) {
            *v = nearest(tint.wrapping_add(*v as u32 * inv_a as u32), 1.0 / 255.0);
        }
    }
}

/// Pixels the vertical pass sums side by side: whole vectors of them, and few
/// enough that a window of rows stays in the nearest cache.
const STRIP: usize = 64;

/// Move a running sum on by one: `sum` loses `leaves` and gains `enters`. It
/// holds at most 49 values of 4095, so `wrapping` only tells the compiler that
/// there is no overflow to check for, which would keep it from using vectors.
#[inline(always)]
fn slide(sum: &mut u32, leaves: u16, enters: u16) {
    *sum = sum.wrapping_add(enters as u32).wrapping_sub(leaves as u32);
}

/// Separable horizontal + vertical O(w*h) running-sum box blur in 12-bit linear
/// light. Both passes go through memory in the order it lies in.
fn box_blur_separable_lin(src: &mut [LinRgb], tmp: &mut [LinRgb], w: usize, h: usize, radius: usize) {
    if w == 0 || h == 0 || radius == 0 {
        return;
    }
    let rad = radius.min(24);
    let reciprocal = 1.0 / (2 * rad + 1) as f32;

    // Horizontal pass: src -> tmp
    for (row, out) in src.chunks_exact(w).zip(tmp.chunks_exact_mut(w)).take(h) {
        let mut sum = row[0].map(|v| v as u32 * (rad as u32 + 1));
        for k in 1..=rad {
            for (sum, &v) in sum.iter_mut().zip(&row[k.min(w - 1)]) {
                *sum += v as u32;
            }
        }
        for (x, out) in out.iter_mut().enumerate() {
            *out = sum.map(|sum| nearest(sum, reciprocal));
            let leaves = row[x.saturating_sub(rad)];
            let enters = row[(x + rad + 1).min(w - 1)];
            for c in 0..4 {
                slide(&mut sum[c], leaves[c], enters[c]);
            }
        }
    }

    // Vertical pass: tmp -> src
    for x in (0..w).step_by(STRIP) {
        let n = STRIP.min(w - x);
        let row = |y: usize| tmp[y * w + x..][..n].as_flattened();
        let mut sums = [0u32; STRIP * 4];
        let sums = &mut sums[..n * 4];
        for (sum, &v) in sums.iter_mut().zip(row(0)) {
            *sum = v as u32 * (rad as u32 + 1);
        }
        for k in 1..=rad {
            for (sum, &v) in sums.iter_mut().zip(row(k.min(h - 1))) {
                *sum += v as u32;
            }
        }
        for y in 0..h {
            let out = src[y * w + x..][..n].as_flattened_mut();
            let (leaves, enters) = (row(y.saturating_sub(rad)), row((y + rad + 1).min(h - 1)));
            for (((out, sum), &leaves), &enters) in out.iter_mut().zip(sums.iter_mut()).zip(leaves).zip(enters) {
                *out = nearest(*sum, reciprocal);
                slide(sum, leaves, enters);
            }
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
    let row = |y: usize| &canvas.pixels[(ry0 + y.min(rh - 1)) * stride + rx0..][..rw];
    let lin = |p: u32| [(p >> 16) & 0xFF, (p >> 8) & 0xFF, p & 0xFF].map(|v| SRGB_TO_LIN[v as usize] as u32);
    for (hy, out) in half_out.chunks_exact_mut(hw).enumerate() {
        let pairs = row(hy * 2).chunks(2).zip(row(hy * 2 + 1).chunks(2));
        for (out, (above, below)) in out.iter_mut().zip(pairs) {
            // The last column of an odd width stands for its missing neighbour.
            let four = [above[0], above[above.len() - 1], below[0], below[below.len() - 1]].map(lin);
            for c in 0..3 {
                out[c] = ((four[0][c] + four[1][c] + four[2][c] + four[3][c] + 2) >> 2) as u16;
            }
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

    let four = [half[hy0 * hw + hx0], half[hy0 * hw + hx1], half[hy1 * hw + hx0], half[hy1 * hw + hx1]];

    let weights = [ifx * ify, fx * ify, ifx * fy, fx * fy];
    core::array::from_fn(|c| (((0..4).map(|i| four[i][c] as u32 * weights[i]).sum::<u32>() + 8) >> 4) as u16)
}

/// Pixels sampled at once: a span is made of runs of these.
const RUN: usize = 64;

/// What [`sample_half_bilinear_lin`] gives for the `RUN` pixels from the even
/// column `lx` on in row `ly`.
fn sample_half_run(half: &[LinRgb], hw: usize, hh: usize, lx: usize, ly: usize, out: &mut [LinRgb; RUN]) {
    let first = (lx >> 1).min(hw - 1);
    let above = (ly >> 1).min(hh - 1);
    let below = (above + 1).min(hh - 1);
    let (near, far) = if ly & 1 == 0 { (3, 1) } else { (1, 3) };
    let n = (hw - first).min(RUN / 2 + 1);
    let above = &half[above * hw + first..][..n];
    let below = &half[below * hw + first..][..n];
    // Both rows as one, 4 times as bright; past the last texel, that one again.
    let mut row = [[0u16; 4]; RUN / 2 + 1];
    for ((out, a), b) in row.iter_mut().zip(above).zip(below) {
        for c in 0..4 {
            out[c] = (a[c] as u32 * near + b[c] as u32 * far) as u16;
        }
    }
    let last = row[n - 1];
    row[n..].fill(last);
    for (i, out) in out.as_chunks_mut::<2>().0.iter_mut().enumerate() {
        let (left, right) = (row[i], row[i + 1]);
        for c in 0..4 {
            out[0][c] = ((left[c] as u32 * 3 + right[c] as u32 + 8) >> 4) as u16;
            out[1][c] = ((left[c] as u32 + right[c] as u32 * 3 + 8) >> 4) as u16;
        }
    }
}

/// Fill `span`, whose first pixel is column `lx` of row `ly` of the tile, with
/// what `pixels` makes of the samples there: it gets a run of them, with the
/// pixels to write and the place in the span of the first.
#[inline(always)]
fn for_each_run(
    span: &mut [u32],
    (half, hw, hh): (&[LinRgb], usize, usize),
    (lx, ly): (usize, usize),
    mut pixels: impl FnMut(&mut [LinRgb], &mut [u32], usize),
) {
    let mut run = [[0u16; 4]; RUN];
    let mut done = 0;
    while done < span.len() {
        let odd = (lx + done) & 1;
        let n = (RUN - odd).min(span.len() - done);
        sample_half_run(half, hw, hh, lx + done - odd, ly, &mut run);
        pixels(&mut run[odd..][..n], &mut span[done..][..n], done);
        done += n;
    }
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
    let inv_a = 255 - glass_tint.a;
    let tint = [glass_tint.r, glass_tint.g, glass_tint.b, 0].map(|v| SRGB_TO_LIN[v as usize] as u32 * eff_a);
    // Blurred samples as the glass shows them, in linear light.
    let through_glass = |run: &mut [LinRgb]| {
        saturate_lin(run, sat_q8);
        tint_lin(run, tint, inv_a);
    };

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

        // Between these columns the panel covers whole pixels and bends nothing.
        // (`margin` is more than `refract_px`: of the two ranges a middle row
        // could have, this one holds the other.)
        let (plain_x0, plain_x1) = if is_square {
            (clipped.x, clipped.right())
        } else if in_mid_y {
            (rect.x + refract_px + 1, rect.right() - 1 - refract_px)
        } else if in_vert_inner {
            (inner_x0, inner_x1)
        } else {
            (clipped.right(), clipped.right())
        };
        let plain_x0 = plain_x0.clamp(clipped.x, clipped.right());
        let plain_x1 = plain_x1.clamp(plain_x0, clipped.right());

        let span = &mut canvas.pixels[row + plain_x0 as usize..row + plain_x1 as usize];
        for_each_run(span, (half, hw, hh), ((plain_x0 - sample_rect.x) as usize, ly as usize), |run, out, at| {
            through_glass(run);
            for (out, &lin) in out.iter_mut().zip(run.iter()) {
                *out = lin_to_bgra(lin);
            }
            dither_span(out, plain_x0 + at as i32, y);
        });

        for x in (clipped.x..plain_x0).chain(plain_x1..clipped.right()) {
            let lx = x - sample_rect.x;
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

            let mut sample = [sample_half_bilinear_lin(half, hw, hh, slx, sly)];
            through_glass(&mut sample);
            let glass = dither_bgra(lin_to_bgra(sample[0]), x, y);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Values that reach both ends and have no pattern a pass could hide behind.
    fn noise(n: usize) -> Vec<LinRgb> {
        let mut state = 0x9E37_79B9u32;
        let mut next = || {
            state = state.wrapping_mul(0x0019_660D).wrapping_add(0x3C6E_F35F);
            [0, 4095, (state >> 20) as u16, (state >> 20) as u16][(state >> 17) as usize & 3]
        };
        (0..n).map(|_| [next(), next(), next(), 0]).collect()
    }

    /// Both passes are the mean of the window around each pixel, whose edge
    /// pixels stand for the ones outside, at every width a vector may leave over.
    #[test]
    fn box_blur_is_the_mean_of_its_window() {
        let mean = |from: &[LinRgb], radius: usize, at: &dyn Fn(isize) -> usize| -> LinRgb {
            let window = -(radius as isize)..=radius as isize;
            let n = 2 * radius as u32 + 1;
            core::array::from_fn(|c| ((window.clone().map(|k| from[at(k)][c] as u32).sum::<u32>() + n / 2) / n) as u16)
        };
        for (w, h) in [(1, 1), (1, 40), (40, 1), (2, 3), (63, 9), (64, 9), (65, 60), (131, 17)] {
            for radius in [1, 2, 7, 24] {
                let src = noise(w * h);
                let near = |v: usize, k: isize, n: usize| (v as isize + k).clamp(0, n as isize - 1) as usize;
                let across: Vec<_> = (0..w * h).map(|i| mean(&src, radius, &|k| i / w * w + near(i % w, k, w))).collect();
                let want: Vec<_> = (0..w * h).map(|i| mean(&across, radius, &|k| near(i / w, k, h) * w + i % w)).collect();
                let (mut got, mut tmp) = (src.clone(), src.clone());
                box_blur_separable_lin(&mut got, &mut tmp, w, h, radius);
                assert!(got == want, "{w}x{h} radius {radius}");
            }
        }
    }

    /// A span of samples is what sampling its pixels one by one gives, from odd
    /// and even columns, and past the last texel.
    #[test]
    fn a_span_samples_as_its_pixels_do() {
        for (hw, hh) in [(1, 1), (3, 2), (33, 3), (100, 5)] {
            let half = noise(hw * hh);
            for (lx, ly) in (0..4).flat_map(|lx| (0..hh * 2).map(move |ly| (lx, ly))) {
                let mut span = alloc::vec![0u32; (hw * 2).saturating_sub(lx)];
                for_each_run(&mut span, (&half, hw, hh), (lx, ly), |run, out, at| {
                    for (i, sample) in run.iter().enumerate() {
                        assert_eq!(*sample, sample_half_bilinear_lin(&half, hw, hh, lx + at + i, ly), "{hw}x{hh} ({lx}+{at}+{i}, {ly})");
                    }
                    out.fill(1);
                });
                assert!(span.iter().all(|&px| px == 1), "every pixel of a span is written");
            }
        }
    }
}
