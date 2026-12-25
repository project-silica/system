//! True IEC 61966-2-1 sRGB piecewise linear-light lookup tables, ordered Bayer dithering,
//! rectangle geometry, scale helpers, and clipped BGRA8888 software [`Canvas`].

use crate::math::{nearest, pow_f64, round_f32};
use crate::tokens::Color;

/// Precomputed sRGB (`0..=255`) to linear light (`0..=4095`, IEC 61966-2-1 piecewise transfer)
/// lookup table, matching [`Color::relative_luminance`].
pub static SRGB_TO_LIN: [u16; 256] = build_srgb_to_lin();

/// Precomputed linear light (`0..=4095`) to sRGB (`0..=255`, IEC 61966-2-1 inverse transfer)
/// lookup table.
pub static LIN_TO_SRGB: [u8; 4096] = build_lin_to_srgb();

/// 4x4 ordered Bayer 1-LSB dither matrix (`-8..=7`, scaled by caller to ±0.5..1 LSB).
pub const BAYER4: [[i8; 4]; 4] = [[-8, 0, -6, 2], [4, -4, 6, -2], [-5, 3, -7, 1], [7, -1, 5, -3]];

const fn build_srgb_to_lin() -> [u16; 256] {
    let mut lut = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let s = (i as f64) / 255.0;
        let lin_f = if s <= 0.04045 { s / 12.92 } else { pow_f64((s + 0.055) / 1.055, 2.4) };
        let lin = lin_f * 4095.0 + 0.5;
        let v = if lin <= 0.0 {
            0
        } else if lin >= 4095.0 {
            4095
        } else {
            lin as u16
        };
        lut[i] = v;
        i += 1;
    }
    lut
}

const fn build_lin_to_srgb() -> [u8; 4096] {
    let mut lut = [0u8; 4096];
    let mut i = 0;
    while i < 4096 {
        let l = (i as f64) / 4095.0;
        let s_f = if l <= 0.0031308 { 12.92 * l } else { 1.055 * pow_f64(l, 1.0 / 2.4) - 0.055 };
        let s = s_f * 255.0 + 0.5;
        let v = if s <= 0.0 {
            0
        } else if s >= 255.0 {
            255
        } else {
            s as u8
        };
        lut[i] = v;
        i += 1;
    }
    lut
}

/// Apply a subtle zero-DC-bias ±1-LSB ordered Bayer dither offset at pixel `(x, y)` to prevent
/// 8-bit banding on gradients and optical glass washes.
#[inline]
pub fn dither_bgra(px: u32, x: i32, y: i32) -> u32 {
    // BAYER4 spans -8..=7 (mean -0.5). Adding +4 before arithmetic shift >> 3 maps:
    // -8..-5 -> -1 (4 entries), -4..=3 -> 0 (8 entries), 4..=7 -> +1 (4 entries).
    // Exact 0.0 DC bias and strictly symmetric ±1 LSB around 0.
    let d = (BAYER4[(y as usize) & 3][(x as usize) & 3] + 4) >> 3;
    let b = ((px & 0xFF) as i32 + d as i32).clamp(0, 255) as u32;
    let g = (((px >> 8) & 0xFF) as i32 + d as i32).clamp(0, 255) as u32;
    let r = (((px >> 16) & 0xFF) as i32 + d as i32).clamp(0, 255) as u32;
    (px & 0xFF00_0000) | (r << 16) | (g << 8) | b
}

/// [`dither_bgra`] for a span of a row, whose first pixel is at `(x, y)`.
pub fn dither_span(span: &mut [u32], x: i32, y: i32) {
    // Which of four pixels in a row gain 1 in each colour, and which lose 1.
    let offset = |i: usize| (BAYER4[(y as usize) & 3][((x as usize) + i) & 3] + 4) >> 3;
    let gains: [u32; 4] = core::array::from_fn(|i| if offset(i) > 0 { 0x01_01_01 } else { 0 });
    let losses: [u32; 4] = core::array::from_fn(|i| if offset(i) < 0 { 0x01_01_01 } else { 0 });
    // The three colours of a pixel at once. A byte's top bit tells, once the
    // other seven are added to, whether the byte was 255, or was not 0.
    let step = |px: &mut u32, gain: u32, loss: u32| {
        let (low, high) = (*px & 0x7F_7F_7F, *px & 0x80_80_80);
        let full = (low + 0x01_01_01) & high;
        let some = ((low + 0x7F_7F_7F) | high) & 0x80_80_80;
        *px = px.wrapping_add(gain & !(full >> 7)).wrapping_sub(loss & (some >> 7));
    };
    let (fours, rest) = span.as_chunks_mut::<4>();
    for four in fours {
        for i in 0..4 {
            step(&mut four[i], gains[i], losses[i]);
        }
    }
    for (i, px) in rest.iter_mut().enumerate() {
        step(px, gains[i], losses[i]);
    }
}

/// Linear-light sRGB Porter-Duff source-over blend of `fg` scaled by `coverage`
/// (`0..=255`) onto `dst_bgra` (`0xAARRGGBB`).
///
/// Preserves straight alpha when `dst_bgra` is transparent (`dst_a < 255`) so
/// antialiased rounded corners rendered into offscreen client surfaces composite
/// cleanly with zero dark fringes, while keeping the zero-overhead fast path for
/// opaque (`dst_a == 255`) framebuffers.
#[inline]
pub fn blend_pixel_linear(dst_bgra: u32, fg: Color, coverage: u8) -> u32 {
    let eff_a = ((fg.a as u32) * (coverage as u32) + 127) / 255;
    if eff_a == 0 {
        return dst_bgra;
    }
    if eff_a >= 255 {
        return fg.with_alpha(255).to_bgra_u32();
    }
    let dst_a = (dst_bgra >> 24) & 0xFF;
    if dst_a == 0 {
        return (eff_a << 24) | ((fg.r as u32) << 16) | ((fg.g as u32) << 8) | (fg.b as u32);
    }
    let inv_a = 255 - eff_a;

    let db = (dst_bgra & 0xFF) as usize;
    let dg = ((dst_bgra >> 8) & 0xFF) as usize;
    let dr = ((dst_bgra >> 16) & 0xFF) as usize;

    if dst_a == 255 {
        let lb = (SRGB_TO_LIN[fg.b as usize] as u32 * eff_a + SRGB_TO_LIN[db] as u32 * inv_a + 127) / 255;
        let lg = (SRGB_TO_LIN[fg.g as usize] as u32 * eff_a + SRGB_TO_LIN[dg] as u32 * inv_a + 127) / 255;
        let lr = (SRGB_TO_LIN[fg.r as usize] as u32 * eff_a + SRGB_TO_LIN[dr] as u32 * inv_a + 127) / 255;

        let ob = LIN_TO_SRGB[lb.min(4095) as usize] as u32;
        let og = LIN_TO_SRGB[lg.min(4095) as usize] as u32;
        let or = LIN_TO_SRGB[lr.min(4095) as usize] as u32;
        return 0xFF00_0000 | (or << 16) | (og << 8) | ob;
    }

    // Translucent destination: straight-alpha Porter-Duff source-over in linear light.
    let dst_w = (dst_a * inv_a + 127) / 255;
    let out_a = (eff_a + dst_w).min(255);
    let half = out_a / 2;
    let lb = (SRGB_TO_LIN[fg.b as usize] as u32 * eff_a + SRGB_TO_LIN[db] as u32 * dst_w + half) / out_a;
    let lg = (SRGB_TO_LIN[fg.g as usize] as u32 * eff_a + SRGB_TO_LIN[dg] as u32 * dst_w + half) / out_a;
    let lr = (SRGB_TO_LIN[fg.r as usize] as u32 * eff_a + SRGB_TO_LIN[dr] as u32 * dst_w + half) / out_a;

    let ob = LIN_TO_SRGB[lb.min(4095) as usize] as u32;
    let og = LIN_TO_SRGB[lg.min(4095) as usize] as u32;
    let or = LIN_TO_SRGB[lr.min(4095) as usize] as u32;
    (out_a << 24) | (or << 16) | (og << 8) | ob
}

/// Lay a row of pixels over another of the same length, each by its own alpha:
/// opaque ones are copied, transparent ones leave what is there, and the rest
/// blend as [`blend_pixel_linear`] does.
pub fn blend_row(dst: &mut [u32], src: &[u32]) {
    let (dst, dst_rest) = dst.as_chunks_mut::<8>();
    let (src, src_rest) = src.as_chunks::<8>();
    for (dst, src) in dst.iter_mut().zip(src) {
        let all = src.iter().fold(u32::MAX, |all, px| all & px);
        let any = src.iter().fold(0, |any, px| any | px);
        if all >= 0xFF00_0000 {
            *dst = *src;
        } else if any >= 0x0100_0000 {
            blend_eight(dst, src);
        }
    }
    for (dst, &src) in dst_rest.iter_mut().zip(src_rest) {
        *dst = blend_pixel_linear(*dst, Color::from_bgra_u32(src), 255);
    }
}

/// [`blend_pixel_linear`] for eight pixels, the arithmetic of which is done at
/// once where, as on a screen, what is underneath is opaque.
fn blend_eight(dst: &mut [u32; 8], src: &[u32; 8]) {
    if dst.iter().fold(u32::MAX, |all, px| all & px) < 0xFF00_0000 {
        for (dst, &src) in dst.iter_mut().zip(src) {
            *dst = blend_pixel_linear(*dst, Color::from_bgra_u32(src), 255);
        }
        return;
    }
    let linear = |px: u32| px.to_le_bytes().map(|v| SRGB_TO_LIN[v as usize]);
    let mut sums = [[0u32; 4]; 8];
    for ((sum, &dst), &src) in sums.iter_mut().zip(dst.iter()).zip(src) {
        let (over, under, alpha) = (linear(src), linear(dst), src >> 24);
        for c in 0..4 {
            sum[c] = over[c] as u32 * alpha + under[c] as u32 * (255 - alpha);
        }
    }
    let blended = sums.map(|sum| sum.map(|v| nearest(v, 1.0 / 255.0)));
    for (dst, [b, g, r, _]) in dst.iter_mut().zip(blended) {
        let [b, g, r] = [b, g, r].map(|v| LIN_TO_SRGB[v as usize & 0xFFF] as u32);
        *dst = 0xFF00_0000 | (r << 16) | (g << 8) | b;
    }
}

/// Precomputed 3×256-byte linear-light blend lookup table for a single constant
/// straight-alpha source color over opaque BGRA8888 destinations (`dst_a == 255`).
///
/// Bit-exact with [`blend_pixel_linear`], turning per-pixel linear compositing
/// inside `blend_rect` and `fill_rounded_rect` interior spans into 3 L1 lookups
/// with zero multiplications or double-table indirections.
pub struct BlendLut {
    r: [u8; 256],
    g: [u8; 256],
    b: [u8; 256],
}

impl BlendLut {
    /// Build a lookup table for blending `fg` at full coverage (`cov = 255`) over opaque destinations.
    pub fn new(fg: Color) -> Self {
        let eff_a = fg.a as u32;
        let inv_a = 255 - eff_a;
        let fg_r = SRGB_TO_LIN[fg.r as usize] as u32 * eff_a + 127;
        let fg_g = SRGB_TO_LIN[fg.g as usize] as u32 * eff_a + 127;
        let fg_b = SRGB_TO_LIN[fg.b as usize] as u32 * eff_a + 127;
        let mut r = [0u8; 256];
        let mut g = [0u8; 256];
        let mut b = [0u8; 256];
        let mut i = 0usize;
        while i < 256 {
            let lin_dst = SRGB_TO_LIN[i] as u32 * inv_a;
            r[i] = LIN_TO_SRGB[((fg_r + lin_dst) / 255).min(4095) as usize];
            g[i] = LIN_TO_SRGB[((fg_g + lin_dst) / 255).min(4095) as usize];
            b[i] = LIN_TO_SRGB[((fg_b + lin_dst) / 255).min(4095) as usize];
            i += 1;
        }
        Self { r, g, b }
    }

    /// Blend one opaque destination pixel (`dst_a == 255`) in linear light.
    #[inline(always)]
    fn blend_opaque(&self, dst: u32) -> u32 {
        let db = (dst & 0xFF) as usize;
        let dg = ((dst >> 8) & 0xFF) as usize;
        let dr = ((dst >> 16) & 0xFF) as usize;
        0xFF00_0000 | ((self.r[dr] as u32) << 16) | ((self.g[dg] as u32) << 8) | (self.b[db] as u32)
    }

    /// Blend a contiguous scanline span, taking an unbranched 8-pixel fast path
    /// whenever all 8 destination pixels are opaque (`dst_a == 255`).
    #[inline]
    pub fn blend_span(&self, span: &mut [u32], color: Color) {
        let (chunks, rem) = span.as_chunks_mut::<8>();
        for chunk in chunks {
            let all_opaque = (chunk[0] & chunk[1] & chunk[2] & chunk[3] & chunk[4] & chunk[5] & chunk[6] & chunk[7]) >= 0xFF00_0000;
            if all_opaque {
                chunk[0] = self.blend_opaque(chunk[0]);
                chunk[1] = self.blend_opaque(chunk[1]);
                chunk[2] = self.blend_opaque(chunk[2]);
                chunk[3] = self.blend_opaque(chunk[3]);
                chunk[4] = self.blend_opaque(chunk[4]);
                chunk[5] = self.blend_opaque(chunk[5]);
                chunk[6] = self.blend_opaque(chunk[6]);
                chunk[7] = self.blend_opaque(chunk[7]);
            } else {
                for p in chunk.iter_mut() {
                    let d = *p;
                    *p = if d >= 0xFF00_0000 { self.blend_opaque(d) } else { blend_pixel_linear(d, color, 255) };
                }
            }
        }
        for p in rem {
            let d = *p;
            *p = if d >= 0xFF00_0000 { self.blend_opaque(d) } else { blend_pixel_linear(d, color, 255) };
        }
    }
}

/// Axis-aligned pixel rectangle in logical coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    /// Construct a rectangle at `(x, y)` with size `(w, h)`.
    #[inline]
    pub const fn new(x: i32, y: i32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    /// Empty rectangle at origin.
    pub const EMPTY: Self = Self { x: 0, y: 0, w: 0, h: 0 };

    /// Right edge (`x + w`, saturating without `u32 -> i32` wrap).
    #[inline]
    pub const fn right(self) -> i32 {
        let w_i = if self.w > i32::MAX as u32 { i32::MAX } else { self.w as i32 };
        self.x.saturating_add(w_i)
    }

    /// Bottom edge (`y + h`, saturating without `u32 -> i32` wrap).
    #[inline]
    pub const fn bottom(self) -> i32 {
        let h_i = if self.h > i32::MAX as u32 { i32::MAX } else { self.h as i32 };
        self.y.saturating_add(h_i)
    }

    /// Whether the rectangle has zero area.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// Whether point `(px, py)` lies inside `[x, x+w) x [y, y+h)`.
    #[inline]
    pub const fn contains(self, px: i32, py: i32) -> bool {
        !self.is_empty() && px >= self.x && px < self.right() && py >= self.y && py < self.bottom()
    }

    /// Intersection of two rectangles (`EMPTY` if disjoint).
    #[inline]
    pub const fn intersect(self, other: Rect) -> Rect {
        if self.is_empty() || other.is_empty() {
            return Rect::EMPTY;
        }
        let x0 = if self.x > other.x { self.x } else { other.x };
        let y0 = if self.y > other.y { self.y } else { other.y };
        let r0 = self.right();
        let r1 = other.right();
        let x1 = if r0 < r1 { r0 } else { r1 };
        let b0 = self.bottom();
        let b1 = other.bottom();
        let y1 = if b0 < b1 { b0 } else { b1 };
        if x1 <= x0 || y1 <= y0 { Rect::EMPTY } else { Rect { x: x0, y: y0, w: (x1 - x0) as u32, h: (y1 - y0) as u32 } }
    }

    /// Bounding union of two rectangles.
    #[inline]
    pub const fn union(self, other: Rect) -> Rect {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = if self.x < other.x { self.x } else { other.x };
        let y0 = if self.y < other.y { self.y } else { other.y };
        let r0 = self.right();
        let r1 = other.right();
        let x1 = if r0 > r1 { r0 } else { r1 };
        let b0 = self.bottom();
        let b1 = other.bottom();
        let y1 = if b0 > b1 { b0 } else { b1 };
        Rect { x: x0, y: y0, w: (x1 - x0) as u32, h: (y1 - y0) as u32 }
    }

    /// Inset all four sides by `px` pixels (negative values expand).
    #[inline]
    pub const fn inset(self, px: i32) -> Rect {
        let double = px.saturating_mul(2);
        let nw = (self.w as i64) - (double as i64);
        let nh = (self.h as i64) - (double as i64);
        if nw <= 0 || nh <= 0 {
            Rect::EMPTY
        } else {
            Rect { x: self.x.saturating_add(px), y: self.y.saturating_add(px), w: nw as u32, h: nh as u32 }
        }
    }

    /// Scale a logical rectangle into physical device pixels at `scale_pct` (100 = 1x, 200 = 2x).
    #[inline]
    pub const fn scale_to_phys(self, scale_pct: u16) -> Rect {
        if scale_pct == 100 || self.is_empty() {
            return self;
        }
        let s = scale_pct as i64;
        let x0 = (self.x as i64 * s + if self.x >= 0 { 50 } else { -50 }) / 100;
        let y0 = (self.y as i64 * s + if self.y >= 0 { 50 } else { -50 }) / 100;
        let x1 = (self.right() as i64 * s + if self.right() >= 0 { 50 } else { -50 }) / 100;
        let y1 = (self.bottom() as i64 * s + if self.bottom() >= 0 { 50 } else { -50 }) / 100;
        if x1 <= x0 || y1 <= y0 { Rect::EMPTY } else { Rect { x: x0 as i32, y: y0 as i32, w: (x1 - x0) as u32, h: (y1 - y0) as u32 } }
    }
}

/// Display scale factor stored as integer percent (`100` = 1x, `150` = 1.5x, `200` = 2x).
/// Clamped to `50..=400` so coordinate scaling cannot overflow or divide by zero.
#[inline]
pub const fn clamp_scale_pct(scale_pct: u16) -> u16 {
    if scale_pct < 50 {
        50
    } else if scale_pct > 400 {
        400
    } else {
        scale_pct
    }
}

/// Borrowed BGRA8888 pixel canvas with an active physical clip rectangle and display scale.
///
/// `width`, `height`, `stride`, and `clip` are in physical device pixels. High-level drawing
/// operations accept logical coordinates and render at device resolution according to `scale_pct`.
/// At `scale_pct == 100` (default), logical and physical coordinates are identical.
pub struct Canvas<'a> {
    pub pixels: &'a mut [u32],
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub clip: Rect,
    /// Display scale in percent (`100` = 1x, `200` = 2x).
    pub scale_pct: u16,
}

impl<'a> Canvas<'a> {
    /// Wrap a BGRA8888 pixel slice at 1x scale (`scale_pct = 100`) with dimensions `(width, height)`
    /// and row `stride` (in pixels).
    pub fn new(pixels: &'a mut [u32], width: u32, height: u32, stride: u32) -> Self {
        Self::new_scaled(pixels, width, height, stride, 100)
    }

    /// Wrap a physical BGRA8888 pixel slice with explicit display scale (`100` = 1x, `200` = 2x).
    pub fn new_scaled(pixels: &'a mut [u32], width: u32, height: u32, stride: u32, scale_pct: u16) -> Self {
        let usable_h = if stride == 0 { 0 } else { height.min((pixels.len() / stride as usize) as u32) };
        let usable_w = width.min(stride);
        Self {
            pixels,
            width: usable_w,
            height: usable_h,
            stride,
            clip: Rect::new(0, 0, usable_w, usable_h),
            scale_pct: clamp_scale_pct(scale_pct),
        }
    }

    /// Scale multiplier as a float (`1.0` at 100%, `2.0` at 200%).
    #[inline]
    pub const fn scale_factor(&self) -> f32 {
        (self.scale_pct as f32) * 0.01
    }

    /// Convert a logical signed coordinate or offset to physical device pixels.
    #[inline]
    pub const fn to_phys_i32(&self, logical: i32) -> i32 {
        if self.scale_pct == 100 {
            return logical;
        }
        let s = self.scale_pct as i64;
        let v = logical as i64 * s;
        ((v + if v >= 0 { 50 } else { -50 }) / 100) as i32
    }

    /// Convert a logical unsigned dimension to physical device pixels.
    #[inline]
    pub const fn to_phys_u32(&self, logical: u32) -> u32 {
        if self.scale_pct == 100 {
            return logical;
        }
        ((logical as u64 * self.scale_pct as u64 + 50) / 100) as u32
    }

    /// Convert a logical font size (`u16`) to physical device pixels.
    #[inline]
    pub const fn to_phys_u16(&self, logical: u16) -> u16 {
        if self.scale_pct == 100 {
            return logical;
        }
        let v = (logical as u32 * self.scale_pct as u32 + 50) / 100;
        if v > u16::MAX as u32 { u16::MAX } else { v as u16 }
    }

    /// Convert a logical floating-point distance (radius, stroke width) to physical pixels.
    #[inline]
    pub fn to_phys_f32(&self, logical: f32) -> f32 {
        if self.scale_pct == 100 { logical } else { logical * self.scale_factor() }
    }

    /// Convert a logical rectangle to physical device pixels.
    #[inline]
    pub const fn to_phys_rect(&self, logical: Rect) -> Rect {
        logical.scale_to_phys(self.scale_pct)
    }

    /// Convert a physical signed coordinate back to logical pixels.
    #[inline]
    pub fn from_phys_i32(&self, phys: i32) -> i32 {
        if self.scale_pct == 100 {
            return phys;
        }
        round_f32((phys as f32) * 100.0 / (self.scale_pct as f32)) as i32
    }

    /// Logical width of this canvas in logical pixels.
    #[inline]
    pub const fn logical_width(&self) -> u32 {
        if self.scale_pct == 100 { self.width } else { ((self.width as u64 * 100) / self.scale_pct as u64) as u32 }
    }

    /// Logical height of this canvas in logical pixels.
    #[inline]
    pub const fn logical_height(&self) -> u32 {
        if self.scale_pct == 100 { self.height } else { ((self.height as u64 * 100) / self.scale_pct as u64) as u32 }
    }

    /// Full physical bounds rectangle of this canvas.
    #[inline]
    pub const fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    /// Full logical bounds rectangle of this canvas.
    #[inline]
    pub const fn logical_bounds(&self) -> Rect {
        Rect::new(0, 0, self.logical_width(), self.logical_height())
    }

    /// Borrow a sub-view of this canvas with the clip intersected by a logical `clip` rectangle.
    #[inline]
    pub fn with_clip(&mut self, clip: Rect) -> Canvas<'_> {
        let phys = self.to_phys_rect(clip);
        self.with_clip_phys(phys)
    }

    /// Borrow a sub-view of this canvas with the clip intersected by a physical `clip` rectangle.
    #[inline]
    pub fn with_clip_phys(&mut self, clip: Rect) -> Canvas<'_> {
        let next_clip = self.clip.intersect(clip).intersect(self.bounds());
        Canvas {
            pixels: self.pixels,
            width: self.width,
            height: self.height,
            stride: self.stride,
            clip: next_clip,
            scale_pct: self.scale_pct,
        }
    }

    /// Read a physical pixel at `(x, y)` if inside canvas bounds.
    #[inline]
    pub fn get_pixel(&self, x: i32, y: i32) -> Option<u32> {
        if x < 0 || y < 0 || (x as u32) >= self.width || (y as u32) >= self.height {
            return None;
        }
        let idx = (y as usize) * (self.stride as usize) + (x as usize);
        self.pixels.get(idx).copied()
    }

    /// Blend a single physical pixel at `(x, y)` with `color` and coverage `cov` (`0..=255`).
    #[inline]
    pub fn put_pixel_aa(&mut self, x: i32, y: i32, color: Color, cov: u8) {
        if cov == 0 || !self.clip.contains(x, y) {
            return;
        }
        let idx = (y as usize) * (self.stride as usize) + (x as usize);
        if let Some(dst) = self.pixels.get_mut(idx) {
            *dst = blend_pixel_linear(*dst, color, cov);
        }
    }

    /// Fill logical `rect` with an opaque color (ignoring alpha; use [`blend_rect`](Self::blend_rect) for alpha).
    pub fn fill_rect(&mut self, rect: Rect, color: Color) {
        let phys = self.to_phys_rect(rect);
        self.fill_rect_phys(phys, color);
    }

    /// Fill physical `rect` with an opaque color.
    pub fn fill_rect_phys(&mut self, rect: Rect, color: Color) {
        let r = rect.intersect(self.clip).intersect(self.bounds());
        if r.is_empty() {
            return;
        }
        let px = color.with_alpha(255).to_bgra_u32();
        let stride = self.stride as usize;
        let x0 = r.x as usize;
        let x1 = x0 + r.w as usize;
        for y in r.y..r.bottom() {
            let row = (y as usize) * stride;
            self.pixels[row + x0..row + x1].fill(px);
        }
    }

    /// Alpha-blend logical `rect` using linear-light sRGB compositing.
    pub fn blend_rect(&mut self, rect: Rect, color: Color) {
        let phys = self.to_phys_rect(rect);
        self.blend_rect_phys(phys, color);
    }

    /// Alpha-blend physical `rect` using linear-light sRGB compositing.
    pub fn blend_rect_phys(&mut self, rect: Rect, color: Color) {
        if color.a == 0 {
            return;
        }
        if color.a == 255 {
            self.fill_rect_phys(rect, color);
            return;
        }
        let r = rect.intersect(self.clip).intersect(self.bounds());
        if r.is_empty() {
            return;
        }
        let stride = self.stride as usize;
        let x0 = r.x as usize;
        let x1 = x0 + r.w as usize;
        let area = (r.w as usize).saturating_mul(r.h as usize);
        if area >= 64 {
            let lut = BlendLut::new(color);
            for y in r.y..r.bottom() {
                let row = (y as usize) * stride;
                lut.blend_span(&mut self.pixels[row + x0..row + x1], color);
            }
        } else {
            for y in r.y..r.bottom() {
                let row = (y as usize) * stride;
                for p in &mut self.pixels[row + x0..row + x1] {
                    *p = blend_pixel_linear(*p, color, 255);
                }
            }
        }
    }

    /// Blit another [`Canvas`] onto `self` at physical `(dst_x, dst_y)`, respecting clip and source alpha.
    pub fn blit_canvas(&mut self, src: &Canvas<'_>, dst_x: i32, dst_y: i32) {
        self.blit_bgra(src.pixels, src.width, src.height, src.stride, dst_x, dst_y);
    }

    /// Blit a raw `BGRA8888` pixel buffer onto `self` at physical `(dst_x, dst_y)`.
    ///
    /// Fully opaque pixels (`a == 255`) copy directly; semi-transparent pixels blend in
    /// linear light; fully transparent pixels (`a == 0`) are skipped.
    pub fn blit_bgra(&mut self, src: &[u32], src_w: u32, src_h: u32, src_stride: u32, dst_x: i32, dst_y: i32) {
        if src_w == 0 || src_h == 0 || src_stride == 0 {
            return;
        }
        let dst_rect = Rect::new(dst_x, dst_y, src_w, src_h).intersect(self.clip).intersect(self.bounds());
        if dst_rect.is_empty() {
            return;
        }
        let sx0 = (dst_rect.x - dst_x) as usize;
        let sy0 = (dst_rect.y - dst_y) as usize;
        let copy_w = dst_rect.w as usize;
        let copy_h = dst_rect.h as usize;
        let d_stride = self.stride as usize;
        let s_stride = src_stride as usize;

        for row in 0..copy_h {
            let sy = sy0 + row;
            let dy = (dst_rect.y as usize) + row;
            let s_off = sy * s_stride + sx0;
            let d_off = dy * d_stride + (dst_rect.x as usize);
            if s_off + copy_w > src.len() || d_off + copy_w > self.pixels.len() {
                break;
            }
            let s_row = &src[s_off..s_off + copy_w];
            let d_row = &mut self.pixels[d_off..d_off + copy_w];
            blend_row(d_row, s_row);
        }
    }
}
