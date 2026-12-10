//! Production TrueType outline rasterizer (`ttf-parser`), bounded LRU glyph atlas,
//! horizontal kerning, and gamma-correct (`2.2`) text rendering over bundled OFL fonts.

use alloc::vec;
use alloc::vec::Vec;
use ttf_parser::{Face, GlyphId, OutlineBuilder};

use crate::gamma::{Canvas, blend_pixel_linear};
use crate::math::{ceil_f32, floor_f32, round_f32, sqrt_f32};
use crate::tokens::Color;

/// Bundled humanist sans-serif font (`NotoSans-Regular.ttf`, SIL OFL 1.1).
static NOTO_SANS_TTF: &[u8] = include_bytes!("../fonts/NotoSans-Regular.ttf");

/// Bundled monospace font (`NotoSansMono-Regular.ttf`, SIL OFL 1.1).
static NOTO_MONO_TTF: &[u8] = include_bytes!("../fonts/NotoSansMono-Regular.ttf");

/// Maximum cached glyphs retained in a [`GlyphAtlas`] (strictly bounded memory).
pub const MAX_CACHED_GLYPHS: usize = 512;

/// Font family selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FontFamily {
    Sans,
    Mono,
}

/// Typographic weight hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Weight {
    Light,
    Regular,
    Medium,
    SemiBold,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GlyphKey {
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    glyph_id: u16,
}

/// Rasterized alpha-mask glyph stored in [`GlyphAtlas`].
#[derive(Clone, Debug)]
pub struct CachedGlyph {
    pub width: u16,
    pub height: u16,
    /// Horizontal bearing from pen x to bitmap left edge (pixels).
    pub offset_x: i16,
    /// Vertical offset from baseline to bitmap top edge (pixels, typically negative).
    pub offset_y: i16,
    /// Horizontal advance in pixels.
    pub advance: i16,
    /// Row-major `width * height` coverage alpha (`0..=255`).
    pub alpha: Vec<u8>,
}

struct AtlasEntry {
    key: GlyphKey,
    glyph: CachedGlyph,
    last_used: u64,
}

/// Bounded LRU cache of rasterized TrueType glyphs.
pub struct GlyphAtlas {
    entries: Vec<AtlasEntry>,
    tick: u64,
    capacity: usize,
}

impl Default for GlyphAtlas {
    fn default() -> Self {
        Self::new()
    }
}

impl GlyphAtlas {
    /// Create a glyph atlas with the default capacity ([`MAX_CACHED_GLYPHS`]).
    pub fn new() -> Self {
        Self::with_capacity(MAX_CACHED_GLYPHS)
    }

    /// Create a glyph atlas bounded to at most `capacity` cached glyphs (clamped to `1..=MAX_CACHED_GLYPHS`).
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_CACHED_GLYPHS);
        Self { entries: Vec::with_capacity(cap.min(64)), tick: 0, capacity: cap }
    }

    /// Number of currently cached glyphs.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Clear all cached glyphs.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.tick = 0;
    }

    /// Fetch or rasterize `glyph_id` for `(family, size_px, weight)`.
    pub fn get_or_rasterize(
        &mut self,
        face: &Face<'_>,
        family: FontFamily,
        size_px: u16,
        weight: Weight,
        glyph_id: GlyphId,
    ) -> &CachedGlyph {
        self.tick = self.tick.wrapping_add(1);
        let now = self.tick;
        let key = GlyphKey { family, size_px, weight, glyph_id: glyph_id.0 };

        if let Some(idx) = self.entries.iter().position(|e| e.key == key) {
            self.entries[idx].last_used = now;
            return &self.entries[idx].glyph;
        }

        let glyph = rasterize_glyph(face, glyph_id, size_px, weight);
        if self.entries.len() >= self.capacity
            && let Some((evict_idx, _)) = self.entries.iter().enumerate().min_by_key(|(_, e)| e.last_used)
        {
            self.entries[evict_idx] = AtlasEntry { key, glyph, last_used: now };
            return &self.entries[evict_idx].glyph;
        }
        self.entries.push(AtlasEntry { key, glyph, last_used: now });
        let idx = self.entries.len() - 1;
        &self.entries[idx].glyph
    }
}

/// Parse the bundled TrueType [`Face`] for `family`.
#[inline]
pub fn bundled_face(family: FontFamily) -> Option<Face<'static>> {
    let bytes = match family {
        FontFamily::Sans => NOTO_SANS_TTF,
        FontFamily::Mono => NOTO_MONO_TTF,
    };
    Face::parse(bytes, 0).ok()
}

/// Font vertical metrics in pixels: `(ascent, descent_positive, line_height)`.
pub fn font_metrics_px(face: &Face<'_>, size_px: u16) -> (i32, i32, u32) {
    let upem = (face.units_per_em() as f32).max(1.0);
    let scale = (size_px as f32) / upem;
    let asc = ceil_f32((face.ascender() as f32) * scale).max(1.0) as i32;
    let desc = ceil_f32((-(face.descender() as f32)) * scale).max(0.0) as i32;
    let line_h = ((asc + desc) as u32).max(size_px as u32);
    (asc, desc, line_h)
}

/// Horizontal kerning pair adjustment in font units from the `kern` table.
pub fn kerning_units(face: &Face<'_>, left: GlyphId, right: GlyphId) -> i16 {
    let Some(kern) = face.tables().kern else {
        return 0;
    };
    for sub in kern.subtables {
        if sub.horizontal
            && !sub.has_cross_stream
            && !sub.variable
            && let Some(v) = sub.glyphs_kerning(left, right)
        {
            return v;
        }
    }
    0
}

#[inline]
fn weight_extra_advance(weight: Weight, size_px: u16) -> f32 {
    match weight {
        Weight::Light | Weight::Regular => 0.0,
        Weight::Medium => {
            if size_px >= 12 {
                0.25
            } else {
                0.15
            }
        }
        Weight::SemiBold => {
            if size_px >= 12 {
                0.50
            } else {
                0.30
            }
        }
    }
}

/// Measure rendered `(width_px, height_px)` of single-line `text` in `(family, size_px, weight)`.
pub fn measure_text(family: FontFamily, size_px: u16, weight: Weight, text: &str) -> (u32, u32) {
    if size_px == 0 {
        return (0, 0);
    }
    let Some(face) = bundled_face(family) else {
        return ((text.chars().count() as u32) * (size_px as u32 / 2), size_px as u32);
    };
    let upem = (face.units_per_em() as f32).max(1.0);
    let scale = (size_px as f32) / upem;
    let (_, _, line_h) = font_metrics_px(&face, size_px);
    if text.is_empty() {
        return (0, line_h);
    }
    let extra = weight_extra_advance(weight, size_px);
    let mut pen_x = 0.0f32;
    let mut prev: Option<GlyphId> = None;
    for ch in text.chars() {
        let gid = face.glyph_index(ch).or_else(|| face.glyph_index('?')).unwrap_or(GlyphId(0));
        if let Some(p) = prev {
            let k = kerning_units(&face, p, gid);
            if k != 0 {
                pen_x += (k as f32) * scale;
            }
        }
        let adv = face.glyph_hor_advance(gid).unwrap_or(face.units_per_em() / 2);
        pen_x += (adv as f32) * scale + extra;
        prev = Some(gid);
    }
    (ceil_f32(pen_x.max(0.0)) as u32, line_h)
}

/// Draw single-line `text` with top-left at `(x, y)` using gamma-2.2 linear glyph compositing.
/// Returns the final pen `x` coordinate.
#[allow(clippy::too_many_arguments)]
pub fn draw_text(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    x: i32,
    y: i32,
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    color: Color,
    text: &str,
) -> i32 {
    if text.is_empty() || size_px == 0 || color.a == 0 {
        return x;
    }
    let Some(face) = bundled_face(family) else {
        return x;
    };
    let upem = (face.units_per_em() as f32).max(1.0);
    let scale = (size_px as f32) / upem;
    let (ascent, _, _) = font_metrics_px(&face, size_px);
    let baseline_y = y + ascent;
    let extra = weight_extra_advance(weight, size_px);

    let mut pen_x = x as f32;
    let mut prev: Option<GlyphId> = None;
    let stride = canvas.stride as usize;
    let clip = canvas.clip;

    for ch in text.chars() {
        let gid = face.glyph_index(ch).or_else(|| face.glyph_index('?')).unwrap_or(GlyphId(0));
        if let Some(p) = prev {
            let k = kerning_units(&face, p, gid);
            if k != 0 {
                pen_x += (k as f32) * scale;
            }
        }

        let glyph = atlas.get_or_rasterize(&face, family, size_px, weight, gid);
        let gx0 = round_f32(pen_x) as i32 + (glyph.offset_x as i32);
        let gy0 = baseline_y + (glyph.offset_y as i32);
        let gw = glyph.width as i32;
        let gh = glyph.height as i32;

        if gw > 0 && gh > 0 {
            let sx0 = (clip.x - gx0).max(0);
            let sy0 = (clip.y - gy0).max(0);
            let sx1 = (clip.right() - gx0).min(gw);
            let sy1 = (clip.bottom() - gy0).min(gh);
            if sx0 < sx1 && sy0 < sy1 {
                let gw_u = glyph.width as usize;
                for gy in sy0..sy1 {
                    let dst_y = (gy0 + gy) as usize;
                    let dst_row = dst_y * stride;
                    let src_row = (gy as usize) * gw_u;
                    for gx in sx0..sx1 {
                        let cov = glyph.alpha[src_row + gx as usize];
                        if cov != 0 {
                            let dst_x = (gx0 + gx) as usize;
                            let dst = &mut canvas.pixels[dst_row + dst_x];
                            *dst = blend_pixel_linear(*dst, color, cov);
                        }
                    }
                }
            }
        }

        let adv = face.glyph_hor_advance(gid).unwrap_or(face.units_per_em() / 2);
        pen_x += (adv as f32) * scale + extra;
        prev = Some(gid);
    }
    round_f32(pen_x) as i32
}

/// Draw single-line text clipped cleanly with an ellipsis (`...`) if wider than `max_width`.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_truncated(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    x: i32,
    y: i32,
    max_width: u32,
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    color: Color,
    text: &str,
) -> i32 {
    let (tw, _) = measure_text(family, size_px, weight, text);
    if tw <= max_width {
        return draw_text(canvas, atlas, x, y, family, size_px, weight, color, text);
    }
    let (ell_w, _) = measure_text(family, size_px, weight, "...");
    if ell_w >= max_width {
        return x;
    }
    let budget = max_width - ell_w;
    let mut end_byte = 0;
    for (idx, ch) in text.char_indices() {
        let next_end = idx + ch.len_utf8();
        let (w, _) = measure_text(family, size_px, weight, &text[..next_end]);
        if w > budget {
            break;
        }
        end_byte = next_end;
    }
    let nx = draw_text(canvas, atlas, x, y, family, size_px, weight, color, &text[..end_byte]);
    draw_text(canvas, atlas, nx, y, family, size_px, weight, color, "...")
}

/// Flattens TrueType contours (quadratic & cubic Béziers) into directed line segments
/// in pixel space (origin at baseline pen, `y` pointing down).
struct OutlineCollector {
    scale: f32,
    segments: Vec<(f32, f32, f32, f32)>,
    start_x: f32,
    start_y: f32,
    cur_x: f32,
    cur_y: f32,
    has_cur: bool,
    min_x: f32,
    min_y: f32,
    max_x: f32,
    max_y: f32,
}

impl OutlineCollector {
    fn new(scale: f32) -> Self {
        Self {
            scale,
            segments: Vec::with_capacity(64),
            start_x: 0.0,
            start_y: 0.0,
            cur_x: 0.0,
            cur_y: 0.0,
            has_cur: false,
            min_x: f32::INFINITY,
            min_y: f32::INFINITY,
            max_x: f32::NEG_INFINITY,
            max_y: f32::NEG_INFINITY,
        }
    }

    #[inline]
    fn push_seg(&mut self, x0: f32, y0: f32, x1: f32, y1: f32) {
        self.min_x = self.min_x.min(x0).min(x1);
        self.min_y = self.min_y.min(y0).min(y1);
        self.max_x = self.max_x.max(x0).max(x1);
        self.max_y = self.max_y.max(y0).max(y1);
        if (y1 - y0).abs() > 1e-6 {
            self.segments.push((x0, y0, x1, y1));
        }
    }
}

impl OutlineBuilder for OutlineCollector {
    fn move_to(&mut self, x: f32, y: f32) {
        let px = x * self.scale;
        let py = -y * self.scale;
        self.start_x = px;
        self.start_y = py;
        self.cur_x = px;
        self.cur_y = py;
        self.has_cur = true;
    }

    fn line_to(&mut self, x: f32, y: f32) {
        let px = x * self.scale;
        let py = -y * self.scale;
        if self.has_cur {
            self.push_seg(self.cur_x, self.cur_y, px, py);
        }
        self.cur_x = px;
        self.cur_y = py;
    }

    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        let x0 = self.cur_x;
        let y0 = self.cur_y;
        let cx = x1 * self.scale;
        let cy = -y1 * self.scale;
        let x2 = x * self.scale;
        let y2 = -y * self.scale;

        let err = ((x0 + x2 - 2.0 * cx).abs() + (y0 + y2 - 2.0 * cy).abs()) * 0.25;
        let steps = (ceil_f32(sqrt_f32((err / 0.12).max(0.0))) as usize).clamp(1, 28);
        let inv = 1.0 / (steps as f32);
        let mut px = x0;
        let mut py = y0;
        for s in 1..=steps {
            let t = (s as f32) * inv;
            let u = 1.0 - t;
            let nx = u * u * x0 + 2.0 * u * t * cx + t * t * x2;
            let ny = u * u * y0 + 2.0 * u * t * cy + t * t * y2;
            self.push_seg(px, py, nx, ny);
            px = nx;
            py = ny;
        }
        self.cur_x = x2;
        self.cur_y = y2;
    }

    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        let x0 = self.cur_x;
        let y0 = self.cur_y;
        let c1x = x1 * self.scale;
        let c1y = -y1 * self.scale;
        let c2x = x2 * self.scale;
        let c2y = -y2 * self.scale;
        let x3 = x * self.scale;
        let y3 = -y * self.scale;

        let d1 = (x0 - 2.0 * c1x + c2x).abs() + (y0 - 2.0 * c1y + c2y).abs();
        let d2 = (c1x - 2.0 * c2x + x3).abs() + (c1y - 2.0 * c2y + y3).abs();
        let err = d1.max(d2) * 0.3;
        let steps = (ceil_f32(sqrt_f32((err / 0.12).max(0.0))) as usize).clamp(2, 32);
        let inv = 1.0 / (steps as f32);
        let mut px = x0;
        let mut py = y0;
        for s in 1..=steps {
            let t = (s as f32) * inv;
            let u = 1.0 - t;
            let nx = u * u * u * x0 + 3.0 * u * u * t * c1x + 3.0 * u * t * t * c2x + t * t * t * x3;
            let ny = u * u * u * y0 + 3.0 * u * u * t * c1y + 3.0 * u * t * t * c2y + t * t * t * y3;
            self.push_seg(px, py, nx, ny);
            px = nx;
            py = ny;
        }
        self.cur_x = x3;
        self.cur_y = y3;
    }

    fn close(&mut self) {
        if self.has_cur {
            self.push_seg(self.cur_x, self.cur_y, self.start_x, self.start_y);
            self.cur_x = self.start_x;
            self.cur_y = self.start_y;
        }
    }
}

/// Accumulate exact analytical pixel coverage of directed segment `(x0, y0) -> (x1, y1)`
/// into row-major prefix-sum buffer `buf` of stride `w + 1` and height `h`.
fn accumulate_segment(buf: &mut [f32], w: usize, h: usize, x0: f32, y0: f32, x1: f32, y1: f32) {
    let dir = if y1 > y0 { 1.0f32 } else { -1.0f32 };
    let (mut sx0, mut sy0, sx1, mut sy1) = if y1 > y0 { (x0, y0, x1, y1) } else { (x1, y1, x0, y0) };

    if sy1 <= 0.0 || sy0 >= (h as f32) {
        return;
    }
    let dy_total = sy1 - sy0;
    if dy_total <= 1e-6 {
        return;
    }
    let dx_per_dy = (sx1 - sx0) / dy_total;

    // Clip to vertical canvas range [0, h]
    if sy0 < 0.0 {
        sx0 += -sy0 * dx_per_dy;
        sy0 = 0.0;
    }
    if sy1 > (h as f32) {
        sy1 = h as f32;
    }

    let row_start = (floor_f32(sy0) as i32).clamp(0, (h as i32) - 1) as usize;
    let row_end = (ceil_f32(sy1) as i32 - 1).clamp(0, (h as i32) - 1) as usize;
    let stride = w + 1;

    for iy in row_start..=row_end {
        let ry0 = sy0.max(iy as f32);
        let ry1 = sy1.min((iy + 1) as f32);
        if ry1 <= ry0 {
            continue;
        }
        let rx0 = sx0 + (ry0 - sy0) * dx_per_dy;
        let rx1 = sx0 + (ry1 - sy0) * dx_per_dy;
        let row_off = iy * stride;

        // Walk pixel columns crossed by [rx0, rx1] within this single scanline row.
        let (lx0, ly0, lx1, ly1) = if rx0 <= rx1 { (rx0, ry0, rx1, ry1) } else { (rx1, ry1, rx0, ry0) };
        let r_dx = lx1 - lx0;
        let r_dy = ly1 - ly0; // may be negative if rx0 > rx1

        if r_dx < 1e-5 {
            // Nearly vertical sub-segment within one column.
            let cdy = dir * (ry1 - ry0);
            let mx_world = 0.5 * (rx0 + rx1);
            if mx_world <= 0.0 {
                buf[row_off] += cdy;
            } else if mx_world < (w as f32) {
                let ix = floor_f32(mx_world) as usize;
                let frac = (mx_world - ix as f32).clamp(0.0, 1.0);
                buf[row_off + ix] += (1.0 - frac) * cdy;
                buf[row_off + ix + 1] += frac * cdy;
            }
            continue;
        }

        let dy_per_dx = r_dy / r_dx;
        let c_start = floor_f32(lx0) as i32;
        let c_end = (ceil_f32(lx1) as i32 - 1).max(c_start);
        for ix_i in c_start..=c_end {
            let cx0 = lx0.max(ix_i as f32);
            let cx1 = lx1.min((ix_i + 1) as f32);
            if cx1 <= cx0 {
                continue;
            }
            let cy0 = ly0 + (cx0 - lx0) * dy_per_dx;
            let cy1 = ly0 + (cx1 - lx0) * dy_per_dx;
            let seg_h = (cy1 - cy0).abs();
            let cdy = dir * seg_h;

            if ix_i < 0 {
                buf[row_off] += cdy;
            } else if (ix_i as usize) < w {
                let ix = ix_i as usize;
                let frac = (0.5 * (cx0 + cx1) - ix as f32).clamp(0.0, 1.0);
                buf[row_off + ix] += (1.0 - frac) * cdy;
                buf[row_off + ix + 1] += frac * cdy;
            }
        }
    }
}

/// Rasterize a single glyph from `face` at `size_px` and `weight` into a tight [`CachedGlyph`].
fn rasterize_glyph(face: &Face<'_>, glyph_id: GlyphId, size_px: u16, weight: Weight) -> CachedGlyph {
    let upem = (face.units_per_em() as f32).max(1.0);
    let scale = (size_px as f32) / upem;
    let adv_px = round_f32((face.glyph_hor_advance(glyph_id).unwrap_or(face.units_per_em() / 2) as f32) * scale) as i16;

    let mut collector = OutlineCollector::new(scale);
    if face.outline_glyph(glyph_id, &mut collector).is_none() || collector.segments.is_empty() {
        return CachedGlyph { width: 0, height: 0, offset_x: 0, offset_y: 0, advance: adv_px, alpha: Vec::new() };
    }

    let extra_w = match weight {
        Weight::Medium | Weight::SemiBold => 1i32,
        Weight::Light | Weight::Regular => 0i32,
    };

    let min_x = floor_f32(collector.min_x) as i32;
    let min_y = floor_f32(collector.min_y) as i32;
    let max_x = ceil_f32(collector.max_x) as i32 + extra_w;
    let max_y = ceil_f32(collector.max_y) as i32;

    let w = (max_x - min_x).clamp(0, 256) as usize;
    let h = (max_y - min_y).clamp(0, 256) as usize;
    if w == 0 || h == 0 {
        return CachedGlyph { width: 0, height: 0, offset_x: 0, offset_y: 0, advance: adv_px, alpha: Vec::new() };
    }

    let mut buf = vec![0.0f32; (w + 1) * h];
    let ox = min_x as f32;
    let oy = min_y as f32;
    for &(x0, y0, x1, y1) in &collector.segments {
        accumulate_segment(&mut buf, w, h, x0 - ox, y0 - oy, x1 - ox, y1 - oy);
    }

    let mut alpha = vec![0u8; w * h];
    let stride = w + 1;
    for y in 0..h {
        let mut acc = 0.0f32;
        let b_row = y * stride;
        let a_row = y * w;
        for x in 0..w {
            acc += buf[b_row + x];
            let cov = acc.abs().min(1.0);
            alpha[a_row + x] = (cov * 255.0 + 0.5) as u8;
        }
    }

    // Optical weight synthesis: Light thins strokes slightly; Medium/SemiBold apply
    // crisp subpixel horizontal stem dilation without blurring verticals.
    match weight {
        Weight::Light => {
            for a in &mut alpha {
                if *a > 0 && *a < 255 {
                    let v = (*a as u32) * (*a as u32) / 255;
                    *a = ((*a as u32 * 3 + v * 2) / 5) as u8;
                }
            }
        }
        Weight::Regular => {}
        Weight::Medium => {
            for y in 0..h {
                let row = y * w;
                for x in (1..w).rev() {
                    let cur = alpha[row + x] as u32;
                    let prev = alpha[row + x - 1] as u32;
                    alpha[row + x] = (cur + (prev * 72) / 255).min(255) as u8;
                }
            }
        }
        Weight::SemiBold => {
            for y in 0..h {
                let row = y * w;
                for x in (1..w).rev() {
                    let cur = alpha[row + x] as u32;
                    let prev = alpha[row + x - 1] as u32;
                    alpha[row + x] = (cur + (prev * 140) / 255).min(255) as u8;
                }
            }
        }
    }

    CachedGlyph { width: w as u16, height: h as u16, offset_x: min_x as i16, offset_y: min_y as i16, advance: adv_px, alpha }
}
