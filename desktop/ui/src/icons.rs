//! Pre-rasterized monochrome SVG UI icons ([`SvgIcon`]) and full-color Silica Glass
//! squircle application icons ([`AppIcon`]).

use crate::draw::{draw_line_aa, fill_circle, fill_rounded_rect, sd_rounded_box, stroke_circle, stroke_rounded_rect};
use crate::gamma::{Canvas, LIN_TO_SRGB, Rect, SRGB_TO_LIN, blend_pixel_linear};
pub use crate::icons_data::{ICON_SIZES, SvgIcon, icon_mask};
use crate::math::round_f32;
use crate::tokens::Color;

/// Draw a pre-rasterized monochrome [`SvgIcon`] centered in logical `rect` with `color`,
/// automatically choosing the crisp physical alpha mask matching `canvas.scale_pct`.
pub fn draw_svg_icon(canvas: &mut Canvas<'_>, icon: SvgIcon, rect: Rect, color: Color) {
    if rect.is_empty() || color.a == 0 {
        return;
    }
    let phys = canvas.to_phys_rect(rect);
    let target = phys.w.min(phys.h);
    if target == 0 {
        return;
    }
    let (mask_sz, mask) = icon_mask(icon, target.min(u16::MAX as u32) as u16);
    let msz = mask_sz as usize;
    if mask.len() < msz * msz {
        return;
    }

    let stride = canvas.stride as usize;
    let clip = canvas.clip.intersect(canvas.bounds());
    if clip.is_empty() {
        return;
    }

    // Center square icon inside `phys`.
    let draw_sz = target as i32;
    let dst_x0 = phys.x + ((phys.w as i32 - draw_sz) / 2);
    let dst_y0 = phys.y + ((phys.h as i32 - draw_sz) / 2);
    let icon_rect = Rect::new(dst_x0, dst_y0, draw_sz as u32, draw_sz as u32).intersect(clip);
    if icon_rect.is_empty() {
        return;
    }

    if draw_sz as usize == msz {
        // 1:1 exact blit with zero resampling blur.
        for y in icon_rect.y..icon_rect.bottom() {
            let sy = (y - dst_y0) as usize;
            let s_row = sy * msz;
            let d_row = (y as usize) * stride;
            for x in icon_rect.x..icon_rect.right() {
                let cov = mask[s_row + (x - dst_x0) as usize];
                if cov != 0 {
                    let dst = &mut canvas.pixels[d_row + x as usize];
                    *dst = blend_pixel_linear(*dst, color, cov);
                }
            }
        }
    } else {
        // Bilinear alpha resample from nearest pre-rasterized mask size.
        let scale = (msz as f32) / (draw_sz as f32);
        let max_s = (msz - 1) as f32;
        for y in icon_rect.y..icon_rect.bottom() {
            let fy = (((y - dst_y0) as f32 + 0.5) * scale - 0.5).clamp(0.0, max_s);
            let y0 = fy as usize;
            let y1 = (y0 + 1).min(msz - 1);
            let wy = fy - (y0 as f32);
            let d_row = (y as usize) * stride;
            for x in icon_rect.x..icon_rect.right() {
                let fx = (((x - dst_x0) as f32 + 0.5) * scale - 0.5).clamp(0.0, max_s);
                let x0 = fx as usize;
                let x1 = (x0 + 1).min(msz - 1);
                let wx = fx - (x0 as f32);

                let a00 = mask[y0 * msz + x0] as f32;
                let a10 = mask[y0 * msz + x1] as f32;
                let a01 = mask[y1 * msz + x0] as f32;
                let a11 = mask[y1 * msz + x1] as f32;
                let top = a00 + (a10 - a00) * wx;
                let bot = a01 + (a11 - a01) * wx;
                let cov = round_f32(top + (bot - top) * wy).clamp(0.0, 255.0) as u8;
                if cov != 0 {
                    let dst = &mut canvas.pixels[d_row + x as usize];
                    *dst = blend_pixel_linear(*dst, color, cov);
                }
            }
        }
    }
}

/// Full-color Silica Glass squircle application icons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AppIcon {
    Terminal,
    Files,
    Settings,
    Text,
    Browser,
    Generic,
}

impl AppIcon {
    pub const ALL: [Self; 6] = [Self::Terminal, Self::Files, Self::Settings, Self::Text, Self::Browser, Self::Generic];

    /// Map a canonical app ID to its built-in squircle artwork (third-party apps without a
    /// bundled PNG icon fall back to [`AppIcon::Generic`]).
    pub fn from_app_id(id: &str) -> Self {
        match id {
            "terminal" => Self::Terminal,
            "files" => Self::Files,
            "settings" => Self::Settings,
            "text" => Self::Text,
            "browser" | "servo" => Self::Browser,
            _ => Self::Generic,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Terminal => "Terminal",
            Self::Files => "Files",
            Self::Settings => "Settings",
            Self::Text => "Text",
            Self::Browser => "Browser",
            Self::Generic => "App",
        }
    }
}

/// Linearly interpolate two colors in linear-light sRGB space.
#[inline]
fn lerp_color_linear(a: Color, b: Color, t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    let it = 1.0 - t;
    let lr = SRGB_TO_LIN[a.r as usize] as f32 * it + SRGB_TO_LIN[b.r as usize] as f32 * t;
    let lg = SRGB_TO_LIN[a.g as usize] as f32 * it + SRGB_TO_LIN[b.g as usize] as f32 * t;
    let lb = SRGB_TO_LIN[a.b as usize] as f32 * it + SRGB_TO_LIN[b.b as usize] as f32 * t;
    let la = a.a as f32 * it + b.a as f32 * t;
    Color::rgba(
        LIN_TO_SRGB[(lr + 0.5).clamp(0.0, 4095.0) as usize],
        LIN_TO_SRGB[(lg + 0.5).clamp(0.0, 4095.0) as usize],
        LIN_TO_SRGB[(lb + 0.5).clamp(0.0, 4095.0) as usize],
        (la + 0.5).clamp(0.0, 255.0) as u8,
    )
}

/// Fill a Silica Glass squircle base with vertical linear gradient, subtle top specular wash,
/// and crisp inner rim at logical `rect`.
fn draw_squircle_base(canvas: &mut Canvas<'_>, rect: Rect, top: Color, bot: Color, rim: Color) {
    let phys = canvas.to_phys_rect(rect);
    let clipped = phys.intersect(canvas.clip).intersect(canvas.bounds());
    if clipped.is_empty() {
        return;
    }
    let hx = (phys.w as f32) * 0.5;
    let hy = (phys.h as f32) * 0.5;
    let r = (phys.w.min(phys.h) as f32) * 0.24;
    let cx = (phys.x as f32) + hx;
    let cy = (phys.y as f32) + hy;
    let inv_h = 1.0 / (phys.h as f32).max(1.0);
    let stride = canvas.stride as usize;

    for y in clipped.y..clipped.bottom() {
        let py = (y as f32) + 0.5;
        let t = ((y - phys.y) as f32) * inv_h;
        let mut row_col = lerp_color_linear(top, bot, t);
        // Subtle luminous sheen across the upper 35% of the icon tile.
        if t < 0.35 {
            let sheen = ((1.0 - t / 0.35) * 28.0) as u8;
            row_col = Color::composite_over(Color::rgba(255, 255, 255, sheen), row_col);
        }
        let row = (y as usize) * stride;
        for x in clipped.x..clipped.right() {
            let px = (x as f32) + 0.5;
            let d = sd_rounded_box(px, py, cx, cy, hx, hy, r);
            let cov = ((0.5 - d).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
            if cov != 0 {
                let dst = &mut canvas.pixels[row + x as usize];
                *dst = blend_pixel_linear(*dst, row_col, cov);
            }
        }
    }

    // Crisp 1 logical px inner specular border.
    let rad_logical = (rect.w.min(rect.h) as f32) * 0.24;
    stroke_rounded_rect(canvas, rect, rad_logical, 1.0, rim);
}

/// Draw a full-color Silica Glass squircle application icon centered in logical `rect`.
pub fn draw_app_icon(canvas: &mut Canvas<'_>, icon: AppIcon, rect: Rect) {
    if rect.is_empty() {
        return;
    }
    let side = rect.w.min(rect.h);
    let sq = Rect::new(rect.x + ((rect.w - side) / 2) as i32, rect.y + ((rect.h - side) / 2) as i32, side, side);
    let s = side as f32;
    let x = sq.x as f32;
    let y = sq.y as f32;

    match icon {
        AppIcon::Terminal => {
            draw_squircle_base(canvas, sq, Color::rgb(0x28, 0x33, 0x3F), Color::rgb(0x12, 0x17, 0x1F), Color::rgba(255, 255, 255, 42));
            let sw = (s * 0.085).max(1.5);
            // Crisp `>` chevron in luminous Silica teal + `_` cursor bar in crisp white.
            let accent = Color::rgb(0x64, 0xD2, 0xF0);
            draw_line_aa(canvas, x + s * 0.25, y + s * 0.34, x + s * 0.44, y + s * 0.50, sw, accent);
            draw_line_aa(canvas, x + s * 0.44, y + s * 0.50, x + s * 0.25, y + s * 0.66, sw, accent);
            draw_line_aa(canvas, x + s * 0.52, y + s * 0.66, x + s * 0.75, y + s * 0.66, sw, Color::rgb(0xEB, 0xF4, 0xFA));
        }
        AppIcon::Files => {
            draw_squircle_base(canvas, sq, Color::rgb(0x4E, 0xA6, 0xD8), Color::rgb(0x24, 0x62, 0x8F), Color::rgba(255, 255, 255, 68));
            // Layered ceramic-frosted folder back tab + front flap.
            let tab = Rect::new(sq.x + (s * 0.18) as i32, sq.y + (s * 0.25) as i32, (s * 0.30).max(4.0) as u32, (s * 0.18).max(3.0) as u32);
            fill_rounded_rect(canvas, tab, (s * 0.06).max(2.0), Color::rgba(235, 246, 255, 190));
            let body =
                Rect::new(sq.x + (s * 0.18) as i32, sq.y + (s * 0.34) as i32, (s * 0.64).max(8.0) as u32, (s * 0.42).max(6.0) as u32);
            fill_rounded_rect(canvas, body, (s * 0.08).max(2.0), Color::rgba(248, 252, 255, 238));
            let stripe = Rect::new(body.x + (s * 0.08) as i32, body.y + (s * 0.08) as i32, body.w.saturating_sub((s * 0.16) as u32), 2);
            fill_rounded_rect(canvas, stripe, 1.0, Color::rgba(44, 114, 152, 70));
        }
        AppIcon::Settings => {
            draw_squircle_base(canvas, sq, Color::rgb(0x76, 0x84, 0x94), Color::rgb(0x44, 0x4E, 0x5A), Color::rgba(255, 255, 255, 58));
            let sw = (s * 0.065).max(1.5);
            let track = Color::rgba(255, 255, 255, 150);
            let knob = Color::rgb(0xFA, 0xFC, 0xFE);
            let kr = (s * 0.085).max(2.0);
            for &(ry, kx) in &[(0.31f32, 0.37f32), (0.50f32, 0.63f32), (0.69f32, 0.42f32)] {
                draw_line_aa(canvas, x + s * 0.22, y + s * ry, x + s * 0.78, y + s * ry, sw, track);
                fill_circle(canvas, x + s * kx, y + s * ry, kr, knob);
            }
        }
        AppIcon::Text => {
            draw_squircle_base(canvas, sq, Color::rgb(0xFA, 0xF8, 0xF4), Color::rgb(0xE2, 0xDD, 0xD4), Color::rgba(28, 32, 36, 42));
            // Top accent band + crisp ruled lines.
            let bar = Rect::new(sq.x + (s * 0.20) as i32, sq.y + (s * 0.24) as i32, (s * 0.60).max(6.0) as u32, (s * 0.10).max(3.0) as u32);
            fill_rounded_rect(canvas, bar, (s * 0.04).max(1.0), Color::rgb(0x2C, 0x72, 0x98));
            let sw = (s * 0.06).max(1.5);
            let ink = Color::rgb(0x48, 0x52, 0x5C);
            draw_line_aa(canvas, x + s * 0.22, y + s * 0.47, x + s * 0.78, y + s * 0.47, sw, ink);
            draw_line_aa(canvas, x + s * 0.22, y + s * 0.60, x + s * 0.78, y + s * 0.60, sw, ink);
            draw_line_aa(canvas, x + s * 0.22, y + s * 0.73, x + s * 0.56, y + s * 0.73, sw, Color::rgb(0x7A, 0x84, 0x8E));
        }
        AppIcon::Browser => {
            draw_squircle_base(canvas, sq, Color::rgb(0x36, 0xA6, 0xCA), Color::rgb(0x1B, 0x5B, 0x86), Color::rgba(255, 255, 255, 72));
            let cx = x + s * 0.5;
            let cy = y + s * 0.5;
            let ring_r = s * 0.31;
            stroke_circle(canvas, cx, cy, ring_r, (s * 0.06).max(1.5), Color::rgba(245, 252, 255, 220));
            // Compass needle: warm coral north tip + icy white south tip.
            let d = s * 0.19;
            draw_line_aa(canvas, cx, cy, cx + d, cy - d, (s * 0.09).max(2.0), Color::rgb(0xF5, 0x6A, 0x6A));
            draw_line_aa(canvas, cx, cy, cx - d, cy + d, (s * 0.09).max(2.0), Color::rgb(0xF2, 0xF9, 0xFC));
            fill_circle(canvas, cx, cy, (s * 0.055).max(1.5), Color::rgb(0xFF, 0xFF, 0xFF));
        }
        AppIcon::Generic => {
            draw_squircle_base(canvas, sq, Color::rgb(0x52, 0x7A, 0xB8), Color::rgb(0x2B, 0x46, 0x78), Color::rgba(255, 255, 255, 64));
            let cx = x + s * 0.5;
            let cy = y + s * 0.5;
            let d = s * 0.25;
            let sw = (s * 0.07).max(1.5);
            let white = Color::rgb(0xF2, 0xF7, 0xFC);
            draw_line_aa(canvas, cx, cy - d, cx + d, cy, sw, white);
            draw_line_aa(canvas, cx + d, cy, cx, cy + d, sw, white);
            draw_line_aa(canvas, cx, cy + d, cx - d, cy, sw, white);
            draw_line_aa(canvas, cx - d, cy, cx, cy - d, sw, white);
            fill_circle(canvas, cx, cy, (s * 0.075).max(2.0), Color::rgb(0x88, 0xDC, 0xF5));
        }
    }
}
