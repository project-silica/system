//! Compositor-owned Silica Glass window shape rendering: AA SDF rounded corners
//! (16 px for all normal/dialog/tiled windows, 12 px for popups, 0 for fullscreen/panels),
//! layered elevation shadows, single linear-light material service integration, and 1 px rim.

use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::surface::Tile;
use silica_ui::draw::{draw_elevation_shadow_outside, sd_rounded_box, stroke_rounded_rect};
use silica_ui::gamma::{Canvas, Rect, blend_pixel_linear};
use silica_ui::tokens::{Color, Elevation, Radii, Theme};

use crate::material::MaterialService;
use crate::window::{WindowState, scale_px};

/// Corner radius owned by the compositor for a window with `(role, tile)`.
///
/// All normal, dialog, and tiled windows receive 16 px Silica Glass corners; only
/// fullscreen windows, shell panels, and full-screen login surfaces use 0 px.
#[inline]
pub const fn window_corner_radius(role: SurfaceRole, tile: Tile) -> u32 {
    if matches!(tile, Tile::Fullscreen) || matches!(role, SurfaceRole::Login | SurfaceRole::Panel) {
        0
    } else if matches!(role, SurfaceRole::Popup) {
        Radii::CARD
    } else {
        Radii::WINDOW
    }
}

/// HiDPI-scaled corner radius owned by the compositor for `(role, tile, scale_pct)`.
#[inline]
pub const fn window_corner_radius_scaled(role: SurfaceRole, tile: Tile, scale_pct: u32) -> u32 {
    let base = window_corner_radius(role, tile);
    if base == 0 { 0 } else { scale_px(base, scale_pct) }
}

/// Elevation level owned by the compositor for a window.
#[inline]
pub const fn window_elevation(role: SurfaceRole, tile: Tile, focused: bool, dragging: bool) -> Elevation {
    if matches!(tile, Tile::Fullscreen) || matches!(role, SurfaceRole::Login | SurfaceRole::Panel) {
        Elevation::Level0
    } else if matches!(role, SurfaceRole::Popup) {
        Elevation::Level2
    } else if focused || dragging {
        Elevation::Level3
    } else {
        Elevation::Level2
    }
}

/// Extra outer shadow padding (logical px) needed for damage expansion around a window.
/// Covers `Elevation::Level3` (`ambient_spread = 28` + `ambient_offset_y = 12` + 4 px safety margin).
pub const WINDOW_SHADOW_OUTSET: i32 = 44;

/// HiDPI-scaled shadow damage outset.
#[inline]
pub const fn window_shadow_outset_scaled(scale_pct: u32) -> i32 {
    scale_px(WINDOW_SHADOW_OUTSET as u32, scale_pct) as i32
}

/// Composite a single mapped window onto `canvas` inside `dirty`, applying:
/// 1. Layered elevation shadow strictly outside the window shape.
/// 2. Client-declared glass material regions through the single linear-light [`MaterialService`].
/// 3. Client pixel buffer blitted through the compositor's AA SDF rounded-corner mask.
/// 4. Crisp 1 px inner specular rim + subtle outer hairline border.
#[allow(clippy::too_many_arguments)]
pub fn composite_window<F>(
    canvas: &mut Canvas<'_>,
    materials: &mut MaterialService,
    row_scratch: &mut [u32],
    win: &WindowState,
    wx: i32,
    wy: i32,
    dirty: Rect,
    theme: &Theme,
    is_dragging: bool,
    reduce_transparency: bool,
    read_surface_row: &mut F,
) where
    F: FnMut(u32, u32, u32, &mut [u32]) -> bool,
{
    let scale = win.scale_pct.clamp(100, 400);
    let win_radius = window_corner_radius_scaled(win.role, win.tile, scale);
    let shadow_outset = window_shadow_outset_scaled(scale);
    let elev = window_elevation(win.role, win.tile, win.focused, is_dragging);
    let drawn = win.drawn_rect();
    let (vis_w, vis_h) = (drawn.w, drawn.h);
    let win_local = Rect::new(wx, wy, vis_w, vis_h);
    let has_shadow = !matches!(elev, Elevation::Level0);
    let win_outer_dirty = if has_shadow { win_local.inset(-shadow_outset) } else { win_local }.intersect(dirty);
    if win_outer_dirty.is_empty() || win.width == 0 || win.height == 0 {
        return;
    }

    let surf_local = win_local;

    // 1. Layered elevation shadow strictly outside the window bounds.
    if has_shadow {
        draw_elevation_shadow_outside(canvas, surf_local, win_radius as f32, elev, theme.kind.is_dark());
    }

    let blit_bounds = surf_local.intersect(dirty);
    if blit_bounds.is_empty() {
        return;
    }

    // 2. Render client-declared glass material regions behind translucent client pixels.
    for mat in &win.regions.material {
        let g_local = Rect::new(wx.saturating_add(mat.rect.x), wy.saturating_add(mat.rect.y), mat.rect.w, mat.rect.h);
        let g_clip = g_local.intersect(blit_bounds);
        if g_clip.is_empty() {
            continue;
        }
        let gsx0 = (g_clip.x - wx) as u32;
        let gw = (g_clip.w as usize).min(row_scratch.len());
        if gw == 0 {
            continue;
        }
        // Probe two scanlines; skip backdrop blur if the client filled the region opaquely.
        let sample_ys = [(g_clip.y - wy) as u32, (g_clip.y + (g_clip.h as i32) / 2 - wy) as u32];
        let mut has_alpha = false;
        for &sy in &sample_ys {
            if read_surface_row(win.id, sy, gsx0, &mut row_scratch[..gw]) && row_scratch[..gw].iter().any(|&px| (px >> 24) < 255) {
                has_alpha = true;
                break;
            }
        }
        if has_alpha {
            let mut g_canvas = canvas.with_clip(g_clip);
            materials.render_region(&mut g_canvas, surf_local, mat, theme, reduce_transparency);
        }
    }

    // 3. Blit client pixel buffer through compositor-owned AA SDF rounded-corner mask.
    let sx0 = (blit_bounds.x - wx) as u32;
    let sy0 = (blit_bounds.y - wy) as u32;
    let copy_w = (blit_bounds.w as usize).min(row_scratch.len());
    let d_stride = canvas.stride as usize;
    let rad_i = (win_radius as i32) + 1;
    let hx = (vis_w as f32) * 0.5;
    let hy = (vis_h as f32) * 0.5;
    let rf = (win_radius as f32).min(hx.min(hy));

    for row in 0..blit_bounds.h {
        let sy = sy0 + row;
        let dy = (blit_bounds.y as usize) + (row as usize);
        if !read_surface_row(win.id, sy, sx0, &mut row_scratch[..copy_w]) {
            break;
        }
        let d_off = dy * d_stride + (blit_bounds.x as usize);
        if d_off + copy_w > canvas.pixels.len() {
            break;
        }
        let dst_row = &mut canvas.pixels[d_off..d_off + copy_w];
        let in_corner_y = win_radius > 0 && ((sy as i32) < rad_i || (sy as i32) >= (vis_h as i32) - rad_i);
        if !in_corner_y {
            for (d, &s) in dst_row.iter_mut().zip(row_scratch[..copy_w].iter()) {
                let a = (s >> 24) as u8;
                if a == 255 {
                    *d = s;
                } else if a != 0 {
                    *d = blend_pixel_linear(*d, Color::from_bgra_u32(s), 255);
                }
            }
        } else {
            let py = (sy as f32) + 0.5;
            for (col, (d, &s)) in dst_row.iter_mut().zip(row_scratch[..copy_w].iter()).enumerate() {
                let a = (s >> 24) as u8;
                if a == 0 {
                    continue;
                }
                let sx = sx0 + (col as u32);
                let in_corner_x = (sx as i32) < rad_i || (sx as i32) >= (vis_w as i32) - rad_i;
                if !in_corner_x {
                    if a == 255 {
                        *d = s;
                    } else {
                        *d = blend_pixel_linear(*d, Color::from_bgra_u32(s), 255);
                    }
                    continue;
                }
                let dist = sd_rounded_box((sx as f32) + 0.5, py, hx, hy, hx, hy, rf);
                let cov = ((0.5 - dist).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
                if cov == 0 {
                    continue;
                }
                if cov == 255 && a == 255 {
                    *d = s;
                } else {
                    *d = blend_pixel_linear(*d, Color::from_bgra_u32(s), cov);
                }
            }
        }
    }

    // 4. Compositor-owned crisp 1 px logical outer hairline border + subtle focused accent/specular rim.
    if win_radius > 0 {
        let stroke_w = (scale as f32) / 100.0;
        let rim_inset = scale_px(1, scale) as i32;
        let rim = if win.focused { theme.glass_rim_top.with_alpha(theme.glass_rim_top.a / 2) } else { theme.glass_border };
        let inner = surf_local.inset(rim_inset);
        if !inner.is_empty() && rf > stroke_w {
            stroke_rounded_rect(canvas, inner, (rf - stroke_w).max(0.0), stroke_w, rim);
        }
        let border = if win.focused { theme.accent_primary.with_alpha(110) } else { theme.glass_border };
        stroke_rounded_rect(canvas, surf_local, rf, stroke_w, border);
    }
}
