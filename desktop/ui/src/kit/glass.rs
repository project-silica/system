//! Shared desktop surfaces. The compositor supplies the optical backdrop, while
//! the view supplies the tint, foreground, and exact hit geometry.
use crate::a11y::{A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_FOCUS, Role, STATE_SELECTED};
use crate::chrome::{WindowHeaderButton as Control, WindowHeaderHits, WindowHeaderOpts};
use crate::draw::{Icon, draw_icon, fill_circle, fill_rounded_rect, stroke_circle, stroke_rounded_rect};
use crate::font::{FontFamily, GlyphAtlas, Weight, draw_text_truncated};
use crate::gamma::{Canvas, Rect};
use crate::icons::{SvgIcon, draw_svg_icon};
use crate::tokens::{Color, Theme};
use crate::widgets::{ButtonState, ButtonStyle, SliderState};

/// Neutral porcelain and graphite surfaces with the caller's semantic inks and accent.
pub fn palette(base: &Theme) -> Theme {
    if base.kind.is_dark() {
        Theme {
            surface_primary: Color::rgb(21, 25, 34),
            surface_elevated: Color::rgb(32, 38, 50),
            glass_fill: Color::rgba(25, 31, 45, 195),
            divider_hairline: Color::rgba(183, 205, 255, 9),
            glass_border: Color::rgba(178, 198, 235, 12),
            glass_rim_top: Color::rgba(185, 214, 255, 22),
            accent_tint: base.accent_primary.with_alpha(25),
            ..*base
        }
    } else {
        Theme {
            surface_primary: Color::rgb(242, 245, 250),
            surface_elevated: Color::rgb(255, 255, 255),
            glass_fill: Color::rgba(243, 248, 255, 186),
            divider_hairline: Color::rgba(25, 44, 76, 25),
            glass_rim_top: Color::rgba(255, 255, 255, 174),
            accent_tint: base.accent_primary.with_alpha(36),
            ..*base
        }
    }
}

/// Draw a BGRA image, preserving aspect ratio. Cover is for wallpaper, contain for icons.
pub fn bitmap(c: &mut Canvas<'_>, rect: Rect, pixels: &[u32], width: u32, height: u32, cover: bool) {
    use crate::gamma::blend_pixel_linear;
    let r = c.to_phys_rect(rect);
    if r.is_empty() || width == 0 || height == 0 || (width as usize).saturating_mul(height as usize) > pixels.len() {
        return;
    }
    let (sx, sy) = (r.w as f32 / width as f32, r.h as f32 / height as f32);
    let scale = if cover { sx.max(sy) } else { sx.min(sy) };
    let left = r.x as f32 + (r.w as f32 - width as f32 * scale) * 0.5;
    let top = r.y as f32 + (r.h as f32 - height as f32 * scale) * 0.5;
    let clip = r.intersect(c.clip).intersect(c.bounds());
    for y in clip.y..clip.bottom() {
        let v = (y as f32 + 0.5 - top) / scale;
        if v < 0. || v >= height as f32 {
            continue;
        }
        for x in clip.x..clip.right() {
            let u = (x as f32 + 0.5 - left) / scale;
            if u < 0. || u >= width as f32 {
                continue;
            }
            let pixel = pixels[v as usize * width as usize + u as usize];
            let dst = &mut c.pixels[y as usize * c.stride as usize + x as usize];
            *dst = blend_pixel_linear(*dst, Color::from_bgra_u32(pixel), 255);
        }
    }
}

/// A vertical wash clipped to a rounded silhouette. Sample at physical resolution.
pub fn gradient(c: &mut Canvas<'_>, r: Rect, radius: f32, top: Color, bottom: Color) {
    let phys = c.to_phys_rect(r);
    let clip = phys.intersect(c.clip).intersect(c.bounds());
    for y in clip.y..clip.bottom() {
        let t = (y - phys.y) as f32 / phys.h.saturating_sub(1).max(1) as f32;
        let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t + 0.5) as u8;
        let col = Color::rgba(mix(top.r, bottom.r), mix(top.g, bottom.g), mix(top.b, bottom.b), mix(top.a, bottom.a));
        let mut row = c.with_clip_phys(Rect::new(clip.x, y, clip.w, 1));
        fill_rounded_rect(&mut row, r, radius, col);
    }
}

pub fn centered(c: &mut Canvas<'_>, atlas: &mut GlyphAtlas, r: Rect, size: u16, weight: Weight, ink: Color, text: &str) {
    if r.is_empty() {
        return;
    }
    let (w, h) = atlas.measure_text(FontFamily::Sans, size, weight, text);
    let x = r.x + (r.w.saturating_sub(w) / 2) as i32;
    let y = r.y + (r.h as i32 - h as i32) / 2;
    draw_text_truncated(&mut c.with_clip(r), atlas, x, y, r.w, FontFamily::Sans, size, weight, ink, text);
}

/// Window controls remain in the title row. Tabs share the available width so
/// even the last tab keeps a visible hit target on narrow windows.
pub fn header(
    c: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    rect: Rect,
    opts: &WindowHeaderOpts<'_>,
    tree: &mut A11yTree,
    app: impl Into<Option<SvgIcon>>,
) -> WindowHeaderHits {
    let mut hits = WindowHeaderHits { header: rect, ..Default::default() };
    if rect.is_empty() {
        return hits;
    }
    super::paint::clear_transparent(c, rect);
    let mut clipped = c.with_clip(rect);
    let c = &mut clipped;
    let tint = th.glass_fill;
    gradient(c, rect, 0., tint.with_alpha(135), tint.with_alpha(78));
    c.blend_rect(Rect::new(rect.x, rect.bottom() - 1, rect.w, 1), th.divider_hairline);
    let panel = tree.push(A11yNode::new(0, Role::Panel, opts.title, if opts.focused { "Focused" } else { "Inactive" }, rect));
    let title_h = if opts.tabs.is_empty() { rect.h } else { rect.h.min(35) };
    let cy = rect.y + title_h as i32 / 2;
    let mut right = rect.right() - 10;
    for (control, icon, name, bounds, id) in [
        (Control::Close, SvgIcon::Close, "Close Window", &mut hits.close, &mut hits.a11y.close),
        (
            Control::Expand,
            if opts.maximized_or_tiled { SvgIcon::Restore } else { SvgIcon::Expand },
            if opts.maximized_or_tiled { "Restore Window" } else { "Expand Window" },
            &mut hits.expand,
            &mut hits.a11y.expand,
        ),
        (Control::Split, SvgIcon::Split, "Tile Window", &mut hits.split, &mut hits.a11y.split),
        (Control::Minimize, SvgIcon::Minimize, "Minimize Window", &mut hits.minimize, &mut hits.a11y.minimize),
    ] {
        let r = Rect::new(right - 24, cy - 12, 24, 24).intersect(rect);
        if r.is_empty() {
            break;
        }
        right -= 28;
        *bounds = r;
        *id = tree.push(A11yNode::new(panel, Role::Button, name, "", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
        let pressed = opts.pressed_btn == Some(control);
        let hot = pressed || opts.hovered_btn == Some(control);
        let ink = if control == Control::Close && hot { th.status_danger } else { th.text_primary };
        let fill = if pressed {
            ink.with_alpha(55)
        } else if hot {
            ink.with_alpha(30)
        } else {
            th.divider_hairline
        };
        fill_rounded_rect(c, r.inset(1), 11., fill);
        draw_svg_icon(
            c,
            icon,
            r.inset(4),
            if hot {
                ink
            } else if opts.focused {
                th.text_secondary
            } else {
                th.text_muted
            },
        );
    }
    let left = rect.x + 16;
    let fg = if opts.focused { th.text_primary } else { th.text_secondary };
    if right > left + 24 {
        let tx = if let Some(icon) = app.into() {
            draw_svg_icon(c, icon, Rect::new(left, cy - 10, 20, 20), if opts.focused { th.accent_primary } else { fg });
            left + 27
        } else {
            left
        };
        let (tw, lh) = atlas.measure_text(FontFamily::Sans, 15, Weight::SemiBold, opts.title);
        draw_text_truncated(
            c,
            atlas,
            tx,
            cy - lh as i32 / 2,
            (right - tx - 4).max(0) as u32,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            fg,
            opts.title,
        );
        let bx = tx + tw as i32 + 16;
        if let Some((label, ok)) = opts.badge
            && bx + 48 < right
        {
            fill_circle(c, bx as f32, cy as f32, 3., if ok { th.status_ok } else { th.text_muted });
            let (_, h) = atlas.measure_text(FontFamily::Sans, 12, Weight::Medium, label);
            draw_text_truncated(
                c,
                atlas,
                bx + 9,
                cy - h as i32 / 2,
                (right - bx - 14) as u32,
                FontFamily::Sans,
                12,
                Weight::Medium,
                th.text_secondary,
                label,
            );
        }
    }
    if !opts.tabs.is_empty() && rect.h > title_h + 6 && rect.w > 24 {
        let bar = Rect::new(rect.x + 12, rect.y + title_h as i32, rect.w - 24, rect.h - title_h - 5);
        let list = tree.push(A11yNode::new(panel, Role::TabList, "Window Tabs", "", bar));
        let n = opts.tabs.len() as u32;
        let step = (bar.w / n).min(132);
        for (i, label) in opts.tabs.iter().enumerate() {
            let r = Rect::new(bar.x + i as i32 * step as i32, bar.y, step, bar.h);
            let selected = opts.active_tab == i;
            let hovered = opts.hovered_tab == Some(i);
            if selected || hovered {
                fill_rounded_rect(c, r.inset(1), 12., if selected && opts.focused { th.accent_primary } else { th.divider_hairline });
            }
            let ink = if selected && opts.focused {
                th.text_on_accent
            } else if selected || hovered {
                th.text_primary
            } else {
                th.text_secondary
            };
            centered(c, atlas, r.inset(2), 13, Weight::Medium, ink, label);
            hits.tabs.push(r);
            tree.push(
                A11yNode::new(list, Role::Tab, *label, if selected { "Selected" } else { "" }, r)
                    .with_state(if selected { STATE_SELECTED } else { 0 })
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
        }
    }
    hits
}

#[allow(clippy::too_many_arguments)]
pub fn action(
    c: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    r: Rect,
    label: &str,
    icon: Option<Icon>,
    style: ButtonStyle,
    state: &ButtonState,
    enabled: bool,
    focused: bool,
    th: &Theme,
) {
    let (fill, ink) = if !enabled {
        (th.disabled_fill, th.disabled_text)
    } else {
        match style {
            ButtonStyle::Primary => (
                if state.pressed {
                    th.accent_pressed
                } else if state.hovered {
                    th.accent_hover
                } else {
                    th.accent_primary
                },
                th.text_on_accent,
            ),
            ButtonStyle::Danger => (
                th.status_danger.with_alpha(if state.pressed {
                    55
                } else if state.hovered {
                    36
                } else {
                    21
                }),
                th.status_danger,
            ),
            _ => (
                if state.pressed {
                    th.selection_bg
                } else if state.hovered {
                    th.accent_tint
                } else {
                    th.divider_hairline
                },
                th.text_primary,
            ),
        }
    };
    let rad = r.h as f32 * 0.5;
    fill_rounded_rect(c, r, rad, fill);
    if enabled && focused {
        stroke_rounded_rect(c, r.inset(-2), rad + 2., 1.5, th.focus_ring);
    }
    let (w, _) = atlas.measure_text(FontFamily::Sans, 13, Weight::Medium, label);
    let mut text = r;
    if let Some(ic) = icon
        && r.w >= w + 28
    {
        draw_icon(c, ic, Rect::new(r.x + ((r.w - w - 22) / 2) as i32, r.y + r.h as i32 / 2 - 8, 16, 16), ink);
        text.x += 22;
        text.w -= 22;
    }
    centered(c, atlas, text.inset(2), 13, Weight::Medium, ink, label);
}

/// Iridescent folds for the cached lock backdrop and miniature display previews.
/// The curves are evaluated once per column. Keep the middle quiet for text.
pub fn silk(c: &mut Canvas<'_>, rect: Rect, dark: bool) {
    use crate::gamma::dither_bgra;
    let r = c.to_phys_rect(rect);
    let clip = r.intersect(c.clip).intersect(c.bounds());
    if clip.is_empty() {
        return;
    }
    let mix = |a: Color, b: Color, t: f32| {
        let t = t.clamp(0., 1.);
        let lerp = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t + 0.5) as u8;
        Color::rgb(lerp(a.r, b.r), lerp(a.g, b.g), lerp(a.b, b.b))
    };
    let rgb = Color::rgb;
    let (sky, glow, water, edge, deep) = if dark {
        (rgb(12, 15, 41), rgb(65, 64, 154), rgb(15, 103, 155), rgb(105, 227, 250), rgb(7, 15, 40))
    } else {
        (rgb(162, 197, 255), rgb(241, 226, 255), rgb(107, 189, 247), rgb(252, 254, 255), rgb(85, 105, 216))
    };
    let mut columns = alloc::vec::Vec::with_capacity(clip.w as usize);
    for x in clip.x..clip.right() {
        let u = (x - r.x) as f32 / r.w as f32;
        let dx = u - 0.5;
        let crest = 0.77 - 1.72 * dx * dx + 0.14 * dx;
        let far = 0.715 - 1.77 * dx * dx - 0.22 * dx;
        let front = 0.87 - 1.8 * (dx + 0.13) * (dx + 0.13);
        let hue = mix(water, if dark { rgb(119, 88, 214) } else { rgb(193, 155, 250) }, u);
        columns.push((crest, far, front, hue));
    }
    for y in clip.y..clip.bottom() {
        let v = (y - r.y) as f32 / r.h as f32;
        let base = mix(sky, glow, 1. - (1. - v * 1.85).abs());
        let start = y as usize * c.stride as usize + clip.x as usize;
        for (i, &(crest, far, front, hue)) in columns.iter().enumerate() {
            let mut col = base;
            for (curve, face, shine, depth) in [(far, hue, 0.48, 0.4), (crest, water, 0.84, 0.28), (front, hue, 0.65, 0.36)] {
                let d = v - curve;
                // Integrate the edge over a physical pixel to keep diagonal
                // highlights smooth on both full screens and small previews.
                let coverage = (d * r.h as f32 + 0.5).clamp(0., 1.);
                let bloom = (1. + d.min(0.) * 6.).max(0.);
                if coverage < 1. {
                    col = mix(col, face, bloom * bloom * 0.44);
                }
                if coverage > 0. {
                    let slope = d / depth;
                    let shade = mix(face, deep, (slope * 1.4).min(1.));
                    let rim = (1. - slope * 3.).max(0.);
                    let gleam = (1. - d * 290.).max(0.);
                    let fold = mix(shade, edge, (rim * rim * 0.52 + gleam * 0.48) * shine);
                    col = if coverage == 1. { fold } else { mix(col, fold, coverage) };
                }
            }
            c.pixels[start + i] = dither_bgra(col.to_bgra_u32(), clip.x + i as i32, y);
        }
    }
}

/// Master volume on a soft track. Use the widget's own value-to-pixel mapping.
pub fn volume_slider(c: &mut Canvas<'_>, r: Rect, state: &SliderState, th: &Theme, enabled: bool, focused: bool) {
    let x = state.thumb_x(r);
    let y = r.y + r.h as i32 / 2;
    let rail = Rect::new(r.x + SliderState::TRACK_INSET, y - 4, r.w.saturating_sub(2 * SliderState::TRACK_INSET as u32), 8);
    let ink = if !enabled {
        th.disabled_text
    } else if state.dragging {
        th.accent_pressed
    } else if state.hovered {
        th.accent_hover
    } else {
        th.accent_primary
    };
    fill_rounded_rect(c, rail, 4., th.slider_track);
    fill_rounded_rect(c, Rect::new(rail.x, rail.y, (x - rail.x).max(0) as u32, 8), 4., ink);
    let radius = if state.dragging || state.hovered { 10. } else { 9. };
    fill_circle(c, x as f32, y as f32 + 1., radius + 1., Color::rgba(4, 10, 20, 55));
    fill_circle(c, x as f32, y as f32, radius, if enabled { Color::rgb(255, 255, 255) } else { th.disabled_fill });
    if enabled && focused {
        stroke_circle(c, x as f32, y as f32, radius + 2., 2., th.focus_ring);
    }
}
