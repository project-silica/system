//! Silica OS desktop chrome: mineral-caustic wallpapers, bottom Telemetry Rail dock,
//! frosted-glass window headers, Command Prism overlay, Capability Shield popover,
//! and 8 px Prism Login card.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::a11y::{A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DISMISS, ACTION_FOCUS, Role, STATE_FOCUSED, STATE_SELECTED};
use crate::blur::draw_glass_panel;
use crate::draw::{Icon, draw_icon, draw_pill, fill_circle, fill_rounded_rect, fill_rounded_rect_bordered, stroke_rounded_rect};
use crate::font::{FontFamily, GlyphAtlas, Weight, draw_text, draw_text_truncated, measure_text};
use crate::gamma::{Canvas, Rect, dither_bgra};
use crate::math::{cos_f32, sin_f32};
use crate::tokens::{Color, Theme, ThemeKind, theme};
use crate::widgets::{ButtonState, ButtonStyle, ScrollbarState, SliderState, draw_button, draw_scrollbar, draw_slider};

/// Unified single-row frosted-glass window header height (logical pixels).
pub const WINDOW_HEADER_H: u32 = 36;

/// Unified tabbed two-row frosted-glass window header height (logical pixels).
pub const WINDOW_HEADER_TABBED_H: u32 = 68;

/// Render the static Tier-0 mineral-caustic architectural wallpaper for `kind` into `buf`
/// (`BGRA8888`, `width * height` pixels), with 1-LSB ordered Bayer dithering (zero banding).
pub fn render_wallpaper(buf: &mut [u32], width: u32, height: u32, kind: ThemeKind) {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || buf.len() < w * h {
        return;
    }
    let th = theme(kind);
    let top = th.canvas_bg_top;
    let mid = th.canvas_bg_mid;
    let acc = th.canvas_bg_accent;
    let inv_w = 1.0 / (w.max(1) as f32);
    let inv_h = 1.0 / (h.max(1) as f32);

    // Precompute trig rows/columns so wallpaper generation is fast even at 2560x1440.
    let mut sin_x = Vec::with_capacity(w);
    let mut cos_x = Vec::with_capacity(w);
    for x in 0..w {
        let u = (x as f32) * inv_w;
        sin_x.push(sin_f32(u * 4.4 + 0.3));
        cos_x.push(cos_f32(u * 2.9 - 0.6));
    }

    for y in 0..h {
        let v = (y as f32) * inv_h;
        let row = y * w;
        let sv = sin_f32(v * 3.6 + 0.4);
        let cv = cos_f32(v * 2.4 + 0.9);
        for x in 0..w {
            let u = (x as f32) * inv_w;
            // Base vertical + subtle diagonal gradient between top and mid.
            let grad = (v * 0.72 + u * 0.28).clamp(0.0, 1.0);
            let mut r = (top.r as f32) + ((mid.r as f32) - (top.r as f32)) * grad;
            let mut g = (top.g as f32) + ((mid.g as f32) - (top.g as f32)) * grad;
            let mut b = (top.b as f32) + ((mid.b as f32) - (top.b as f32)) * grad;

            // Architectural mineral-caustic prism light shafts.
            let diag1 = u * 0.85 - v * 0.55;
            let diag2 = u * 0.42 + v * 0.78;
            let wave = 0.5 + 0.5 * (sin_x[x] * cv + cos_x[x] * sv) * 0.5;
            let shaft1 = (1.0 - ((diag1 - 0.12).abs() * 3.1).min(1.0)).max(0.0);
            let shaft2 = (1.0 - ((diag2 - 0.62).abs() * 2.4).min(1.0)).max(0.0);
            let caustic = match kind {
                ThemeKind::DaylightQuartz => (shaft1 * shaft1 * 0.46 + shaft2 * wave * 0.34).clamp(0.0, 0.85),
                ThemeKind::DarkPrism => {
                    // Faceted crystalline teal refraction beams over deep abyssal slate.
                    let prism_beam = (1.0 - ((u * 0.72 - v * 0.48 - 0.08).abs() * 4.2).min(1.0)).max(0.0);
                    (prism_beam * prism_beam * 0.58 + shaft1 * wave * 0.32 + shaft2 * 0.16).clamp(0.0, 0.92)
                }
            };

            r += ((acc.r as f32) - r) * caustic;
            g += ((acc.g as f32) - g) * caustic;
            b += ((acc.b as f32) - b) * caustic;

            // Subtle architectural vignette at outer edges for serene depth.
            let dx = u - 0.5;
            let dy = v - 0.5;
            let vig = (dx * dx + dy * dy) * 0.22;
            let dim = (1.0 - vig).clamp(0.84, 1.0);
            let px = Color::rgb((r * dim).clamp(0.0, 255.0) as u8, (g * dim).clamp(0.0, 255.0) as u8, (b * dim).clamp(0.0, 255.0) as u8)
                .to_bgra_u32();
            buf[row + x] = dither_bgra(px, x as i32, y as i32);
        }
    }
}

/// Maximum number of dynamic `pkgstore` / third-party app slots shown in the bottom Telemetry Rail.
pub const MAX_DOCK_EXTRA_APPS: usize = 6;

/// View model for one dynamic application slot in the bottom Telemetry Rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DockAppView<'a> {
    pub name: &'a str,
    pub running: bool,
    pub focused: bool,
}

/// Interactive item currently hovered or pressed in the bottom Telemetry Rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DockHover {
    App(usize),
    ExtraApp(usize),
    Clock,
    Network,
    Audio,
    Shield,
}

/// Live data bound into the bottom Telemetry Rail dock.
#[derive(Clone, Copy, Debug)]
pub struct DockState<'a> {
    /// Whether each of the 4 dock apps (`Prism`, `Terminal`, `Files`, `Settings`) is running.
    pub running: [bool; 4],
    /// Currently focused dock app index (`0..4`), if any.
    pub focused_app: Option<usize>,
    /// Currently hovered dock item for live visual feedback + tooltip pill.
    pub hovered: Option<DockHover>,
    /// Currently pressed dock item for tactile click feedback.
    pub pressed: Option<DockHover>,
    /// Clock hours:minutes string (e.g. `"3:45"`).
    pub clock_hm: &'a str,
    /// Short 3-letter month (e.g. `"DEC"`).
    pub date_month: &'a str,
    /// Day of month (e.g. `"9"`).
    pub date_day: &'a str,
    /// Network link label (e.g. `"2.5G"` or `"Offline"`).
    pub net_label: &'a str,
    /// Whether network link is currently up.
    pub net_up: bool,
    /// Master volume percentage (`0..=100`).
    pub audio_pct: u32,
    /// Whether master audio is muted.
    pub audio_muted: bool,
    /// Active capability grants count shown on the Shield badge.
    pub active_grants: u32,
    /// Whether the Capability Shield popover is currently open.
    pub shield_open: bool,
    /// Dynamic installed or running `pkgstore` applications (up to [`MAX_DOCK_EXTRA_APPS`]).
    pub extra_apps: &'a [DockAppView<'a>],
}

impl Default for DockState<'static> {
    fn default() -> Self {
        Self {
            running: [false, true, true, false],
            focused_app: Some(1),
            hovered: None,
            pressed: None,
            clock_hm: "3:45",
            date_month: "DEC",
            date_day: "9",
            net_label: "2.5G",
            net_up: true,
            audio_pct: 65,
            audio_muted: false,
            active_grants: 3,
            shield_open: false,
            extra_apps: &[],
        }
    }
}

/// Computed hit-target rectangles for every interactive element of the bottom Telemetry Rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DockLayout {
    pub dock: Rect,
    /// App slots: `[Prism, Terminal, Files, Settings]`.
    pub apps: [Rect; 4],
    /// Dynamic installed/running `pkgstore` app slots (`0..extra_count`).
    pub extra_apps: [Rect; MAX_DOCK_EXTRA_APPS],
    /// Number of active slots in `extra_apps`.
    pub extra_count: usize,
    pub separator: Rect,
    pub clock: Rect,
    pub network: Rect,
    pub audio: Rect,
    pub shield: Rect,
}

/// Compute exact golden proportions for the floating bottom Telemetry Rail (`48 px` tall,
/// floating `16 px` above bottom screen edge, centered horizontally).
///
/// On narrow viewports, gaps and telemetry tiles shrink gracefully so every child remains
/// strictly inside `dock` without overflowing `dock.right()`.
pub fn layout_dock(screen_w: u32, screen_h: u32, state: &DockState<'_>) -> DockLayout {
    const DOCK_H: u32 = 48;
    const BOTTOM_MARGIN: i32 = 16;
    const TILE_H: u32 = 32;

    let mut pad_x: u32 = 12;
    let mut app_size: u32 = 36;
    let mut app_gap: u32 = 8;
    let mut sep_pad: u32 = 12;
    let mut tile_gap: u32 = 8;

    let (hm_w, _) = measure_text(FontFamily::Sans, 14, Weight::SemiBold, state.clock_hm);
    let (mo_w, _) = measure_text(FontFamily::Sans, 9, Weight::Medium, state.date_month);
    let (dy_w, _) = measure_text(FontFamily::Sans, 9, Weight::Medium, state.date_day);
    let date_col_w = mo_w.max(dy_w).max(20);
    let mut clock_w = (8 + hm_w + 6 + date_col_w + 8).max(76);

    let (net_tw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, state.net_label);
    let mut net_w = (10 + 6 + 6 + net_tw + 10).max(58);
    let mut audio_w: u32 = 36;
    let mut shield_w: u32 = 36;

    let extra_count = state.extra_apps.len().min(MAX_DOCK_EXTRA_APPS);
    let app_count = 4u32 + (extra_count as u32);
    let max_dock_w = screen_w.saturating_sub(16).max(1);

    let calc_needed = |pad_x: u32,
                       app_size: u32,
                       app_gap: u32,
                       sep_pad: u32,
                       tile_gap: u32,
                       clock_w: u32,
                       net_w: u32,
                       audio_w: u32,
                       shield_w: u32|
     -> u32 {
        let apps_w = app_count * app_size + (app_count - 1) * app_gap;
        let sep_block_w = sep_pad + 1 + sep_pad;
        let telemetry_w = clock_w + tile_gap + net_w + tile_gap + audio_w + tile_gap + shield_w;
        pad_x * 2 + apps_w + sep_block_w + telemetry_w
    };

    let mut needed = calc_needed(pad_x, app_size, app_gap, sep_pad, tile_gap, clock_w, net_w, audio_w, shield_w);

    // Stage 1: tighten horizontal padding & gaps on narrow viewports.
    if needed > max_dock_w {
        let deficit = needed - max_dock_w;
        let slack_pad = (pad_x - 6) * 2;
        let slack_sep = (sep_pad - 5) * 2;
        let slack_app_gap = (app_gap - 3) * (app_count - 1);
        let slack_tile_gap = (tile_gap - 3) * 3;
        let total_slack = slack_pad + slack_sep + slack_app_gap + slack_tile_gap;
        if total_slack > 0 {
            let take = deficit.min(total_slack);
            pad_x = pad_x.saturating_sub(((take * (pad_x - 6)) / total_slack).min(pad_x - 6));
            sep_pad = sep_pad.saturating_sub(((take * (sep_pad - 5)) / total_slack).min(sep_pad - 5));
            app_gap = app_gap.saturating_sub(((take * (app_gap - 3)) / total_slack).min(app_gap - 3));
            tile_gap = tile_gap.saturating_sub(((take * (tile_gap - 3)) / total_slack).min(tile_gap - 3));
        }
        needed = calc_needed(pad_x, app_size, app_gap, sep_pad, tile_gap, clock_w, net_w, audio_w, shield_w);
    }

    // Stage 2: shrink wide telemetry chips (`network` then `clock`) down to compact minimums.
    if needed > max_dock_w {
        let over = needed - max_dock_w;
        let shrink_net = over.min(net_w.saturating_sub(34));
        net_w -= shrink_net;
        needed -= shrink_net;
    }
    if needed > max_dock_w {
        let over = needed - max_dock_w;
        let shrink_clk = over.min(clock_w.saturating_sub(48));
        clock_w -= shrink_clk;
        needed -= shrink_clk;
    }

    // Stage 3: compact app slots & icon tiles on ultra-narrow viewports.
    if needed > max_dock_w {
        pad_x = 4;
        sep_pad = 4;
        app_gap = 2;
        tile_gap = 2;
        needed = calc_needed(pad_x, app_size, app_gap, sep_pad, tile_gap, clock_w, net_w, audio_w, shield_w);
        if needed > max_dock_w {
            let fixed = pad_x * 2 + sep_pad * 2 + 1 + (app_count - 1) * app_gap + tile_gap * 3;
            let avail_items = max_dock_w.saturating_sub(fixed);
            let cur_items = app_count * app_size + clock_w + net_w + audio_w + shield_w;
            if cur_items > 0 && avail_items < cur_items {
                app_size = ((app_size * avail_items) / cur_items).max(16);
                clock_w = ((clock_w * avail_items) / cur_items).max(24);
                net_w = ((net_w * avail_items) / cur_items).max(20);
                audio_w = ((audio_w * avail_items) / cur_items).max(18);
                shield_w = ((shield_w * avail_items) / cur_items).max(18);
            }
            needed = calc_needed(pad_x, app_size, app_gap, sep_pad, tile_gap, clock_w, net_w, audio_w, shield_w);
        }
    }

    let total_w = needed.min(max_dock_w);
    let dock_x = ((screen_w as i32) - (total_w as i32)) / 2;
    let dock_y = ((screen_h as i32) - (DOCK_H as i32) - BOTTOM_MARGIN).max(0);
    let dock = Rect::new(dock_x, dock_y, total_w, DOCK_H);
    let inner_right = dock.right() - (pad_x as i32).min((dock.w / 4) as i32);

    let clamp_slot = |x: i32, y: i32, w: u32, h: u32| -> Rect {
        if x >= inner_right {
            return Rect::EMPTY;
        }
        let rw = w.min((inner_right - x) as u32);
        Rect::new(x, y, rw, h)
    };

    let mut cur_x = dock.x + (pad_x as i32);
    let app_y = dock.y + ((DOCK_H.saturating_sub(app_size)) / 2) as i32;
    let mut apps = [Rect::EMPTY; 4];
    for slot in &mut apps {
        *slot = clamp_slot(cur_x, app_y, app_size, app_size);
        cur_x += (app_size + app_gap) as i32;
    }
    let mut extra_apps = [Rect::EMPTY; MAX_DOCK_EXTRA_APPS];
    for slot in extra_apps.iter_mut().take(extra_count) {
        *slot = clamp_slot(cur_x, app_y, app_size, app_size);
        cur_x += (app_size + app_gap) as i32;
    }
    // Remove trailing app_gap and add sep_pad
    cur_x = cur_x - (app_gap as i32) + (sep_pad as i32);
    let separator = clamp_slot(cur_x, dock.y + 12, 1, 24);
    cur_x += 1 + (sep_pad as i32);

    let tile_y = dock.y + ((DOCK_H - TILE_H) / 2) as i32;
    let clock = clamp_slot(cur_x, tile_y, clock_w, TILE_H);
    cur_x += (clock.w + tile_gap) as i32;

    let network = clamp_slot(cur_x, tile_y + 2, net_w, TILE_H - 4);
    cur_x += (network.w + tile_gap) as i32;

    let audio = clamp_slot(cur_x, tile_y, audio_w, TILE_H);
    cur_x += (audio.w + tile_gap) as i32;

    let shield = clamp_slot(cur_x, tile_y, shield_w, TILE_H);

    DockLayout { dock, apps, extra_apps, extra_count, separator, clock, network, audio, shield }
}

/// Render the floating bottom Telemetry Rail dock and append its nodes to `a11y`.
pub fn draw_dock(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    layout: &DockLayout,
    state: &DockState<'_>,
    a11y: &mut A11yTree,
) {
    draw_glass_panel(canvas, layout.dock, 12, th, true);

    let dock_id = a11y.push(A11yNode::new(0, Role::Dock, "Telemetry Rail", "", layout.dock));

    const APP_ICONS: [Icon; 4] = [Icon::Prism, Icon::Terminal, Icon::Files, Icon::Settings];
    const APP_NAMES: [&str; 4] = ["Command Prism", "Terminal", "Files", "Settings"];
    let hover_fill = if th.kind.is_dark() { th.surface_elevated.with_alpha(200) } else { th.surface_elevated.with_alpha(215) };
    let press_fill = th.accent_primary.with_alpha(if th.kind.is_dark() { 64 } else { 44 });

    for i in 0..4 {
        let r = layout.apps[i];
        let is_focused = state.focused_app == Some(i);
        let is_running = state.running[i];
        let is_hovered = state.hovered == Some(DockHover::App(i));
        let is_pressed = state.pressed == Some(DockHover::App(i));
        if is_pressed {
            fill_rounded_rect(canvas, r, 8.0, press_fill);
            stroke_rounded_rect(canvas, r, 8.0, 1.0, th.accent_primary);
        } else if is_focused {
            fill_rounded_rect(canvas, r, 8.0, th.accent_tint);
            if is_hovered {
                stroke_rounded_rect(canvas, r, 8.0, 1.0, th.accent_primary.with_alpha(180));
            }
        } else if is_hovered {
            fill_rounded_rect(canvas, r, 8.0, hover_fill);
            stroke_rounded_rect(canvas, r, 8.0, 1.0, th.divider_hairline);
        }
        let lift_y = if is_hovered && !is_pressed { -1 } else { 0 };
        let icon_rect = Rect::new(r.x + 8, r.y + 8 + lift_y, 20, 20);
        let icon_color = if is_focused || is_pressed || is_hovered { th.accent_primary } else { th.text_primary };
        draw_icon(canvas, APP_ICONS[i], icon_rect, icon_color);

        // 18x2 px active running indicator centered 3 px above dock bottom edge.
        if is_running || is_focused {
            let ind = Rect::new(r.x + ((r.w as i32 - 18) / 2), layout.dock.bottom() - 5, 18, 2);
            let ind_col = if is_focused { th.accent_primary } else { th.text_secondary };
            fill_rounded_rect(canvas, ind, 1.0, ind_col);
        }

        let mut flags = 0;
        if is_focused {
            flags |= STATE_SELECTED;
        }
        let val = if is_focused {
            "Focused"
        } else if is_running {
            "Running"
        } else {
            "Pinned"
        };
        a11y.push(
            A11yNode::new(dock_id, Role::Button, APP_NAMES[i], val, r).with_state(flags).with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
    }

    for i in 0..layout.extra_count.min(state.extra_apps.len()) {
        let r = layout.extra_apps[i];
        if r.is_empty() {
            continue;
        }
        let app = state.extra_apps[i];
        let is_focused = app.focused;
        let is_running = app.running;
        let is_hovered = state.hovered == Some(DockHover::ExtraApp(i));
        let is_pressed = state.pressed == Some(DockHover::ExtraApp(i));
        if is_pressed {
            fill_rounded_rect(canvas, r, 8.0, press_fill);
            stroke_rounded_rect(canvas, r, 8.0, 1.0, th.accent_primary);
        } else if is_focused {
            fill_rounded_rect(canvas, r, 8.0, th.accent_tint);
            if is_hovered {
                stroke_rounded_rect(canvas, r, 8.0, 1.0, th.accent_primary.with_alpha(180));
            }
        } else if is_hovered {
            fill_rounded_rect(canvas, r, 8.0, hover_fill);
            stroke_rounded_rect(canvas, r, 8.0, 1.0, th.divider_hairline);
        }
        let lift_y = if is_hovered && !is_pressed { -1 } else { 0 };
        let badge_size = r.w.min(r.h).saturating_sub(12).max(14);
        let badge = Rect::new(
            r.x + ((r.w as i32 - badge_size as i32) / 2),
            r.y + ((r.h as i32 - badge_size as i32) / 2) + lift_y,
            badge_size,
            badge_size,
        );
        let badge_fill = if is_focused || is_pressed { th.accent_primary } else { th.surface_elevated };
        let badge_border = if is_focused || is_hovered || is_pressed { th.accent_primary } else { th.divider_hairline };
        fill_rounded_rect_bordered(canvas, badge, 6.0, badge_fill, badge_border, 1.0);
        let initial_byte = app.name.bytes().find(|b| b.is_ascii_alphanumeric()).map(|b| b.to_ascii_uppercase()).unwrap_or(b'A');
        let initial_buf = [initial_byte];
        let initial_str = core::str::from_utf8(&initial_buf).unwrap_or("A");
        let (tw, th_px) = measure_text(FontFamily::Sans, 12, Weight::SemiBold, initial_str);
        let tx = badge.x + ((badge.w as i32 - tw as i32) / 2);
        let ty = badge.y + ((badge.h as i32 - th_px as i32) / 2);
        let glyph_col = if is_focused || is_pressed { th.text_on_accent } else { th.text_primary };
        draw_text(canvas, atlas, tx, ty, FontFamily::Sans, 12, Weight::SemiBold, glyph_col, initial_str);
        if is_running || is_focused {
            let ind = Rect::new(r.x + ((r.w as i32 - 18) / 2), layout.dock.bottom() - 5, 18, 2);
            let ind_col = if is_focused { th.accent_primary } else { th.text_secondary };
            fill_rounded_rect(canvas, ind, 1.0, ind_col);
        }
        let flags = if is_focused { STATE_SELECTED } else { 0 };
        let val = if is_focused {
            "Focused"
        } else if is_running {
            "Running"
        } else {
            "Installed"
        };
        a11y.push(A11yNode::new(dock_id, Role::Button, app.name, val, r).with_state(flags).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
    }

    // 1x24 px hairline separator
    canvas.blend_rect(layout.separator, th.divider_hairline);

    // 1. Clock Chip: 14 px SemiBold HM + stacked 9 px Medium MONTH / DAY
    let cr = layout.clock;
    let clock_hov = state.hovered == Some(DockHover::Clock);
    let clock_prs = state.pressed == Some(DockHover::Clock);
    let chip_fill = if clock_prs {
        press_fill
    } else if clock_hov {
        hover_fill
    } else {
        th.surface_elevated.with_alpha(if th.kind.is_dark() { 150 } else { 185 })
    };
    fill_rounded_rect_bordered(
        canvas,
        cr,
        8.0,
        chip_fill,
        if clock_hov || clock_prs { th.accent_primary } else { th.divider_hairline },
        1.0,
    );
    {
        let mut cc = canvas.with_clip(cr.inset(2));
        let (hm_w, hm_h) = measure_text(FontFamily::Sans, 14, Weight::SemiBold, state.clock_hm);
        let hm_x = cr.x + 8;
        let hm_y = cr.y + ((cr.h as i32 - hm_h as i32) / 2);
        draw_text(&mut cc, atlas, hm_x, hm_y, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, state.clock_hm);
        let date_x = hm_x + (hm_w as i32) + 6;
        if date_x + 10 < cr.right() {
            draw_text(&mut cc, atlas, date_x, cr.y + 4, FontFamily::Sans, 9, Weight::Medium, th.text_secondary, state.date_month);
            draw_text(&mut cc, atlas, date_x, cr.y + 15, FontFamily::Sans, 9, Weight::Medium, th.text_primary, state.date_day);
        }
    }
    a11y.push(
        A11yNode::new(dock_id, Role::Button, "Clock", format!("{} {} {}", state.clock_hm, state.date_month, state.date_day), cr)
            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );

    // 2. Network Pill: 6 px status dot + 12 px Medium label
    let nr = layout.network;
    let net_hov = state.hovered == Some(DockHover::Network);
    let net_prs = state.pressed == Some(DockHover::Network);
    let pill_fill = if net_prs {
        press_fill
    } else if state.net_up {
        th.status_ok_tint
    } else if net_hov {
        hover_fill
    } else {
        th.surface_elevated.with_alpha(if th.kind.is_dark() { 150 } else { 185 })
    };
    let dot_col = if state.net_up { th.status_ok } else { th.text_muted };
    let label_col = if state.net_up { th.status_ok } else { th.text_secondary };
    let net_border = if net_hov || net_prs { th.accent_primary } else { th.divider_hairline };
    draw_pill(canvas, nr, pill_fill, Some(net_border), None);
    fill_circle(canvas, (nr.x + 12) as f32, (nr.y as f32) + (nr.h as f32) * 0.5, 3.0, dot_col);
    let (_, nh) = measure_text(FontFamily::Sans, 12, Weight::Medium, state.net_label);
    let net_budget = nr.w.saturating_sub(28);
    if net_budget > 0 {
        draw_text_truncated(
            canvas,
            atlas,
            nr.x + 21,
            nr.y + ((nr.h as i32 - nh as i32) / 2),
            net_budget,
            FontFamily::Sans,
            12,
            Weight::Medium,
            label_col,
            state.net_label,
        );
    }
    a11y.push(
        A11yNode::new(
            dock_id,
            Role::Button,
            "Network",
            if state.net_up { format!("{} connected", state.net_label) } else { String::from("Offline") },
            nr,
        )
        .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );

    // 3. Audio Waveform: 5 crisp vertical rounded bars (2 px wide)
    let ar = layout.audio;
    let audio_hov = state.hovered == Some(DockHover::Audio);
    let audio_prs = state.pressed == Some(DockHover::Audio);
    if audio_prs {
        fill_rounded_rect(canvas, ar, 8.0, press_fill);
        stroke_rounded_rect(canvas, ar, 8.0, 1.0, th.accent_primary);
    } else if audio_hov {
        fill_rounded_rect(canvas, ar, 8.0, hover_fill);
        stroke_rounded_rect(canvas, ar, 8.0, 1.0, th.divider_hairline);
    }
    let bar_profiles: [u32; 5] = [55, 90, 100, 75, 45];
    let bars_total_w = 5 * 2 + 4 * 3; // 22 px
    let bx0 = ar.x + ((ar.w as i32 - bars_total_w) / 2);
    let cy = ar.y + (ar.h as i32) / 2;
    let vol_pct = if state.audio_muted { 0 } else { state.audio_pct.min(100) };
    for (idx, &profile) in bar_profiles.iter().enumerate() {
        let bh = if state.audio_muted { 3u32 } else { ((16 * vol_pct * profile) / 10_000).clamp(3, 16) };
        let bar_rect = Rect::new(bx0 + (idx as i32) * 5, cy - (bh as i32) / 2, 2, bh);
        let bar_col = if state.audio_muted {
            th.text_muted
        } else if audio_hov || audio_prs {
            th.accent_primary
        } else {
            th.text_primary
        };
        fill_rounded_rect(canvas, bar_rect, 1.0, bar_col);
    }
    a11y.push(
        A11yNode::new(
            dock_id,
            Role::Button,
            "Audio",
            if state.audio_muted { String::from("Muted") } else { format!("{}%", state.audio_pct.min(100)) },
            ar,
        )
        .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );

    // 4. Capability Shield + 14 px circular count badge
    let sr = layout.shield;
    let shield_hov = state.hovered == Some(DockHover::Shield);
    let shield_prs = state.pressed == Some(DockHover::Shield);
    if shield_prs {
        fill_rounded_rect(canvas, sr, 8.0, press_fill);
        stroke_rounded_rect(canvas, sr, 8.0, 1.0, th.accent_primary);
    } else if state.shield_open {
        fill_rounded_rect(canvas, sr, 8.0, th.accent_tint);
        if shield_hov {
            stroke_rounded_rect(canvas, sr, 8.0, 1.0, th.accent_primary);
        }
    } else if shield_hov {
        fill_rounded_rect(canvas, sr, 8.0, hover_fill);
        stroke_rounded_rect(canvas, sr, 8.0, 1.0, th.divider_hairline);
    }
    let shield_icon_rect = Rect::new(sr.x + 6, sr.y + 6, 20, 20);
    draw_icon(
        canvas,
        Icon::Shield,
        shield_icon_rect,
        if state.shield_open || shield_hov || shield_prs { th.accent_primary } else { th.text_primary },
    );
    if state.active_grants > 0 {
        let bcx = (sr.right() - 8) as f32;
        let bcy = (sr.y + 8) as f32;
        fill_circle(canvas, bcx, bcy, 7.0, th.accent_primary);
        let count_s = if state.active_grants > 9 { String::from("9+") } else { format!("{}", state.active_grants) };
        let (cw, ch) = measure_text(FontFamily::Sans, 9, Weight::SemiBold, &count_s);
        let badge_fg = th.text_on_accent;
        draw_text(
            canvas,
            atlas,
            (bcx as i32) - (cw as i32) / 2,
            (bcy as i32) - (ch as i32) / 2,
            FontFamily::Sans,
            9,
            Weight::SemiBold,
            badge_fg,
            &count_s,
        );
    }
    a11y.push(
        A11yNode::new(dock_id, Role::Button, "Active Capabilities", format!("{} grants", state.active_grants), sr)
            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );

    // 5. Floating frosted-glass tooltip pill above hovered dock item (suppressed when shield popover is open over shield).
    if let Some(hov) = state.hovered {
        let (anchor, tip): (Rect, String) = match hov {
            DockHover::App(i) if i < 4 => (layout.apps[i], String::from(APP_NAMES[i])),
            DockHover::ExtraApp(i) if i < layout.extra_count && i < state.extra_apps.len() => {
                (layout.extra_apps[i], String::from(state.extra_apps[i].name))
            }
            DockHover::Clock => (layout.clock, format!("{} {} {}", state.clock_hm, state.date_month, state.date_day)),
            DockHover::Network => {
                (layout.network, if state.net_up { format!("Network · {}", state.net_label) } else { String::from("Network · Offline") })
            }
            DockHover::Audio => (
                layout.audio,
                if state.audio_muted { String::from("Audio · Muted") } else { format!("Audio · {}%", state.audio_pct.min(100)) },
            ),
            DockHover::Shield if !state.shield_open => (layout.shield, format!("Capabilities · {} active", state.active_grants)),
            _ => (Rect::EMPTY, String::new()),
        };
        if !anchor.is_empty() && !tip.is_empty() {
            let (tw, th_px) = measure_text(FontFamily::Sans, 11, Weight::Medium, &tip);
            let pill_w = tw + 18;
            let pill_h: u32 = 24;
            let max_x = (canvas.width as i32) - (pill_w as i32) - 8;
            let pill_x = (anchor.x + (anchor.w as i32 - pill_w as i32) / 2).clamp(8, max_x.max(8));
            let pill_y = (layout.dock.y - (pill_h as i32) - 8).max(4);
            let tip_rect = Rect::new(pill_x, pill_y, pill_w, pill_h);
            draw_glass_panel(canvas, tip_rect, 8, th, false);
            draw_text(
                canvas,
                atlas,
                tip_rect.x + 9,
                tip_rect.y + ((tip_rect.h as i32 - th_px as i32) / 2),
                FontFamily::Sans,
                11,
                Weight::Medium,
                th.text_primary,
                &tip,
            );
        }
    }
}

/// Window header control button identifier for hover/pressed feedback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowHeaderButton {
    Minimize,
    Split,
    Expand,
    Close,
}

/// Interactive hit regions returned by [`draw_window_header`] and [`draw_window_header_v2`].
#[derive(Clone, Debug, Default)]
pub struct WindowHeaderHits {
    pub header: Rect,
    pub minimize: Rect,
    pub split: Rect,
    pub expand: Rect,
    pub close: Rect,
    pub tabs: Vec<Rect>,
    /// Accessibility node IDs of the window controls in the tree the header
    /// was drawn into (`0` when not drawn).
    pub a11y: WindowHeaderA11yIds,
}

/// Accessibility node IDs of the four window controls. Window actions are
/// dispatched by these IDs, never by node names an application can copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowHeaderA11yIds {
    pub minimize: u32,
    pub split: u32,
    pub expand: u32,
    pub close: u32,
}

impl WindowHeaderA11yIds {
    /// Which window control `node` is, if any. `0` never names a control.
    pub fn control(&self, node: u32) -> Option<WindowHeaderButton> {
        let is = |id: u32| id != 0 && id == node;
        if is(self.minimize) {
            Some(WindowHeaderButton::Minimize)
        } else if is(self.split) {
            Some(WindowHeaderButton::Split)
        } else if is(self.expand) {
            Some(WindowHeaderButton::Expand)
        } else if is(self.close) {
            Some(WindowHeaderButton::Close)
        } else {
            None
        }
    }
}

/// Copy the nodes [`draw_window_header_v2`] put in its own `header` tree into
/// `dst` under `parent`, and rewrite `hits.a11y` to the control IDs in `dst`.
/// Returns `(header id, dst id)` for every node, in header order.
pub fn graft_header_a11y(dst: &mut A11yTree, parent: u32, header: &A11yTree, hits: &mut WindowHeaderHits) -> Vec<(u32, u32)> {
    let mut id_map: Vec<(u32, u32)> = Vec::with_capacity(header.nodes().len());
    for node in header.nodes() {
        let mapped_parent =
            if node.parent == 0 { parent } else { id_map.iter().find(|&&(old, _)| old == node.parent).map_or(parent, |&(_, new)| new) };
        let new_id = dst.push(
            A11yNode::new(mapped_parent, node.role, node.name.clone(), node.value.clone(), node.bounds)
                .with_state(node.state_flags)
                .with_actions(node.actions),
        );
        id_map.push((node.id, new_id));
    }
    let remap = |old: u32| id_map.iter().find(|&&(o, _)| o == old).map_or(0, |&(_, new)| new);
    hits.a11y = WindowHeaderA11yIds {
        minimize: remap(hits.a11y.minimize),
        split: remap(hits.a11y.split),
        expand: remap(hits.a11y.expand),
        close: remap(hits.a11y.close),
    };
    id_map
}

/// Configuration and interactive state for [`draw_window_header_v2`].
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowHeaderOpts<'a> {
    pub title: &'a str,
    pub badge: Option<(&'a str, bool)>,
    pub tabs: &'a [&'a str],
    pub active_tab: usize,
    pub hovered_tab: Option<usize>,
    pub focused: bool,
    pub maximized_or_tiled: bool,
    pub hovered_btn: Option<WindowHeaderButton>,
    pub pressed_btn: Option<WindowHeaderButton>,
}

/// Draw a frosted-glass window header strip (`WINDOW_HEADER_H = 36 px` single-row or `68 px` tabbed)
/// with top-right controls `[minimize] [split] [expand/restore] [close]`, optional scope/status badge,
/// and horizontal tabs with `2 px` active underline.
#[allow(clippy::too_many_arguments)]
pub fn draw_window_header(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    rect: Rect,
    title: &str,
    badge_opt: Option<(&str, bool)>,
    tabs: &[&str],
    active_tab: usize,
    focused: bool,
    a11y: &mut A11yTree,
) -> WindowHeaderHits {
    draw_window_header_ex(canvas, atlas, th, rect, title, badge_opt, tabs, active_tab, None, focused, a11y)
}

/// Interactive variant of [`draw_window_header`] supporting hovered tab feedback.
#[allow(clippy::too_many_arguments)]
pub fn draw_window_header_ex(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    rect: Rect,
    title: &str,
    badge_opt: Option<(&str, bool)>,
    tabs: &[&str],
    active_tab: usize,
    hovered_tab: Option<usize>,
    focused: bool,
    a11y: &mut A11yTree,
) -> WindowHeaderHits {
    let opts = WindowHeaderOpts {
        title,
        badge: badge_opt,
        tabs,
        active_tab,
        hovered_tab,
        focused,
        maximized_or_tiled: false,
        hovered_btn: None,
        pressed_btn: None,
    };
    draw_window_header_v2(canvas, atlas, th, rect, &opts, a11y)
}

/// Full-featured frosted-glass window header supporting floating (`12 px`) vs maximized/tiled (`0 px`)
/// corner radius, 4 crisp controls (`minimize`, `split`, `expand`/`restore`, `close`) with hover/press
/// state, clear unfocused visual dimming, and zero conflicting outer border.
pub fn draw_window_header_v2(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    rect: Rect,
    opts: &WindowHeaderOpts<'_>,
    a11y: &mut A11yTree,
) -> WindowHeaderHits {
    let mut hits = WindowHeaderHits { header: rect, ..Default::default() };
    if rect.is_empty() {
        return hits;
    }

    let corner_r: u32 = if opts.maximized_or_tiled { 0 } else { 12 };
    {
        // Extend the rounded panel past the bottom while clipping to `rect` so floating
        // headers have sculpted top corners and a flush square bottom edge meeting the body,
        // without drawing a duplicate outer border that conflicts with the window frame.
        let mut hdr_canvas = canvas.with_clip(rect);
        let extended = Rect::new(rect.x, rect.y, rect.w, rect.h.saturating_add(corner_r));
        draw_glass_panel(&mut hdr_canvas, extended, corner_r, th, false);
    }
    // Bottom hairline separating header from content surface.
    canvas.blend_rect(Rect::new(rect.x + 1, rect.bottom() - 1, rect.w.saturating_sub(2), 1), th.divider_hairline);

    let header_id = a11y.push(A11yNode::new(0, Role::Panel, opts.title, if opts.focused { "Focused" } else { "Inactive" }, rect));

    let title_row_h: u32 = if opts.tabs.is_empty() { rect.h } else { 34.min(rect.h) };
    let ctrl_size: u32 = 24;
    let ctrl_gap: i32 = 4;
    let ctrl_y = rect.y + ((title_row_h as i32 - ctrl_size as i32) / 2);

    let close_x = rect.right() - 10 - (ctrl_size as i32);
    let expand_x = close_x - ctrl_gap - (ctrl_size as i32);
    let split_x = expand_x - ctrl_gap - (ctrl_size as i32);
    let min_x = split_x - ctrl_gap - (ctrl_size as i32);

    hits.minimize = Rect::new(min_x, ctrl_y, ctrl_size, ctrl_size);
    hits.split = Rect::new(split_x, ctrl_y, ctrl_size, ctrl_size);
    hits.expand = Rect::new(expand_x, ctrl_y, ctrl_size, ctrl_size);
    hits.close = Rect::new(close_x, ctrl_y, ctrl_size, ctrl_size);

    let base_ctrl_color = if opts.focused { th.text_secondary } else { th.text_muted };
    let draw_ctrl = |canvas: &mut Canvas<'_>, btn: WindowHeaderButton, r: Rect, icon: Icon| {
        let is_pressed = opts.pressed_btn == Some(btn);
        let is_hovered = opts.hovered_btn == Some(btn);
        let fg = if btn == WindowHeaderButton::Close {
            if is_pressed {
                fill_rounded_rect(canvas, r, 6.0, th.status_danger);
                th.text_on_accent
            } else if is_hovered {
                fill_rounded_rect(canvas, r, 6.0, th.status_danger.with_alpha(44));
                th.status_danger
            } else {
                base_ctrl_color
            }
        } else if is_pressed {
            fill_rounded_rect(canvas, r, 6.0, th.accent_tint);
            th.accent_primary
        } else if is_hovered {
            fill_rounded_rect(canvas, r, 6.0, th.surface_elevated.with_alpha(200));
            th.text_primary
        } else {
            base_ctrl_color
        };
        draw_icon(canvas, icon, r.inset(5), fg);
    };

    let expand_icon = if opts.maximized_or_tiled { Icon::Restore } else { Icon::Expand };
    draw_ctrl(canvas, WindowHeaderButton::Minimize, hits.minimize, Icon::Minimize);
    draw_ctrl(canvas, WindowHeaderButton::Split, hits.split, Icon::Split);
    draw_ctrl(canvas, WindowHeaderButton::Expand, hits.expand, expand_icon);
    draw_ctrl(canvas, WindowHeaderButton::Close, hits.close, Icon::Close);

    // Title on left (visibly dimmed when unfocused while preserving WCAG AA)
    let title_x = rect.x + 14;
    let title_col = if opts.focused { th.text_primary } else { th.text_secondary };
    let (tw, th_px) = measure_text(FontFamily::Sans, 14, Weight::SemiBold, opts.title);
    let max_title_w = (min_x - title_x - 12).max(24) as u32;
    let title_y = rect.y + ((title_row_h as i32 - th_px as i32) / 2);
    draw_text_truncated(canvas, atlas, title_x, title_y, max_title_w, FontFamily::Sans, 14, Weight::SemiBold, title_col, opts.title);

    // Optional capability/status badge beside title
    if let Some((badge_text, is_ok)) = opts.badge {
        let (bw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, badge_text);
        let pill_w = bw + 16;
        let pill_x = title_x + (tw.min(max_title_w) as i32) + 10;
        if pill_x + (pill_w as i32) + 8 <= min_x {
            let pill_r = Rect::new(pill_x, rect.y + ((title_row_h as i32 - 20) / 2), pill_w, 20);
            let (fill, fg) = if is_ok {
                (th.status_ok_tint, th.status_ok)
            } else {
                (th.surface_elevated, if opts.focused { th.text_secondary } else { th.text_muted })
            };
            draw_pill(canvas, pill_r, fill, None, Some((atlas, badge_text, fg)));
        }
    }

    hits.a11y.minimize = a11y
        .push(A11yNode::new(header_id, Role::Button, "Minimize Window", "", hits.minimize).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
    hits.a11y.split =
        a11y.push(A11yNode::new(header_id, Role::Button, "Tile Window", "", hits.split).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
    hits.a11y.expand = a11y.push(
        A11yNode::new(header_id, Role::Button, if opts.maximized_or_tiled { "Restore Window" } else { "Expand Window" }, "", hits.expand)
            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );
    hits.a11y.close =
        a11y.push(A11yNode::new(header_id, Role::Button, "Close Window", "", hits.close).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));

    // Horizontal tab strip (second row when tabs is non-empty)
    if !opts.tabs.is_empty() && rect.h > title_row_h + 4 {
        let tab_bar = Rect::new(rect.x + 1, rect.y + (title_row_h as i32), rect.w.saturating_sub(2), rect.h - title_row_h - 1);
        canvas.blend_rect(Rect::new(tab_bar.x, tab_bar.y, tab_bar.w, 1), th.divider_hairline);
        let tab_list_id = a11y.push(A11yNode::new(header_id, Role::TabList, "Window Tabs", "", tab_bar));

        let mut tx = tab_bar.x + 14;
        for (i, &label) in opts.tabs.iter().enumerate() {
            let (lw, lh) = measure_text(FontFamily::Sans, 13, Weight::Medium, label);
            let tab_w = lw + 12;
            if tx + (tab_w as i32) > tab_bar.right() - 8 {
                break;
            }
            let tr = Rect::new(tx, tab_bar.y + 2, tab_w, tab_bar.h.saturating_sub(3));
            let is_active = i == opts.active_tab;
            let is_hovered = opts.hovered_tab == Some(i);
            if is_hovered && !is_active {
                let pill = Rect::new(tr.x, tr.y + 2, tr.w, tr.h.saturating_sub(4));
                fill_rounded_rect(canvas, pill, 6.0, th.surface_elevated.with_alpha(180));
            }
            let fg = if is_active {
                if opts.focused { th.text_primary } else { th.text_secondary }
            } else if is_hovered {
                th.text_primary
            } else {
                th.text_secondary
            };
            let ly = tr.y + ((tr.h as i32 - lh as i32) / 2);
            draw_text(canvas, atlas, tr.x + 6, ly, FontFamily::Sans, 13, Weight::Medium, fg, label);
            if is_active {
                let underline = Rect::new(tr.x + 4, tr.bottom() - 2, tr.w.saturating_sub(8), 2);
                let ind_col = if opts.focused { th.accent_primary } else { th.text_muted };
                fill_rounded_rect(canvas, underline, 1.0, ind_col);
            }
            hits.tabs.push(tr);
            a11y.push(
                A11yNode::new(tab_list_id, Role::Tab, label, if is_active { "Selected" } else { "" }, tr)
                    .with_state(if is_active { STATE_SELECTED } else { 0 })
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
            tx += (tab_w as i32) + 8; // 20 px visual text-to-text spacing (6+6+8)
        }
    }

    hits
}

/// One searchable result item inside the Command Prism overlay.
#[derive(Clone, Copy, Debug)]
pub struct PrismItem<'a> {
    pub category: &'a str,
    pub title: &'a str,
    pub subtitle: &'a str,
    pub icon: Icon,
}

/// Hit targets returned by [`draw_command_prism_hits`].
#[derive(Clone, Debug, Default)]
pub struct PrismHits {
    pub card: Rect,
    pub esc_rect: Rect,
    pub rows: Vec<Rect>,
}

/// Render the centered Command Prism (Spotlight) overlay and publish its `A11y` tree.
#[allow(clippy::too_many_arguments)]
pub fn draw_command_prism(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    screen_w: u32,
    screen_h: u32,
    query: &str,
    items: &[PrismItem<'_>],
    selected: usize,
    a11y: &mut A11yTree,
) -> Rect {
    draw_command_prism_hits(canvas, atlas, th, screen_w, screen_h, query, items, selected, a11y).card
}

/// Render Command Prism and return exact clickable/hoverable row hit rectangles.
#[allow(clippy::too_many_arguments)]
pub fn draw_command_prism_hits(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    screen_w: u32,
    screen_h: u32,
    query: &str,
    items: &[PrismItem<'_>],
    selected: usize,
    a11y: &mut A11yTree,
) -> PrismHits {
    let card_w = 560u32.min(screen_w.saturating_sub(32));
    let search_h: u32 = 56;
    let row_h: u32 = 42;
    let cat_h: u32 = 24;
    let footer_h: u32 = 32;

    // Cap visible rows so overlay always fits comfortably within 720p viewports.
    let max_items = items.len().min(7);
    let mut content_h: u32 = 8;
    let mut last_cat = "";
    for item in &items[..max_items] {
        if item.category != last_cat {
            content_h += cat_h;
            last_cat = item.category;
        }
        content_h += row_h;
    }
    if max_items == 0 {
        content_h += row_h;
    }
    content_h += 8;

    let card_h = (search_h + content_h + footer_h).min(screen_h.saturating_sub(96));
    let card_x = ((screen_w as i32) - (card_w as i32)) / 2;
    let card_y = ((screen_h as i32) / 5).min(((screen_h as i32) - (card_h as i32) - 80).max(16));
    let card = Rect::new(card_x, card_y, card_w, card_h);

    draw_glass_panel(canvas, card, 12, th, true);
    let dlg_id = a11y.push(A11yNode::new(0, Role::Dialog, "Command Prism", query, card).with_actions(ACTION_DISMISS));

    // Search input row
    let esc_rect = Rect::new(card.right() - 12 - 40, card.y + 17, 36, 22);
    let input_rect = Rect::new(card.x + 12, card.y + 8, (esc_rect.x - (card.x + 12) - 6).max(40) as u32, search_h - 16);
    draw_icon(canvas, Icon::Search, Rect::new(input_rect.x + 4, input_rect.y + 10, 20, 20), th.accent_primary);

    fill_rounded_rect_bordered(canvas, esc_rect, 6.0, th.surface_elevated, th.divider_hairline, 1.0);
    let (ew, eh) = measure_text(FontFamily::Sans, 11, Weight::Medium, "Esc");
    draw_text(
        canvas,
        atlas,
        esc_rect.x + ((esc_rect.w as i32 - ew as i32) / 2),
        esc_rect.y + ((esc_rect.h as i32 - eh as i32) / 2),
        FontFamily::Sans,
        11,
        Weight::Medium,
        th.text_muted,
        "Esc",
    );

    let text_x = input_rect.x + 34;
    let text_max_w = (input_rect.right() - text_x - 4).max(40) as u32;
    let (_, qh) = measure_text(FontFamily::Sans, 22, Weight::Regular, "Ag");
    let text_y = input_rect.y + ((input_rect.h as i32 - qh as i32) / 2);
    if query.is_empty() {
        draw_text_truncated(
            canvas,
            atlas,
            text_x,
            text_y,
            text_max_w,
            FontFamily::Sans,
            22,
            Weight::Regular,
            th.text_muted,
            "Search apps, files, capabilities...",
        );
    } else {
        let end_x =
            draw_text_truncated(canvas, atlas, text_x, text_y, text_max_w, FontFamily::Sans, 22, Weight::Regular, th.text_primary, query);
        // Subtle 2 px caret bar
        fill_rounded_rect(canvas, Rect::new(end_x + 2, text_y + 2, 2, qh.saturating_sub(4)), 1.0, th.accent_primary);
    }
    a11y.push(
        A11yNode::new(dlg_id, Role::TextInput, "Command Prism Search", query, input_rect)
            .with_state(STATE_FOCUSED)
            .with_actions(ACTION_FOCUS),
    );

    let divider_y = card.y + (search_h as i32);
    canvas.blend_rect(Rect::new(card.x + 1, divider_y, card.w.saturating_sub(2), 1), th.divider_hairline);

    let list_top = divider_y + 4;
    let list_bottom = card.bottom() - (footer_h as i32);
    let list_rect = Rect::new(card.x + 8, list_top, card.w.saturating_sub(16), (list_bottom - list_top).max(1) as u32);
    let list_id = a11y.push(A11yNode::new(dlg_id, Role::List, "Results", "", list_rect));

    let mut cur_y = list_top + 4;
    let mut prev_cat = "";
    let mut rows = Vec::new();
    if max_items == 0 {
        let msg = "No matching commands";
        let (mw, mh) = measure_text(FontFamily::Sans, 13, Weight::Regular, msg);
        let mx = list_rect.x + ((list_rect.w as i32 - mw as i32) / 2).max(12);
        let my = list_rect.y + ((list_rect.h as i32 - mh as i32) / 2);
        draw_text_truncated(
            canvas,
            atlas,
            mx,
            my,
            list_rect.w.saturating_sub(24),
            FontFamily::Sans,
            13,
            Weight::Regular,
            th.text_muted,
            msg,
        );
    }
    for (idx, item) in items[..max_items].iter().enumerate() {
        if item.category != prev_cat {
            if cur_y + (cat_h as i32) > list_bottom {
                break;
            }
            let cat_upper: String = item.category.chars().map(|c| c.to_ascii_uppercase()).collect();
            draw_text(canvas, atlas, list_rect.x + 12, cur_y + 6, FontFamily::Sans, 11, Weight::SemiBold, th.text_muted, &cat_upper);
            cur_y += cat_h as i32;
            prev_cat = item.category;
        }
        if cur_y + (row_h as i32) > list_bottom {
            break;
        }
        let rr = Rect::new(list_rect.x + 4, cur_y, list_rect.w.saturating_sub(8), row_h - 2);
        let is_sel = idx == selected;
        if is_sel {
            fill_rounded_rect(canvas, rr, 8.0, th.accent_tint);
            fill_rounded_rect(canvas, Rect::new(rr.x + 2, rr.y + 7, 3, rr.h.saturating_sub(14)), 1.5, th.accent_primary);
        }
        draw_icon(canvas, item.icon, Rect::new(rr.x + 12, rr.y + 11, 18, 18), if is_sel { th.accent_primary } else { th.text_secondary });

        let label_x = rr.x + 40;
        let right_pad = if is_sel { 64 } else { 12 };
        let avail_w = (rr.right() - right_pad - label_x).max(40) as u32;
        draw_text_truncated(canvas, atlas, label_x, rr.y + 5, avail_w, FontFamily::Sans, 13, Weight::Medium, th.text_primary, item.title);
        draw_text_truncated(
            canvas,
            atlas,
            label_x,
            rr.y + 22,
            avail_w,
            FontFamily::Sans,
            11,
            Weight::Regular,
            th.text_secondary,
            item.subtitle,
        );

        if is_sel {
            let enter_rect = Rect::new(rr.right() - 52, rr.y + 9, 44, 22);
            fill_rounded_rect(canvas, enter_rect, 6.0, th.surface_elevated);
            stroke_rounded_rect(canvas, enter_rect, 6.0, 1.0, th.divider_hairline);
            let (kw, kh) = measure_text(FontFamily::Sans, 11, Weight::Medium, "Enter");
            draw_text(
                canvas,
                atlas,
                enter_rect.x + ((enter_rect.w as i32 - kw as i32) / 2),
                enter_rect.y + ((enter_rect.h as i32 - kh as i32) / 2),
                FontFamily::Sans,
                11,
                Weight::Medium,
                th.text_secondary,
                "Enter",
            );
        }

        rows.push(rr);
        a11y.push(
            A11yNode::new(list_id, Role::ListItem, item.title, item.subtitle, rr)
                .with_state(if is_sel { STATE_SELECTED } else { 0 })
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        cur_y += row_h as i32;
    }

    a11y.push(A11yNode::new(dlg_id, Role::Button, "Dismiss Command Prism", "Esc", esc_rect).with_actions(ACTION_ACTIVATE | ACTION_DISMISS));

    // Footer hint strip (strictly clipped/truncated to card width)
    canvas.blend_rect(Rect::new(card.x + 1, list_bottom, card.w.saturating_sub(2), 1), th.divider_hairline);
    draw_text_truncated(
        canvas,
        atlas,
        card.x + 16,
        list_bottom + 9,
        card.w.saturating_sub(32),
        FontFamily::Sans,
        11,
        Weight::Regular,
        th.text_muted,
        "Up/Down select   Enter launch   Esc dismiss",
    );

    PrismHits { card, esc_rect, rows }
}

/// View model for one active capability grant displayed in the Capability Shield popover.
#[derive(Clone, Copy, Debug)]
pub struct CapGrantView<'a> {
    pub grant_id: u64,
    pub app_name: &'a str,
    pub scope_label: &'a str,
    pub revocable: bool,
}

/// Hit targets returned by [`draw_cap_popover`] and [`draw_cap_popover_scrollable`].
#[derive(Clone, Debug, Default)]
pub struct PopoverHits {
    pub bounds: Rect,
    pub revoke_buttons: Vec<(u64, Rect)>,
    pub scrollbar_rect: Rect,
}

/// Render the Capability Shield popover anchored `8 px` above `dock_top_y`, showing active
/// grants with clickable `Revoke` controls, and publish its `A11y` tree.
#[allow(clippy::too_many_arguments)]
pub fn draw_cap_popover(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    anchor_x: i32,
    dock_top_y: i32,
    grants: &[CapGrantView<'_>],
    hovered_revoke: Option<usize>,
    a11y: &mut A11yTree,
) -> PopoverHits {
    let mut scrollbar = ScrollbarState::new(0, 0);
    draw_cap_popover_scrollable(canvas, atlas, th, anchor_x, dock_top_y, grants, hovered_revoke, &mut scrollbar, a11y)
}

/// Scrollable Capability Shield popover supporting arbitrarily many active grants (`> 6`)
/// via a proportional [`ScrollbarState`], with exact `hovered_revoke` button indexing.
#[allow(clippy::too_many_arguments)]
pub fn draw_cap_popover_scrollable(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    anchor_x: i32,
    dock_top_y: i32,
    grants: &[CapGrantView<'_>],
    hovered_revoke: Option<usize>,
    scrollbar: &mut ScrollbarState,
    a11y: &mut A11yTree,
) -> PopoverHits {
    let pop_w: u32 = 344.min(canvas.width.saturating_sub(32));
    let header_h: u32 = 42;
    let row_h: u32 = 46;
    let visible_slots = grants.len().min(6);
    let rows_h = if visible_slots == 0 { 44 } else { (visible_slots as u32) * row_h };
    let pop_h = header_h + rows_h + 12;

    let max_x = (canvas.width as i32) - (pop_w as i32) - 16;
    let pop_x = (anchor_x - (pop_w as i32) + 32).clamp(16, max_x.max(16));
    let pop_y = (dock_top_y - 8 - (pop_h as i32)).max(16);
    let bounds = Rect::new(pop_x, pop_y, pop_w, pop_h);

    draw_glass_panel(canvas, bounds, 12, th, true);

    let pop_id = a11y.push(
        A11yNode::new(0, Role::Popover, "Active Capabilities", format!("{} grants", grants.len()), bounds).with_actions(ACTION_DISMISS),
    );

    // Header row
    draw_icon(canvas, Icon::Shield, Rect::new(bounds.x + 14, bounds.y + 12, 18, 18), th.accent_primary);
    draw_text(canvas, atlas, bounds.x + 38, bounds.y + 12, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, "Active Capabilities");

    let count_label = format!("{} active", grants.len());
    let (cw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &count_label);
    let pill_w = cw + 14;
    let pill_r = Rect::new(bounds.right() - 14 - (pill_w as i32), bounds.y + 11, pill_w, 20);
    draw_pill(canvas, pill_r, th.status_ok_tint, None, Some((atlas, &count_label, th.status_ok)));

    canvas.blend_rect(Rect::new(bounds.x + 1, bounds.y + (header_h as i32), bounds.w.saturating_sub(2), 1), th.divider_hairline);

    let content_h = (grants.len() as u32).saturating_mul(row_h);
    scrollbar.set_metrics(content_h, rows_h);

    let mut hits = PopoverHits { bounds, revoke_buttons: Vec::new(), scrollbar_rect: Rect::EMPTY };

    if grants.is_empty() {
        draw_text(
            canvas,
            atlas,
            bounds.x + 16,
            bounds.y + (header_h as i32) + 14,
            FontFamily::Sans,
            13,
            Weight::Regular,
            th.text_secondary,
            "No revocable user grants active.",
        );
        return hits;
    }

    let list_top = bounds.y + (header_h as i32) + 6;
    let has_sb = scrollbar.is_visible();
    let sb_reserve: u32 = if has_sb { 12 } else { 0 };
    let list_viewport = Rect::new(bounds.x + 4, list_top, bounds.w.saturating_sub(8 + sb_reserve), rows_h);

    if has_sb {
        hits.scrollbar_rect = Rect::new(bounds.right() - 12, list_top + 2, 6, rows_h.saturating_sub(4));
        draw_scrollbar(canvas, hits.scrollbar_rect, scrollbar, th);
    }

    let scroll_y = scrollbar.offset as i32;
    let mut clipped = canvas.with_clip(list_viewport);
    for (idx, grant) in grants.iter().enumerate() {
        let ry = list_top + (idx as i32) * (row_h as i32) - scroll_y;
        if ry + (row_h as i32) <= list_viewport.y || ry >= list_viewport.bottom() {
            continue;
        }
        let row_rect = Rect::new(bounds.x + 10, ry, bounds.w.saturating_sub(20 + sb_reserve), row_h - 4);
        if idx > 0 {
            clipped.blend_rect(Rect::new(bounds.x + 14, ry - 2, bounds.w.saturating_sub(28 + sb_reserve), 1), th.divider_hairline);
        }

        let btn_w: u32 = 66;
        let btn_h: u32 = 26;
        let btn_rect =
            Rect::new(row_rect.right() - (btn_w as i32) - 2, row_rect.y + ((row_rect.h as i32 - btn_h as i32) / 2), btn_w, btn_h);
        let text_budget = (btn_rect.x - row_rect.x - 14).max(40) as u32;

        draw_text_truncated(
            &mut clipped,
            atlas,
            row_rect.x + 4,
            row_rect.y + 4,
            text_budget,
            FontFamily::Sans,
            13,
            Weight::Medium,
            th.text_primary,
            grant.app_name,
        );
        draw_text_truncated(
            &mut clipped,
            atlas,
            row_rect.x + 4,
            row_rect.y + 22,
            text_budget,
            FontFamily::Mono,
            11,
            Weight::Regular,
            th.text_secondary,
            grant.scope_label,
        );

        let vis_btn = btn_rect.intersect(list_viewport);
        if grant.revocable {
            // Index into `hits.revoke_buttons` (NOT `grants`) so System grants never skew hover highlight.
            let rev_idx = hits.revoke_buttons.len();
            let hovered = hovered_revoke == Some(rev_idx);
            let fill = if hovered { th.status_danger } else { th.surface_elevated };
            let fg = if hovered { th.text_on_accent } else { th.status_danger };
            let border = if hovered { th.status_danger } else { th.divider_hairline };
            fill_rounded_rect_bordered(&mut clipped, btn_rect, 6.0, fill, border, 1.0);
            let (rw, rh) = measure_text(FontFamily::Sans, 11, Weight::Medium, "Revoke");
            draw_text(
                &mut clipped,
                atlas,
                btn_rect.x + ((btn_rect.w as i32 - rw as i32) / 2),
                btn_rect.y + ((btn_rect.h as i32 - rh as i32) / 2),
                FontFamily::Sans,
                11,
                Weight::Medium,
                fg,
                "Revoke",
            );
            if !vis_btn.is_empty() {
                hits.revoke_buttons.push((grant.grant_id, vis_btn));
                a11y.push(
                    A11yNode::new(pop_id, Role::Button, format!("Revoke {}", grant.app_name), grant.scope_label, vis_btn)
                        .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                );
            }
        } else {
            draw_pill(&mut clipped, btn_rect, th.surface_elevated, None, Some((atlas, "System", th.text_muted)));
            if !vis_btn.is_empty() {
                a11y.push(A11yNode::new(pop_id, Role::Badge, grant.app_name, grant.scope_label, vis_btn));
            }
        }
    }

    hits
}

/// Interactive hit targets returned by [`draw_audio_popover`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioPopoverHits {
    pub panel: Rect,
    pub slider_rect: Rect,
    pub mute_rect: Rect,
    pub settings_rect: Rect,
}

/// Render the Dock Audio Output popover anchored `8 px` above `dock_y` with a live volume
/// slider, mute toggle button, and Sound Settings shortcut.
#[allow(clippy::too_many_arguments)]
pub fn draw_audio_popover(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    anchor_x: i32,
    dock_y: i32,
    slider: &SliderState,
    muted: bool,
    mute_btn: &ButtonState,
    settings_btn: &ButtonState,
    a11y: &mut A11yTree,
) -> AudioPopoverHits {
    let pop_w: u32 = 276.min(canvas.width.saturating_sub(32));
    let pop_h: u32 = 136;
    let max_x = (canvas.width as i32) - (pop_w as i32) - 16;
    let pop_x = (anchor_x - (pop_w as i32) / 2).clamp(16, max_x.max(16));
    let pop_y = (dock_y - 8 - (pop_h as i32)).max(16);
    let panel = Rect::new(pop_x, pop_y, pop_w, pop_h);

    draw_glass_panel(canvas, panel, 12, th, true);

    let val_label = if muted { String::from("Muted") } else { format!("{}%", slider.value.min(100)) };
    let pop_id = a11y.push(A11yNode::new(0, Role::Popover, "Audio Output", &val_label, panel).with_actions(ACTION_DISMISS));

    let icon = if muted { Icon::VolumeMuted } else { Icon::Volume };
    draw_icon(canvas, icon, Rect::new(panel.x + 14, panel.y + 13, 18, 18), if muted { th.text_muted } else { th.accent_primary });
    draw_text(canvas, atlas, panel.x + 38, panel.y + 13, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, "Audio Output");

    let (vw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &val_label);
    let pill_w = vw + 14;
    let pill_r = Rect::new(panel.right() - 14 - (pill_w as i32), panel.y + 12, pill_w, 20);
    let (pf, pfg) = if muted { (th.surface_elevated, th.text_muted) } else { (th.accent_tint, th.accent_primary) };
    draw_pill(canvas, pill_r, pf, None, Some((atlas, &val_label, pfg)));

    canvas.blend_rect(Rect::new(panel.x + 1, panel.y + 42, panel.w.saturating_sub(2), 1), th.divider_hairline);

    let slider_rect = Rect::new(panel.x + 14, panel.y + 54, panel.w.saturating_sub(28), 26);
    draw_slider(canvas, slider_rect, slider, th, !muted, false);
    a11y.push(A11yNode::new(pop_id, Role::Slider, "Master Volume", &val_label, slider_rect).with_actions(ACTION_FOCUS));

    let btn_y = panel.bottom() - 42;
    let gap: u32 = 8;
    let inner_w = panel.w.saturating_sub(28);
    let mute_w = (inner_w / 2).saturating_sub(gap / 2);
    let set_w = inner_w.saturating_sub(mute_w + gap);
    let mute_rect = Rect::new(panel.x + 14, btn_y, mute_w, 28);
    let settings_rect = Rect::new(mute_rect.right() + (gap as i32), btn_y, set_w, 28);

    let mute_label = if muted { "Unmute" } else { "Mute" };
    draw_button(
        canvas,
        atlas,
        mute_rect,
        mute_label,
        Some(if muted { Icon::Volume } else { Icon::VolumeMuted }),
        if muted { ButtonStyle::Primary } else { ButtonStyle::Secondary },
        mute_btn,
        true,
        false,
        th,
    );
    draw_button(canvas, atlas, settings_rect, "Settings", Some(Icon::Settings), ButtonStyle::Secondary, settings_btn, true, false, th);

    a11y.push(A11yNode::new(pop_id, Role::Button, mute_label, "", mute_rect).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
    a11y.push(A11yNode::new(pop_id, Role::Button, "Sound Settings", "", settings_rect).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));

    AudioPopoverHits { panel, slider_rect, mute_rect, settings_rect }
}

/// Interactive hit targets returned by [`draw_clock_popover`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockPopoverHits {
    pub panel: Rect,
    pub theme_rect: Rect,
}

/// Render the Dock Clock & Theme popover anchored `8 px` above `dock_y`.
#[allow(clippy::too_many_arguments)]
pub fn draw_clock_popover(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    anchor_x: i32,
    dock_y: i32,
    clock_hm: &str,
    date_short: &str,
    uptime_label: &str,
    dark_theme: bool,
    theme_btn: &ButtonState,
    a11y: &mut A11yTree,
) -> ClockPopoverHits {
    let pop_w: u32 = 248.min(canvas.width.saturating_sub(32));
    let pop_h: u32 = 152;
    let max_x = (canvas.width as i32) - (pop_w as i32) - 16;
    let pop_x = (anchor_x - (pop_w as i32) / 2).clamp(16, max_x.max(16));
    let pop_y = (dock_y - 8 - (pop_h as i32)).max(16);
    let panel = Rect::new(pop_x, pop_y, pop_w, pop_h);

    draw_glass_panel(canvas, panel, 12, th, true);

    let pop_id = a11y.push(
        A11yNode::new(0, Role::Popover, "Clock & Appearance", format!("{clock_hm} · {date_short}"), panel).with_actions(ACTION_DISMISS),
    );

    draw_text_truncated(
        canvas,
        atlas,
        panel.x + 16,
        panel.y + 12,
        panel.w.saturating_sub(32),
        FontFamily::Sans,
        28,
        Weight::Light,
        th.text_primary,
        clock_hm,
    );
    draw_text_truncated(
        canvas,
        atlas,
        panel.x + 16,
        panel.y + 46,
        panel.w.saturating_sub(32),
        FontFamily::Sans,
        13,
        Weight::Medium,
        th.text_secondary,
        date_short,
    );

    canvas.blend_rect(Rect::new(panel.x + 1, panel.y + 72, panel.w.saturating_sub(2), 1), th.divider_hairline);

    draw_text(canvas, atlas, panel.x + 16, panel.y + 82, FontFamily::Sans, 11, Weight::Medium, th.text_muted, "UPTIME");
    let (uw, _) = measure_text(FontFamily::Mono, 11, Weight::Regular, uptime_label);
    let ux = (panel.right() - 16 - (uw as i32)).max(panel.x + 76);
    draw_text_truncated(
        canvas,
        atlas,
        ux,
        panel.y + 82,
        (panel.right() - 16 - ux).max(20) as u32,
        FontFamily::Mono,
        11,
        Weight::Regular,
        th.text_primary,
        uptime_label,
    );

    let theme_rect = Rect::new(panel.x + 14, panel.bottom() - 44, panel.w.saturating_sub(28), 30);
    let btn_label = if dark_theme { "Daylight Quartz" } else { "Dark Prism" };
    let btn_icon = if dark_theme { Icon::Sun } else { Icon::Moon };
    draw_button(canvas, atlas, theme_rect, btn_label, Some(btn_icon), ButtonStyle::Secondary, theme_btn, true, false, th);
    a11y.push(A11yNode::new(pop_id, Role::Button, btn_label, "", theme_rect).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));

    ClockPopoverHits { panel, theme_rect }
}

/// Interactive hit targets returned by [`draw_network_popover`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkPopoverHits {
    pub panel: Rect,
    pub settings_rect: Rect,
}

/// Render the Dock Network status popover anchored `8 px` above `dock_y`.
#[allow(clippy::too_many_arguments)]
pub fn draw_network_popover(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    anchor_x: i32,
    dock_y: i32,
    net_label: &str,
    net_up: bool,
    settings_btn: &ButtonState,
    a11y: &mut A11yTree,
) -> NetworkPopoverHits {
    let pop_w: u32 = 256.min(canvas.width.saturating_sub(32));
    let pop_h: u32 = 128;
    let max_x = (canvas.width as i32) - (pop_w as i32) - 16;
    let pop_x = (anchor_x - (pop_w as i32) / 2).clamp(16, max_x.max(16));
    let pop_y = (dock_y - 8 - (pop_h as i32)).max(16);
    let panel = Rect::new(pop_x, pop_y, pop_w, pop_h);

    draw_glass_panel(canvas, panel, 12, th, true);

    let status_text = if net_up { "Connected" } else { "Offline" };
    let pop_id = a11y.push(A11yNode::new(0, Role::Popover, "Network", status_text, panel).with_actions(ACTION_DISMISS));

    let dot_col = if net_up { th.status_ok } else { th.text_muted };
    fill_circle(canvas, (panel.x + 20) as f32, (panel.y + 22) as f32, 4.0, dot_col);
    draw_text(canvas, atlas, panel.x + 32, panel.y + 13, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, "Network");

    let (sw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, status_text);
    let pill_w = sw + 14;
    let pill_r = Rect::new(panel.right() - 14 - (pill_w as i32), panel.y + 12, pill_w, 20);
    let (pf, pfg) = if net_up { (th.status_ok_tint, th.status_ok) } else { (th.surface_elevated, th.text_muted) };
    draw_pill(canvas, pill_r, pf, None, Some((atlas, status_text, pfg)));

    canvas.blend_rect(Rect::new(panel.x + 1, panel.y + 42, panel.w.saturating_sub(2), 1), th.divider_hairline);

    draw_text(canvas, atlas, panel.x + 16, panel.y + 54, FontFamily::Sans, 11, Weight::Medium, th.text_muted, "LINK");
    let link_str = if net_label.is_empty() { "Unavailable" } else { net_label };
    let (lw, _) = measure_text(FontFamily::Mono, 12, Weight::Regular, link_str);
    let lx = (panel.right() - 16 - (lw as i32)).max(panel.x + 64);
    draw_text_truncated(
        canvas,
        atlas,
        lx,
        panel.y + 53,
        (panel.right() - 16 - lx).max(20) as u32,
        FontFamily::Mono,
        12,
        Weight::Regular,
        th.text_primary,
        link_str,
    );

    let settings_rect = Rect::new(panel.x + 14, panel.bottom() - 42, panel.w.saturating_sub(28), 28);
    draw_button(
        canvas,
        atlas,
        settings_rect,
        "Network Settings",
        Some(Icon::Settings),
        ButtonStyle::Secondary,
        settings_btn,
        true,
        false,
        th,
    );
    a11y.push(A11yNode::new(pop_id, Role::Button, "Network Settings", "", settings_rect).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));

    NetworkPopoverHits { panel, settings_rect }
}

/// Interactive hit targets returned by [`draw_login_card`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoginHits {
    pub card: Rect,
    pub pass_input: Rect,
    pub submit_btn: Rect,
    pub theme_toggle: Rect,
}

/// Interactive hover/press visual feedback state for [`draw_login_card_interactive`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoginInteraction {
    pub hovered_submit: bool,
    pub pressed_submit: bool,
    pub hovered_theme: bool,
    pub hovered_input: bool,
}

/// Which control currently holds keyboard focus on the Login screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoginFocus {
    #[default]
    Passphrase,
    Submit,
    ThemeToggle,
}

/// Render the Silica OS Login screen: `56 px` Light clock, centered `12 px` frosted-glass
/// Prism card, passphrase input, `Measured Boot · TPM2 Verified` pill, and live theme toggle.
#[allow(clippy::too_many_arguments)]
pub fn draw_login_card(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    screen_w: u32,
    screen_h: u32,
    clock_hm: &str,
    date_str: &str,
    user: &str,
    pass_len: usize,
    tpm_verified: bool,
    error_msg: Option<&str>,
    dark: bool,
    a11y: &mut A11yTree,
) -> LoginHits {
    draw_login_card_interactive(
        canvas,
        atlas,
        th,
        screen_w,
        screen_h,
        clock_hm,
        date_str,
        user,
        pass_len,
        tpm_verified,
        error_msg,
        dark,
        LoginInteraction::default(),
        a11y,
    )
}

/// Interactive variant of [`draw_login_card`] with hover and press feedback on controls,
/// fixed card height (reserving the error slot), danger error ring, and focus ring.
#[allow(clippy::too_many_arguments)]
pub fn draw_login_card_interactive(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    screen_w: u32,
    screen_h: u32,
    clock_hm: &str,
    date_str: &str,
    user: &str,
    pass_len: usize,
    tpm_verified: bool,
    error_msg: Option<&str>,
    dark: bool,
    ui: LoginInteraction,
    a11y: &mut A11yTree,
) -> LoginHits {
    // Infer focus control from `a11y.focused_id()` (1 = ThemeToggle, 4 = Submit, else Passphrase).
    let focused = match a11y.focused_id() {
        Some(1) => LoginFocus::ThemeToggle,
        Some(4) => LoginFocus::Submit,
        _ => LoginFocus::Passphrase,
    };
    draw_login_card_v2(
        canvas,
        atlas,
        th,
        screen_w,
        screen_h,
        clock_hm,
        date_str,
        user,
        pass_len,
        tpm_verified,
        error_msg,
        dark,
        ui,
        focused,
        a11y,
    )
}

/// Full-featured Login screen renderer with explicit keyboard focus target [`LoginFocus`],
/// constant card height (error message never shifts the Submit button), danger error border,
/// and clean scrolled overflow handling for `> 20` passphrase characters.
#[allow(clippy::too_many_arguments)]
pub fn draw_login_card_v2(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    screen_w: u32,
    screen_h: u32,
    clock_hm: &str,
    date_str: &str,
    user: &str,
    pass_len: usize,
    tpm_verified: bool,
    error_msg: Option<&str>,
    dark: bool,
    ui: LoginInteraction,
    focused: LoginFocus,
    a11y: &mut A11yTree,
) -> LoginHits {
    draw_login_card_v3(
        canvas,
        atlas,
        th,
        screen_w,
        screen_h,
        clock_hm,
        date_str,
        user,
        pass_len,
        tpm_verified,
        error_msg,
        dark,
        ui,
        focused,
        false,
        a11y,
    )
}

/// Full-featured Login / first-boot account setup card renderer.
///
/// When `setup_mode` is `true`, no credential has been sealed on disk yet: the card prompts
/// the operator to choose an initial passphrase rather than unlocking an existing account.
#[allow(clippy::too_many_arguments)]
pub fn draw_login_card_v3(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    screen_w: u32,
    screen_h: u32,
    clock_hm: &str,
    date_str: &str,
    user: &str,
    pass_len: usize,
    tpm_verified: bool,
    error_msg: Option<&str>,
    dark: bool,
    ui: LoginInteraction,
    focused: LoginFocus,
    setup_mode: bool,
    a11y: &mut A11yTree,
) -> LoginHits {
    let heading = if setup_mode { "Create Local Passphrase" } else { user };
    let placeholder = if setup_mode { "Choose a passphrase" } else { "Enter passphrase" };
    let submit_label = if setup_mode { "Set Passphrase & Unlock" } else { "Unlock Session" };
    let dialog_title = if setup_mode { "First-Boot Setup" } else { "Session Login" };

    // Top-right live theme toggle button
    let theme_toggle = Rect::new((screen_w as i32) - 56, 20, 36, 36);
    draw_glass_panel(canvas, theme_toggle, 10, th, false);
    if ui.hovered_theme {
        fill_rounded_rect(canvas, theme_toggle, 10.0, th.accent_tint);
        stroke_rounded_rect(canvas, theme_toggle, 10.0, 1.5, th.accent_primary);
    }
    if focused == LoginFocus::ThemeToggle {
        stroke_rounded_rect(canvas, theme_toggle, 10.0, 2.0, th.focus_ring);
    }
    draw_icon(
        canvas,
        if dark { Icon::Sun } else { Icon::Moon },
        theme_toggle.inset(8),
        if ui.hovered_theme || focused == LoginFocus::ThemeToggle { th.accent_primary } else { th.text_primary },
    );
    a11y.push(
        A11yNode::new(0, Role::Toggle, "Theme Toggle", if dark { "Dark Prism" } else { "Daylight Quartz" }, theme_toggle)
            .with_state(if focused == LoginFocus::ThemeToggle { STATE_FOCUSED } else { 0 })
            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );

    // Reserve the 24 px error slot permanently so displaying an error never jumps the Submit button.
    const ERR_SLOT_H: u32 = 24;
    let card_w: u32 = 360.min(screen_w.saturating_sub(32));
    let card_h: u32 = 256 + ERR_SLOT_H;
    let clock_block_h: u32 = 96;
    let total_h = clock_block_h + 24 + card_h;
    let top_y = (((screen_h as i32) - (total_h as i32)) / 2).max(24);

    // 56 px Light Clock + Date above Prism card
    let (cw, ch) = measure_text(FontFamily::Sans, 56, Weight::Light, clock_hm);
    let clock_x = ((screen_w as i32) - (cw as i32)) / 2;
    draw_text(canvas, atlas, clock_x, top_y, FontFamily::Sans, 56, Weight::Light, th.text_primary, clock_hm);

    let (dw, _) = measure_text(FontFamily::Sans, 14, Weight::Regular, date_str);
    let date_x = ((screen_w as i32) - (dw as i32)) / 2;
    draw_text(canvas, atlas, date_x, top_y + (ch as i32) + 4, FontFamily::Sans, 14, Weight::Regular, th.text_secondary, date_str);

    // Centered 12 px frosted-glass Prism card
    let card_x = ((screen_w as i32) - (card_w as i32)) / 2;
    let card_y = top_y + (clock_block_h as i32) + 24;
    let card = Rect::new(card_x, card_y, card_w, card_h);
    draw_glass_panel(canvas, card, 12, th, true);

    let dlg_id = a11y.push(A11yNode::new(0, Role::Dialog, dialog_title, user, card));

    // Prism emblem + User / Setup header
    let emblem_rect = Rect::new(card.x + ((card.w as i32 - 36) / 2), card.y + 20, 36, 36);
    fill_rounded_rect(canvas, emblem_rect, 10.0, th.accent_tint);
    draw_icon(canvas, Icon::Prism, emblem_rect.inset(7), th.accent_primary);

    let (uw, _) = measure_text(FontFamily::Sans, 16, Weight::SemiBold, heading);
    draw_text_truncated(
        canvas,
        atlas,
        card.x + ((card.w as i32 - (uw.min(card.w.saturating_sub(48)) as i32)) / 2),
        card.y + 64,
        card.w.saturating_sub(48),
        FontFamily::Sans,
        16,
        Weight::SemiBold,
        th.text_primary,
        heading,
    );

    // Passphrase input (8 px inner radius + danger border on error + focus ring + >20 dot scrolling)
    let pass_input = Rect::new(card.x + 24, card.y + 98, card.w.saturating_sub(48), 38);
    let has_err = error_msg.is_some();
    let pass_focused = focused == LoginFocus::Passphrase;
    let (input_border, input_bw) = if has_err {
        (th.status_danger, 2.0)
    } else if pass_focused {
        (th.focus_ring, 2.0)
    } else if ui.hovered_input {
        (th.accent_primary, 1.5)
    } else {
        (th.glass_border, 1.0)
    };
    fill_rounded_rect_bordered(canvas, pass_input, 8.0, th.surface_primary, input_border, input_bw);
    draw_icon(
        canvas,
        Icon::Lock,
        Rect::new(pass_input.x + 10, pass_input.y + 11, 16, 16),
        if has_err { th.status_danger } else { th.text_muted },
    );

    let dots_clip = Rect::new(pass_input.x + 32, pass_input.y + 4, pass_input.w.saturating_sub(42), pass_input.h.saturating_sub(8));
    {
        let mut pc = canvas.with_clip(dots_clip);
        if pass_len == 0 {
            let (_, ph) = measure_text(FontFamily::Sans, 13, Weight::Regular, placeholder);
            draw_text_truncated(
                &mut pc,
                atlas,
                pass_input.x + 34,
                pass_input.y + ((pass_input.h as i32 - ph as i32) / 2),
                dots_clip.w.saturating_sub(4),
                FontFamily::Sans,
                13,
                Weight::Regular,
                th.text_muted,
                placeholder,
            );
            if pass_focused {
                fill_rounded_rect(&mut pc, Rect::new(pass_input.x + 33, pass_input.y + 10, 2, 18), 1.0, th.accent_primary);
            }
        } else {
            const DOT_STEP: i32 = 11;
            let max_visible = ((dots_clip.w.saturating_sub(14)) as i32 / DOT_STEP).max(1) as usize;
            let shown_dots = pass_len.min(max_visible);
            let cy = (pass_input.y as f32) + (pass_input.h as f32) * 0.5;
            let overflowed = pass_len > max_visible;
            let start_x = pass_input.x + 38;
            for i in 0..shown_dots {
                // Fade the leftmost 2 dots gently when > max_visible characters are scrolled left.
                let col = if overflowed && i == 0 {
                    th.text_primary.with_alpha(90)
                } else if overflowed && i == 1 {
                    th.text_primary.with_alpha(165)
                } else {
                    th.text_primary
                };
                fill_circle(&mut pc, (start_x + (i as i32) * DOT_STEP) as f32, cy, 3.2, col);
            }
            if pass_focused {
                let caret_x = (start_x + (shown_dots as i32) * DOT_STEP - 2).min(dots_clip.right() - 3);
                fill_rounded_rect(&mut pc, Rect::new(caret_x, pass_input.y + 10, 2, 18), 1.0, th.accent_primary);
            }
        }
    }
    a11y.push(
        A11yNode::new(dlg_id, Role::TextInput, "Passphrase", format!("{} characters", pass_len), pass_input)
            .with_state(if pass_focused { STATE_FOCUSED } else { 0 })
            .with_actions(ACTION_FOCUS),
    );

    // Reserved error message slot (constant vertical cadence whether Some or None)
    let err_y = pass_input.bottom() + 8;
    if let Some(err) = error_msg {
        let (ew, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, err);
        let max_err_w = card.w.saturating_sub(48);
        let ex = card.x + ((card.w as i32 - (ew.min(max_err_w) as i32)) / 2);
        draw_text_truncated(canvas, atlas, ex, err_y, max_err_w, FontFamily::Sans, 12, Weight::Medium, th.status_danger, err);
    }

    // Unlock / Setup button at a fixed Y position (8 px radius + WCAG AA tokens + focus ring)
    let submit_btn = Rect::new(card.x + 24, pass_input.bottom() + 12 + (ERR_SLOT_H as i32), card.w.saturating_sub(48), 36);
    let btn_fill = if ui.pressed_submit {
        th.accent_pressed
    } else if ui.hovered_submit {
        th.accent_hover
    } else {
        th.accent_primary
    };
    fill_rounded_rect(canvas, submit_btn, 8.0, btn_fill);
    if focused == LoginFocus::Submit {
        stroke_rounded_rect(canvas, submit_btn, 8.0, 2.0, th.focus_ring);
    } else if ui.hovered_submit && !ui.pressed_submit {
        stroke_rounded_rect(canvas, submit_btn, 8.0, 1.0, th.glass_rim_top);
    }
    let (sw, sh) = measure_text(FontFamily::Sans, 13, Weight::SemiBold, submit_label);
    draw_text(
        canvas,
        atlas,
        submit_btn.x + ((submit_btn.w as i32 - sw as i32) / 2),
        submit_btn.y + ((submit_btn.h as i32 - sh as i32) / 2),
        FontFamily::Sans,
        13,
        Weight::SemiBold,
        th.text_on_accent,
        submit_label,
    );
    a11y.push(
        A11yNode::new(dlg_id, Role::Button, submit_label, "", submit_btn)
            .with_state(if focused == LoginFocus::Submit { STATE_FOCUSED } else { 0 })
            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );

    // Measured Boot · TPM2 Verified status pill
    let tpm_text = if tpm_verified { "Measured Boot · TPM2 Verified" } else { "Measured Boot · Unverified" };
    let (tw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, tpm_text);
    let pill_w = (tw + 28).min(card.w.saturating_sub(32));
    let pill_rect = Rect::new(card.x + ((card.w as i32 - pill_w as i32) / 2), submit_btn.bottom() + 18, pill_w, 24);
    let (p_fill, p_fg) = if tpm_verified { (th.status_ok_tint, th.status_ok) } else { (th.surface_elevated, th.status_warn) };
    draw_pill(canvas, pill_rect, p_fill, None, None);
    fill_circle(canvas, (pill_rect.x + 11) as f32, (pill_rect.y as f32) + 12.0, 3.0, p_fg);
    let (_, th_p) = measure_text(FontFamily::Sans, 11, Weight::Medium, tpm_text);
    draw_text_truncated(
        canvas,
        atlas,
        pill_rect.x + 20,
        pill_rect.y + ((pill_rect.h as i32 - th_p as i32) / 2),
        pill_rect.w.saturating_sub(26),
        FontFamily::Sans,
        11,
        Weight::Medium,
        p_fg,
        tpm_text,
    );
    a11y.push(A11yNode::new(dlg_id, Role::Badge, "Boot Attestation", tpm_text, pill_rect));

    LoginHits { card, pass_input, submit_btn, theme_toggle }
}
