//! Silica OS desktop chrome: mineral-caustic wallpapers, bottom Telemetry Rail dock,
//! frosted-glass window headers, Command Prism overlay, Capability Shield popover,
//! and 8 px Prism Login card.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::a11y::{A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DISMISS, ACTION_FOCUS, Role, STATE_FOCUSED, STATE_SELECTED};
use crate::blur::draw_glass_panel;
use crate::draw::{Icon, draw_icon, draw_pill, fill_circle, fill_rounded_rect, stroke_rounded_rect};
use crate::font::{FontFamily, GlyphAtlas, Weight, draw_text, draw_text_truncated, measure_text};
use crate::gamma::{Canvas, Rect, dither_bgra};
use crate::math::{cos_f32, sin_f32};
use crate::tokens::{Color, Theme, ThemeKind, theme};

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

/// Interactive item currently hovered or pressed in the bottom Telemetry Rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DockHover {
    App(usize),
    Browser,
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
    /// Whether the optional Browser app slot is shown in the Dock.
    pub browser_available: bool,
    /// Whether a Browser window is currently open.
    pub browser_running: bool,
    /// Whether a Browser window currently has focus.
    pub browser_focused: bool,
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
            browser_available: false,
            browser_running: false,
            browser_focused: false,
        }
    }
}

/// Computed hit-target rectangles for every interactive element of the bottom Telemetry Rail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DockLayout {
    pub dock: Rect,
    /// App slots: `[Prism, Terminal, Files, Settings]`.
    pub apps: [Rect; 4],
    /// Optional 5th app slot (`Browser`), `Rect::EMPTY` when `browser_available == false`.
    pub browser: Rect,
    pub separator: Rect,
    pub clock: Rect,
    pub network: Rect,
    pub audio: Rect,
    pub shield: Rect,
}

/// Compute exact golden proportions for the floating bottom Telemetry Rail (`48 px` tall,
/// floating `16 px` above bottom screen edge, centered horizontally).
pub fn layout_dock(screen_w: u32, screen_h: u32, state: &DockState<'_>) -> DockLayout {
    const DOCK_H: u32 = 48;
    const BOTTOM_MARGIN: i32 = 16;
    const PAD_X: u32 = 12;
    const APP_SIZE: u32 = 36;
    const APP_GAP: u32 = 8;
    const SEP_PAD: u32 = 12;
    const TILE_GAP: u32 = 8;
    const TILE_H: u32 = 32;

    let (hm_w, _) = measure_text(FontFamily::Sans, 14, Weight::SemiBold, state.clock_hm);
    let (mo_w, _) = measure_text(FontFamily::Sans, 9, Weight::Medium, state.date_month);
    let (dy_w, _) = measure_text(FontFamily::Sans, 9, Weight::Medium, state.date_day);
    let date_col_w = mo_w.max(dy_w).max(20);
    let clock_w = (8 + hm_w + 6 + date_col_w + 8).max(76);

    let (net_tw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, state.net_label);
    let net_w = (10 + 6 + 6 + net_tw + 10).max(58);
    let audio_w: u32 = 36;
    let shield_w: u32 = 36;

    let app_count = if state.browser_available { 5u32 } else { 4u32 };
    let apps_w = app_count * APP_SIZE + (app_count - 1) * APP_GAP;
    let sep_block_w = SEP_PAD + 1 + SEP_PAD;
    let telemetry_w = clock_w + TILE_GAP + net_w + TILE_GAP + audio_w + TILE_GAP + shield_w;
    let total_w = (PAD_X * 2 + apps_w + sep_block_w + telemetry_w).min(screen_w.saturating_sub(16));

    let dock_x = ((screen_w as i32) - (total_w as i32)) / 2;
    let dock_y = ((screen_h as i32) - (DOCK_H as i32) - BOTTOM_MARGIN).max(0);
    let dock = Rect::new(dock_x, dock_y, total_w, DOCK_H);

    let mut cur_x = dock.x + (PAD_X as i32);
    let app_y = dock.y + ((DOCK_H - APP_SIZE) / 2) as i32;
    let mut apps = [Rect::EMPTY; 4];
    for slot in &mut apps {
        *slot = Rect::new(cur_x, app_y, APP_SIZE, APP_SIZE);
        cur_x += (APP_SIZE + APP_GAP) as i32;
    }
    let browser = if state.browser_available {
        let r = Rect::new(cur_x, app_y, APP_SIZE, APP_SIZE);
        cur_x += (APP_SIZE + APP_GAP) as i32;
        r
    } else {
        Rect::EMPTY
    };
    // Remove trailing APP_GAP and add SEP_PAD
    cur_x = cur_x - (APP_GAP as i32) + (SEP_PAD as i32);
    let separator = Rect::new(cur_x, dock.y + 12, 1, 24);
    cur_x += 1 + (SEP_PAD as i32);

    let tile_y = dock.y + ((DOCK_H - TILE_H) / 2) as i32;
    let clock = Rect::new(cur_x, tile_y, clock_w, TILE_H);
    cur_x += (clock_w + TILE_GAP) as i32;

    let network = Rect::new(cur_x, tile_y + 2, net_w, TILE_H - 4);
    cur_x += (net_w + TILE_GAP) as i32;

    let audio = Rect::new(cur_x, tile_y, audio_w, TILE_H);
    cur_x += (audio_w + TILE_GAP) as i32;

    let shield = Rect::new(cur_x, tile_y, shield_w, TILE_H);

    DockLayout { dock, apps, browser, separator, clock, network, audio, shield }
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

    if state.browser_available && !layout.browser.is_empty() {
        let r = layout.browser;
        let is_focused = state.browser_focused;
        let is_running = state.browser_running;
        let is_hovered = state.hovered == Some(DockHover::Browser);
        let is_pressed = state.pressed == Some(DockHover::Browser);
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
        draw_icon(canvas, Icon::Browser, icon_rect, icon_color);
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
            "Pinned"
        };
        a11y.push(A11yNode::new(dock_id, Role::Button, "Browser", val, r).with_state(flags).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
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
    fill_rounded_rect(canvas, cr, 8.0, chip_fill);
    stroke_rounded_rect(canvas, cr, 8.0, 1.0, if clock_hov || clock_prs { th.accent_primary } else { th.divider_hairline });
    let (hm_w, hm_h) = measure_text(FontFamily::Sans, 14, Weight::SemiBold, state.clock_hm);
    let hm_x = cr.x + 8;
    let hm_y = cr.y + ((cr.h as i32 - hm_h as i32) / 2);
    draw_text(canvas, atlas, hm_x, hm_y, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, state.clock_hm);
    let date_x = hm_x + (hm_w as i32) + 6;
    draw_text(canvas, atlas, date_x, cr.y + 4, FontFamily::Sans, 9, Weight::Medium, th.text_secondary, state.date_month);
    draw_text(canvas, atlas, date_x, cr.y + 15, FontFamily::Sans, 9, Weight::Medium, th.text_primary, state.date_day);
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
    draw_text(
        canvas,
        atlas,
        nr.x + 21,
        nr.y + ((nr.h as i32 - nh as i32) / 2),
        FontFamily::Sans,
        12,
        Weight::Medium,
        label_col,
        state.net_label,
    );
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
        let badge_fg = if th.kind.is_dark() { th.surface_primary } else { Color::rgb(255, 255, 255) };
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
            DockHover::Browser if state.browser_available => (layout.browser, String::from("Browser")),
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

/// Interactive hit regions returned by [`draw_window_header`].
#[derive(Clone, Debug, Default)]
pub struct WindowHeaderHits {
    pub header: Rect,
    pub split: Rect,
    pub expand: Rect,
    pub close: Rect,
    pub tabs: Vec<Rect>,
}

/// Draw a frosted-glass window header strip (`36 px` single-row or `68 px` tabbed) with
/// bare top-right hairline controls `[split] [expand] [x]`, optional scope/status badge,
/// and horizontal tabs with `2 px` `accent_primary` active underline.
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
    let mut hits = WindowHeaderHits { header: rect, ..Default::default() };
    if rect.is_empty() {
        return hits;
    }

    {
        // Extend the rounded panel 12 px past the bottom while clipping to `rect`
        // so the header has sculpted 12 px top corners and a flush square bottom
        // edge meeting the window body cleanly.
        let mut hdr_canvas = canvas.with_clip(rect);
        let extended = Rect::new(rect.x, rect.y, rect.w, rect.h.saturating_add(12));
        draw_glass_panel(&mut hdr_canvas, extended, 12, th, false);
        if focused {
            stroke_rounded_rect(&mut hdr_canvas, extended, 12.0, 1.5, th.accent_primary);
        }
    }
    // Bottom hairline separating header from content surface.
    canvas.blend_rect(Rect::new(rect.x + 1, rect.bottom() - 1, rect.w.saturating_sub(2), 1), th.divider_hairline);

    let header_id = a11y.push(A11yNode::new(0, Role::Panel, title, if focused { "Focused" } else { "Inactive" }, rect));

    let title_row_h: u32 = if tabs.is_empty() { rect.h } else { 34.min(rect.h) };
    let ctrl_size: u32 = 24;
    let ctrl_gap: i32 = 4;
    let ctrl_y = rect.y + ((title_row_h as i32 - ctrl_size as i32) / 2);

    let close_x = rect.right() - 10 - (ctrl_size as i32);
    let expand_x = close_x - ctrl_gap - (ctrl_size as i32);
    let split_x = expand_x - ctrl_gap - (ctrl_size as i32);

    hits.split = Rect::new(split_x, ctrl_y, ctrl_size, ctrl_size);
    hits.expand = Rect::new(expand_x, ctrl_y, ctrl_size, ctrl_size);
    hits.close = Rect::new(close_x, ctrl_y, ctrl_size, ctrl_size);

    let ctrl_color = if focused { th.text_secondary } else { th.text_muted };
    draw_icon(canvas, Icon::Split, hits.split.inset(5), ctrl_color);
    draw_icon(canvas, Icon::Expand, hits.expand.inset(5), ctrl_color);
    draw_icon(canvas, Icon::Close, hits.close.inset(5), ctrl_color);

    // Title on left
    let title_x = rect.x + 14;
    let (tw, th_px) = measure_text(FontFamily::Sans, 14, Weight::SemiBold, title);
    let max_title_w = (split_x - title_x - 12).max(24) as u32;
    let title_y = rect.y + ((title_row_h as i32 - th_px as i32) / 2);
    draw_text_truncated(canvas, atlas, title_x, title_y, max_title_w, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, title);

    // Optional capability/status badge beside title
    if let Some((badge_text, is_ok)) = badge_opt {
        let (bw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, badge_text);
        let pill_w = bw + 16;
        let pill_x = title_x + (tw.min(max_title_w) as i32) + 10;
        if pill_x + (pill_w as i32) + 8 <= split_x {
            let pill_r = Rect::new(pill_x, rect.y + ((title_row_h as i32 - 20) / 2), pill_w, 20);
            let (fill, fg) = if is_ok { (th.status_ok_tint, th.status_ok) } else { (th.surface_elevated, th.text_secondary) };
            draw_pill(canvas, pill_r, fill, None, Some((atlas, badge_text, fg)));
        }
    }

    a11y.push(A11yNode::new(header_id, Role::Button, "Tile Window", "", hits.split).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
    a11y.push(A11yNode::new(header_id, Role::Button, "Expand Window", "", hits.expand).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
    a11y.push(A11yNode::new(header_id, Role::Button, "Close Window", "", hits.close).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));

    // Horizontal tab strip (second row when tabs is non-empty)
    if !tabs.is_empty() && rect.h > title_row_h + 4 {
        let tab_bar = Rect::new(rect.x + 1, rect.y + (title_row_h as i32), rect.w.saturating_sub(2), rect.h - title_row_h - 1);
        canvas.blend_rect(Rect::new(tab_bar.x, tab_bar.y, tab_bar.w, 1), th.divider_hairline);
        let tab_list_id = a11y.push(A11yNode::new(header_id, Role::TabList, "Window Tabs", "", tab_bar));

        let mut tx = tab_bar.x + 14;
        for (i, &label) in tabs.iter().enumerate() {
            let (lw, lh) = measure_text(FontFamily::Sans, 13, Weight::Medium, label);
            let tab_w = lw + 12;
            if tx + (tab_w as i32) > tab_bar.right() - 8 {
                break;
            }
            let tr = Rect::new(tx, tab_bar.y + 2, tab_w, tab_bar.h.saturating_sub(3));
            let is_active = i == active_tab;
            let is_hovered = hovered_tab == Some(i);
            if is_hovered && !is_active {
                let pill = Rect::new(tr.x, tr.y + 2, tr.w, tr.h.saturating_sub(4));
                fill_rounded_rect(canvas, pill, 6.0, th.surface_elevated.with_alpha(180));
            }
            let fg = if is_active || is_hovered { th.text_primary } else { th.text_secondary };
            let ly = tr.y + ((tr.h as i32 - lh as i32) / 2);
            draw_text(canvas, atlas, tr.x + 6, ly, FontFamily::Sans, 13, Weight::Medium, fg, label);
            if is_active {
                let underline = Rect::new(tr.x + 4, tr.bottom() - 2, tr.w.saturating_sub(8), 2);
                fill_rounded_rect(canvas, underline, 1.0, th.accent_primary);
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
    let input_rect = Rect::new(card.x + 12, card.y + 8, card.w.saturating_sub(24), search_h - 16);
    draw_icon(canvas, Icon::Search, Rect::new(input_rect.x + 4, input_rect.y + 10, 20, 20), th.accent_primary);

    let esc_rect = Rect::new(input_rect.right() - 40, input_rect.y + 9, 36, 22);
    fill_rounded_rect(canvas, esc_rect, 6.0, th.surface_elevated);
    stroke_rounded_rect(canvas, esc_rect, 6.0, 1.0, th.divider_hairline);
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
    let text_max_w = (esc_rect.x - text_x - 10).max(40) as u32;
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

    // Footer hint strip
    canvas.blend_rect(Rect::new(card.x + 1, list_bottom, card.w.saturating_sub(2), 1), th.divider_hairline);
    draw_text(
        canvas,
        atlas,
        card.x + 16,
        list_bottom + 9,
        FontFamily::Sans,
        11,
        Weight::Regular,
        th.text_muted,
        "Up/Down select   Enter launch   Esc dismiss",
    );

    PrismHits { card, rows }
}

/// View model for one active capability grant displayed in the Capability Shield popover.
#[derive(Clone, Copy, Debug)]
pub struct CapGrantView<'a> {
    pub grant_id: u64,
    pub app_name: &'a str,
    pub scope_label: &'a str,
    pub revocable: bool,
}

/// Hit targets returned by [`draw_cap_popover`].
#[derive(Clone, Debug, Default)]
pub struct PopoverHits {
    pub bounds: Rect,
    pub revoke_buttons: Vec<(u64, Rect)>,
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
    let pop_w: u32 = 344.min(canvas.width.saturating_sub(32));
    let header_h: u32 = 42;
    let row_h: u32 = 46;
    let shown = grants.len().min(6);
    let rows_h = if shown == 0 { 44 } else { (shown as u32) * row_h };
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

    let mut hits = PopoverHits { bounds, revoke_buttons: Vec::new() };

    if shown == 0 {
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

    let mut ry = bounds.y + (header_h as i32) + 6;
    for (idx, grant) in grants[..shown].iter().enumerate() {
        let row_rect = Rect::new(bounds.x + 10, ry, bounds.w.saturating_sub(20), row_h - 4);
        if idx > 0 {
            canvas.blend_rect(Rect::new(bounds.x + 14, ry - 2, bounds.w.saturating_sub(28), 1), th.divider_hairline);
        }

        let btn_w: u32 = 66;
        let btn_h: u32 = 26;
        let btn_rect =
            Rect::new(row_rect.right() - (btn_w as i32) - 2, row_rect.y + ((row_rect.h as i32 - btn_h as i32) / 2), btn_w, btn_h);
        let text_budget = (btn_rect.x - row_rect.x - 14).max(40) as u32;

        draw_text_truncated(
            canvas,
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
            canvas,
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

        if grant.revocable {
            let hovered = hovered_revoke == Some(idx);
            let fill = if hovered { th.status_danger } else { th.surface_elevated };
            let fg = if hovered { Color::rgb(255, 255, 255) } else { th.status_danger };
            let border = if hovered { th.status_danger } else { th.divider_hairline };
            fill_rounded_rect(canvas, btn_rect, 6.0, fill);
            stroke_rounded_rect(canvas, btn_rect, 6.0, 1.0, border);
            let (rw, rh) = measure_text(FontFamily::Sans, 11, Weight::Medium, "Revoke");
            draw_text(
                canvas,
                atlas,
                btn_rect.x + ((btn_rect.w as i32 - rw as i32) / 2),
                btn_rect.y + ((btn_rect.h as i32 - rh as i32) / 2),
                FontFamily::Sans,
                11,
                Weight::Medium,
                fg,
                "Revoke",
            );
            hits.revoke_buttons.push((grant.grant_id, btn_rect));
            a11y.push(
                A11yNode::new(pop_id, Role::Button, format!("Revoke {}", grant.app_name), grant.scope_label, btn_rect)
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
        } else {
            draw_pill(canvas, btn_rect, th.surface_elevated, None, Some((atlas, "System", th.text_muted)));
            a11y.push(A11yNode::new(pop_id, Role::Badge, grant.app_name, grant.scope_label, btn_rect));
        }

        ry += row_h as i32;
    }

    hits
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

/// Interactive variant of [`draw_login_card`] with hover and press feedback on controls.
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
    // Top-right live theme toggle button
    let theme_toggle = Rect::new((screen_w as i32) - 56, 20, 36, 36);
    draw_glass_panel(canvas, theme_toggle, 10, th, false);
    if ui.hovered_theme {
        fill_rounded_rect(canvas, theme_toggle, 10.0, th.accent_tint);
        stroke_rounded_rect(canvas, theme_toggle, 10.0, 1.5, th.accent_primary);
    }
    draw_icon(
        canvas,
        if dark { Icon::Sun } else { Icon::Moon },
        theme_toggle.inset(8),
        if ui.hovered_theme { th.accent_primary } else { th.text_primary },
    );
    a11y.push(
        A11yNode::new(0, Role::Toggle, "Theme Toggle", if dark { "Dark Prism" } else { "Daylight Quartz" }, theme_toggle)
            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
    );

    let card_w: u32 = 360.min(screen_w.saturating_sub(32));
    let err_h: u32 = if error_msg.is_some() { 24 } else { 0 };
    let card_h: u32 = 256 + err_h;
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

    let dlg_id = a11y.push(A11yNode::new(0, Role::Dialog, "Session Login", user, card));

    // Prism emblem + User header
    let emblem_rect = Rect::new(card.x + ((card.w as i32 - 36) / 2), card.y + 20, 36, 36);
    fill_rounded_rect(canvas, emblem_rect, 10.0, th.accent_tint);
    draw_icon(canvas, Icon::Prism, emblem_rect.inset(7), th.accent_primary);

    let (uw, _) = measure_text(FontFamily::Sans, 16, Weight::SemiBold, user);
    draw_text(
        canvas,
        atlas,
        card.x + ((card.w as i32 - uw as i32) / 2),
        card.y + 64,
        FontFamily::Sans,
        16,
        Weight::SemiBold,
        th.text_primary,
        user,
    );

    // Passphrase input (8 px inner radius + live caret + focus/hover ring)
    let pass_input = Rect::new(card.x + 24, card.y + 98, card.w.saturating_sub(48), 38);
    fill_rounded_rect(canvas, pass_input, 8.0, th.surface_primary);
    stroke_rounded_rect(canvas, pass_input, 8.0, if ui.hovered_input { 2.0 } else { 1.5 }, th.accent_primary);
    draw_icon(canvas, Icon::Lock, Rect::new(pass_input.x + 10, pass_input.y + 11, 16, 16), th.text_muted);

    if pass_len == 0 {
        let (_, ph) = measure_text(FontFamily::Sans, 13, Weight::Regular, "Enter passphrase");
        draw_text(
            canvas,
            atlas,
            pass_input.x + 34,
            pass_input.y + ((pass_input.h as i32 - ph as i32) / 2),
            FontFamily::Sans,
            13,
            Weight::Regular,
            th.text_muted,
            "Enter passphrase",
        );
        fill_rounded_rect(canvas, Rect::new(pass_input.x + 33, pass_input.y + 10, 2, 18), 1.0, th.accent_primary);
    } else {
        let shown_dots = pass_len.min(20);
        let cy = (pass_input.y as f32) + (pass_input.h as f32) * 0.5;
        for i in 0..shown_dots {
            fill_circle(canvas, (pass_input.x + 38 + (i as i32) * 11) as f32, cy, 3.2, th.text_primary);
        }
        let caret_x = (pass_input.x + 38 + (shown_dots as i32) * 11).min(pass_input.right() - 12);
        fill_rounded_rect(canvas, Rect::new(caret_x, pass_input.y + 10, 2, 18), 1.0, th.accent_primary);
    }
    a11y.push(
        A11yNode::new(dlg_id, Role::TextInput, "Passphrase", format!("{} characters", pass_len), pass_input)
            .with_state(STATE_FOCUSED)
            .with_actions(ACTION_FOCUS),
    );

    let mut cur_y = pass_input.bottom() + 12;
    if let Some(err) = error_msg {
        let (ew, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, err);
        draw_text(
            canvas,
            atlas,
            card.x + ((card.w as i32 - ew as i32) / 2),
            cur_y,
            FontFamily::Sans,
            12,
            Weight::Medium,
            th.status_danger,
            err,
        );
        cur_y += err_h as i32;
    }

    // Unlock button (8 px radius + clear hover / pressed visual feedback)
    let submit_btn = Rect::new(card.x + 24, cur_y, card.w.saturating_sub(48), 36);
    let btn_fill = if ui.pressed_submit {
        Color::rgb(th.accent_primary.r.saturating_sub(24), th.accent_primary.g.saturating_sub(24), th.accent_primary.b.saturating_sub(24))
    } else if ui.hovered_submit {
        Color::rgb(th.accent_primary.r.saturating_add(16), th.accent_primary.g.saturating_add(16), th.accent_primary.b.saturating_add(16))
    } else {
        th.accent_primary
    };
    fill_rounded_rect(canvas, submit_btn, 8.0, btn_fill);
    if ui.hovered_submit && !ui.pressed_submit {
        stroke_rounded_rect(canvas, submit_btn, 8.0, 1.0, th.glass_rim_top);
    }
    let btn_fg = if th.kind.is_dark() { th.surface_primary } else { Color::rgb(255, 255, 255) };
    let (sw, sh) = measure_text(FontFamily::Sans, 13, Weight::SemiBold, "Unlock Session");
    draw_text(
        canvas,
        atlas,
        submit_btn.x + ((submit_btn.w as i32 - sw as i32) / 2),
        submit_btn.y + ((submit_btn.h as i32 - sh as i32) / 2),
        FontFamily::Sans,
        13,
        Weight::SemiBold,
        btn_fg,
        "Unlock Session",
    );
    a11y.push(A11yNode::new(dlg_id, Role::Button, "Unlock Session", "", submit_btn).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));

    // Measured Boot · TPM2 Verified status pill
    let tpm_text = if tpm_verified { "Measured Boot · TPM2 Verified" } else { "Measured Boot · Unverified" };
    let (tw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, tpm_text);
    let pill_w = (tw + 28).min(card.w.saturating_sub(32));
    let pill_rect = Rect::new(card.x + ((card.w as i32 - pill_w as i32) / 2), submit_btn.bottom() + 18, pill_w, 24);
    let (p_fill, p_fg) = if tpm_verified { (th.status_ok_tint, th.status_ok) } else { (th.surface_elevated, th.status_warn) };
    draw_pill(canvas, pill_rect, p_fill, None, None);
    fill_circle(canvas, (pill_rect.x + 11) as f32, (pill_rect.y as f32) + 12.0, 3.0, p_fg);
    let (_, th_p) = measure_text(FontFamily::Sans, 11, Weight::Medium, tpm_text);
    draw_text(
        canvas,
        atlas,
        pill_rect.x + 20,
        pill_rect.y + ((pill_rect.h as i32 - th_p as i32) / 2),
        FontFamily::Sans,
        11,
        Weight::Medium,
        p_fg,
        tpm_text,
    );
    a11y.push(A11yNode::new(dlg_id, Role::Badge, "Boot Attestation", tpm_text, pill_rect));

    LoginHits { card, pass_input, submit_btn, theme_toggle }
}
