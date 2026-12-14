//! Floating Silica Glass bottom Dock rendered on a `SurfaceRole::Panel`
//! (`Anchor::Bottom`, `MaterialKind::Dock`, radius 22).
//!
//! 100% data-driven from `ShellModel::dock_apps()` and live status snapshots
//! (zero hardcoded 4-slot arrays; overflows by shrinking icons then scrolling).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use silica_protocols::ui::compositor::Anchor;
use silica_protocols::ui::events::UiEvent;
use silica_ui::a11y::{A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_FOCUS, Role, STATE_LIVE, STATE_SELECTED};
use silica_ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::icons::{SvgIcon, draw_app_icon, draw_svg_icon};
use silica_ui::tokens::{MaterialKind, Radii, Theme};

use crate::model::{DockAppSlot, PopoverKind, ShellCommand, ShellModel, app_icon_for};

/// Exclusive zone height reserved at the bottom edge of the primary display.
pub const DOCK_EXCLUSIVE_ZONE: u32 = 84;
/// Total panel surface height (includes top space for floating glass hover tooltip pills).
pub const DOCK_SURFACE_H: u32 = 112;
/// Height of the floating Dock pill itself.
pub const DOCK_PILL_H: u32 = 64;
/// Bottom margin lifting the floating Dock pill above the screen edge.
pub const DOCK_BOTTOM_MARGIN: i32 = 10;
/// Corner radius of the Dock glass capsule.
pub const DOCK_RADIUS: u32 = Radii::PANEL;

/// Interactive hit-target inside the floating Dock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DockTarget {
    Prism,
    App(String),
    Network,
    Sound,
    Shield,
    ControlCenter,
    Clock,
}

/// Computed layout geometry & hit boxes for one Dock render pass.
#[derive(Clone, Debug, Default)]
pub struct DockLayout {
    pub pill: Rect,
    pub prism: Rect,
    pub apps: Vec<(String, Rect)>,
    pub apps_clip: Rect,
    pub icon_size: u32,
    pub max_scroll: i32,
    pub divider: Rect,
    pub network: Rect,
    pub sound: Rect,
    pub shield: Rect,
    pub control_center: Rect,
    pub clock: Rect,
}

impl DockLayout {
    pub fn hit_test(&self, x: i32, y: i32) -> Option<DockTarget> {
        if !self.pill.contains(x, y) {
            return None;
        }
        if self.prism.contains(x, y) {
            return Some(DockTarget::Prism);
        }
        if self.apps_clip.contains(x, y) {
            for (id, r) in &self.apps {
                if r.contains(x, y) {
                    return Some(DockTarget::App(id.clone()));
                }
            }
        }
        if self.network.contains(x, y) {
            return Some(DockTarget::Network);
        }
        if self.sound.contains(x, y) {
            return Some(DockTarget::Sound);
        }
        if self.shield.contains(x, y) {
            return Some(DockTarget::Shield);
        }
        if self.control_center.contains(x, y) {
            return Some(DockTarget::ControlCenter);
        }
        if self.clock.contains(x, y) {
            return Some(DockTarget::Clock);
        }
        None
    }

    /// Anchor `(x, y)` in Dock-surface local coordinates for placing a `SurfaceRole::Popup`
    /// centered above `target`.
    pub fn popup_anchor(&self, target: &DockTarget, pop_w: u32, pop_h: u32) -> (i32, i32) {
        let r = match target {
            DockTarget::Prism => self.prism,
            DockTarget::App(id) => self.apps.iter().find(|(a, _)| a == id).map_or(self.pill, |(_, r)| *r),
            DockTarget::Network => self.network,
            DockTarget::Sound => self.sound,
            DockTarget::Shield => self.shield,
            DockTarget::ControlCenter => self.control_center,
            DockTarget::Clock => self.clock,
        };
        let cx = r.x + (r.w as i32) / 2;
        let ax = cx - (pop_w as i32) / 2;
        let ay = self.pill.y - (pop_h as i32) - 8;
        (ax, ay)
    }
}

/// Interactive Dock hover/press/A11y state.
#[derive(Clone, Debug, Default)]
pub struct DockView {
    pub layout: DockLayout,
    pub hovered: Option<DockTarget>,
    pub pressed: Option<DockTarget>,
    pub a11y: A11yTree,
    a11y_targets: Vec<(u32, DockTarget)>,
}

/// Compute adaptive Dock layout: shrinks app icons cleanly from preferred size down to 32 px
/// before enabling horizontal scroll so apps are never dropped.
pub fn compute_dock_layout(surface_w: u32, surface_h: u32, model: &ShellModel) -> DockLayout {
    let apps = model.dock_apps();
    let base_icon = model.prefs.dock_size.clamp(36, 52);
    let pad_x = 14i32;
    let gap = 8i32;
    let prism_w = 42u32;
    let divider_w = 13u32;

    // Right status cluster widths (compact, legible, measured).
    let net_w = 40u32;
    let sound_w = 56u32;
    let shield_w = 46u32;
    let cc_w = 38u32;
    let clock_w = 82u32;
    let status_w = net_w + sound_w + shield_w + cc_w + clock_w + (gap as u32) * 4;

    let max_pill_w = surface_w.saturating_sub(24).max(320);
    let fixed_w = (pad_x as u32) * 2 + prism_w + (gap as u32) + divider_w + (gap as u32) + status_w;
    let avail_apps_w = max_pill_w.saturating_sub(fixed_w).max(48);

    // Shrink icons first before scrolling (never drop apps!).
    let mut icon_size = base_icon;
    if !apps.is_empty() {
        let needed = |sz: u32| -> u32 { (apps.len() as u32) * sz + (apps.len().saturating_sub(1) as u32) * (gap as u32) };
        while icon_size > 32 && needed(icon_size) > avail_apps_w {
            icon_size -= 2;
        }
    }
    let total_apps_w =
        if apps.is_empty() { 0 } else { (apps.len() as u32) * icon_size + (apps.len().saturating_sub(1) as u32) * (gap as u32) };
    let shown_apps_w = total_apps_w.min(avail_apps_w);
    let max_scroll = total_apps_w.saturating_sub(shown_apps_w) as i32;
    let scroll = model.dock_scroll.clamp(0, max_scroll);

    let pill_w = (fixed_w + shown_apps_w).min(max_pill_w);
    let pill_h = DOCK_PILL_H.min(surface_h);
    let pill_x = ((surface_w as i32) - (pill_w as i32)) / 2;
    let pill_y = (surface_h as i32) - (pill_h as i32) - DOCK_BOTTOM_MARGIN;
    let pill = Rect::new(pill_x, pill_y, pill_w, pill_h);

    let mut cur_x = pill.x + pad_x;
    let prism_y = pill.y + ((pill.h as i32) - (prism_w as i32)) / 2;
    let prism = Rect::new(cur_x, prism_y, prism_w, prism_w);
    cur_x += (prism_w as i32) + gap;

    let apps_clip = Rect::new(cur_x, pill.y, shown_apps_w, pill.h);
    let mut app_rects = Vec::with_capacity(apps.len());
    let mut ax = cur_x - scroll;
    let ay = pill.y + ((pill.h as i32) - (icon_size as i32)) / 2 - 2;
    for app in &apps {
        app_rects.push((app.app_id.clone(), Rect::new(ax, ay, icon_size, icon_size)));
        ax += (icon_size as i32) + gap;
    }
    cur_x += (shown_apps_w as i32) + gap;

    let divider = Rect::new(cur_x + 6, pill.y + 14, 1, pill.h.saturating_sub(28));
    cur_x += divider_w as i32;

    let chip_h = 38u32;
    let chip_y = pill.y + ((pill.h as i32) - (chip_h as i32)) / 2;
    let network = Rect::new(cur_x, chip_y, net_w, chip_h);
    cur_x += (net_w as i32) + gap;
    let sound = Rect::new(cur_x, chip_y, sound_w, chip_h);
    cur_x += (sound_w as i32) + gap;
    let shield = Rect::new(cur_x, chip_y, shield_w, chip_h);
    cur_x += (shield_w as i32) + gap;
    let control_center = Rect::new(cur_x, chip_y, cc_w, chip_h);
    cur_x += (cc_w as i32) + gap;
    let clock = Rect::new(cur_x, chip_y, clock_w, chip_h);

    DockLayout { pill, prism, apps: app_rects, apps_clip, icon_size, max_scroll, divider, network, sound, shield, control_center, clock }
}

/// Material region specification returned for `Surface::set_regions` so the compositor blurs behind the Dock pill.
pub fn dock_material_rect(layout: &DockLayout) -> (Rect, u32, MaterialKind) {
    (layout.pill, DOCK_RADIUS, MaterialKind::Dock)
}

impl DockView {
    /// Render the floating Silica Glass Dock onto a transparent surface canvas,
    /// rebuilding the Dock A11y tree and hover tooltip capsule.
    pub fn render(&mut self, canvas: &mut Canvas<'_>, atlas: &mut GlyphAtlas, th: &Theme, model: &ShellModel, standalone_glass: bool) {
        // Clear full surface transparent so pixels outside the floating pill show wallpaper/windows.
        canvas.pixels.fill(0);
        self.layout = compute_dock_layout(canvas.width, canvas.height, model);
        let dl = self.layout.clone();
        let apps = model.dock_apps();

        // Dock glass capsule backdrop (compositor blurs behind `dl.pill`, or standalone tint in host goldens).
        let pill_fill = if standalone_glass { th.glass_fill } else { th.glass_fill.with_alpha(if th.kind.is_dark() { 130 } else { 150 }) };
        fill_rounded_rect(canvas, dl.pill, DOCK_RADIUS as f32, pill_fill);
        stroke_rounded_rect(canvas, dl.pill, DOCK_RADIUS as f32, 1.0, th.glass_border);
        let inner = dl.pill.inset(1);
        if !inner.is_empty() {
            stroke_rounded_rect(canvas, inner, (DOCK_RADIUS - 1) as f32, 1.0, th.glass_rim_top.with_alpha(96));
        }

        // 1. Command Prism button.
        let prism_hov = self.hovered == Some(DockTarget::Prism);
        let prism_active = model.overlay == crate::model::OverlayKind::Prism;
        if prism_hov || prism_active {
            let bg = if prism_active { th.accent_tint } else { th.surface_elevated.with_alpha(150) };
            fill_rounded_rect(canvas, dl.prism, 12.0, bg);
        }
        draw_svg_icon(canvas, SvgIcon::Prism, dl.prism.inset(9), if prism_active { th.accent_primary } else { th.text_primary });

        // 2. Application squircle icons (clipped cleanly inside `dl.apps_clip`).
        {
            let mut clipped = canvas.with_clip(dl.apps_clip);
            for (slot, (_, rect)) in apps.iter().zip(dl.apps.iter()) {
                let is_hov = matches!(&self.hovered, Some(DockTarget::App(id)) if id == &slot.app_id);
                let is_prs = matches!(&self.pressed, Some(DockTarget::App(id)) if id == &slot.app_id);
                let icon_rect = if is_hov && model.prefs.dock_magnify {
                    Rect::new(rect.x - 2, rect.y - 4, rect.w + 4, rect.h + 4)
                } else if is_prs {
                    rect.inset(2)
                } else {
                    *rect
                };
                if slot.focused {
                    fill_rounded_rect(&mut clipped, rect.inset(-3), 12.0, th.accent_tint);
                } else if is_hov {
                    fill_rounded_rect(&mut clipped, rect.inset(-2), 11.0, th.surface_elevated.with_alpha(110));
                }
                draw_app_icon(&mut clipped, app_icon_for(&slot.app_id), icon_rect);
                if slot.running {
                    let dot_w = if slot.focused { 10 } else { 5 };
                    let dot_x = rect.x + ((rect.w as i32) - dot_w) / 2;
                    let dot_y = dl.pill.bottom() - 7;
                    let dot_col = if slot.focused { th.accent_primary } else { th.text_secondary };
                    fill_rounded_rect(&mut clipped, Rect::new(dot_x, dot_y, dot_w as u32, 3), 1.5, dot_col);
                }
            }
        }

        // 3. Vertical hairline divider.
        canvas.fill_rect(dl.divider, th.divider_hairline);

        // 4. Right Status Cluster chips: Network, Sound, Capability Shield, Control Center, Clock.
        self.draw_status_chip(
            canvas,
            dl.network,
            th,
            self.hovered == Some(DockTarget::Network),
            model.popover == Some(PopoverKind::Network),
        );
        draw_svg_icon(
            canvas,
            SvgIcon::Network,
            Rect::new(dl.network.x + 11, dl.network.y + 10, 18, 18),
            if model.net.is_up() { th.accent_primary } else { th.text_muted },
        );

        // Sound chip (icon + volume %).
        self.draw_status_chip(canvas, dl.sound, th, self.hovered == Some(DockTarget::Sound), model.popover == Some(PopoverKind::Sound));
        draw_svg_icon(
            canvas,
            if model.audio.muted { SvgIcon::VolumeMuted } else { SvgIcon::Volume },
            Rect::new(dl.sound.x + 7, dl.sound.y + 11, 16, 16),
            if model.audio.muted { th.text_muted } else { th.text_primary },
        );
        let vol_lbl = if model.audio.muted { String::from("Off") } else { format!("{}%", model.audio.volume_pct.min(100)) };
        draw_text(canvas, atlas, dl.sound.x + 25, dl.sound.y + 13, FontFamily::Sans, 11, Weight::Medium, th.text_primary, &vol_lbl);

        // Capability Shield chip (shield icon + grant count).
        self.draw_status_chip(canvas, dl.shield, th, self.hovered == Some(DockTarget::Shield), model.popover == Some(PopoverKind::Shield));
        draw_svg_icon(
            canvas,
            SvgIcon::Shield,
            Rect::new(dl.shield.x + 7, dl.shield.y + 11, 16, 16),
            if !model.grants.is_empty() { th.accent_primary } else { th.text_secondary },
        );
        let g_lbl = format!("{}", model.grants.len());
        draw_text(canvas, atlas, dl.shield.x + 26, dl.shield.y + 13, FontFamily::Sans, 11, Weight::SemiBold, th.text_primary, &g_lbl);

        // Control Center chip.
        self.draw_status_chip(
            canvas,
            dl.control_center,
            th,
            self.hovered == Some(DockTarget::ControlCenter),
            model.popover == Some(PopoverKind::ControlCenter),
        );
        draw_svg_icon(
            canvas,
            if model.prefs.dark_theme { SvgIcon::Moon } else { SvgIcon::Sun },
            Rect::new(dl.control_center.x + 10, dl.control_center.y + 10, 18, 18),
            if model.prefs.dnd { th.accent_primary } else { th.text_primary },
        );

        // Clock + Date chip (resolved via IANA timezone).
        self.draw_status_chip(canvas, dl.clock, th, self.hovered == Some(DockTarget::Clock), model.popover == Some(PopoverKind::Clock));
        let (hm, date_short, _) = model.formatted_clock();
        let (hm_w, _) = atlas.measure_text(FontFamily::Sans, 13, Weight::SemiBold, &hm);
        let (dt_w, _) = atlas.measure_text(FontFamily::Sans, 10, Weight::Medium, &date_short);
        draw_text(
            canvas,
            atlas,
            dl.clock.x + ((dl.clock.w as i32) - (hm_w as i32)) / 2,
            dl.clock.y + 5,
            FontFamily::Sans,
            13,
            Weight::SemiBold,
            th.text_primary,
            &hm,
        );
        draw_text(
            canvas,
            atlas,
            dl.clock.x + ((dl.clock.w as i32) - (dt_w as i32)) / 2,
            dl.clock.y + 21,
            FontFamily::Sans,
            10,
            Weight::Medium,
            th.text_secondary,
            &date_short,
        );
        if !model.notifications.is_empty() && !model.prefs.dnd {
            fill_rounded_rect(canvas, Rect::new(dl.clock.right() - 8, dl.clock.y + 5, 5, 5), 2.5, th.accent_primary);
        }

        // 5. Floating glass hover tooltip pill above hovered item.
        if let Some(ref hov) = self.hovered {
            let (tip_text, anchor_r) = match hov {
                DockTarget::Prism => (String::from("Command Prism"), dl.prism),
                DockTarget::App(id) => {
                    let name = apps.iter().find(|a| a.app_id == *id).map_or(id.as_str(), |a| a.name.as_str());
                    let r = dl.apps.iter().find(|(a, _)| a == id).map_or(dl.pill, |(_, r)| *r);
                    (String::from(name), r)
                }
                DockTarget::Network => (format!("Network: {}", model.net.ipv4_str()), dl.network),
                DockTarget::Sound => (format!("Sound: {vol_lbl}"), dl.sound),
                DockTarget::Shield => (format!("Active Capabilities ({})", model.grants.len()), dl.shield),
                DockTarget::ControlCenter => (String::from("Control Center"), dl.control_center),
                DockTarget::Clock => (format!("{hm} · {date_short}"), dl.clock),
            };
            let (tw, _) = atlas.measure_text(FontFamily::Sans, 11, Weight::Medium, &tip_text);
            let pill_tw = tw + 18;
            let pill_th = 24u32;
            let tx =
                (anchor_r.x + (anchor_r.w as i32) / 2 - (pill_tw as i32) / 2).clamp(6, (canvas.width as i32 - pill_tw as i32 - 6).max(6));
            let ty = (dl.pill.y - (pill_th as i32) - 8).max(4);
            let tr = Rect::new(tx, ty, pill_tw, pill_th);
            fill_rounded_rect(canvas, tr, 12.0, th.surface_elevated);
            stroke_rounded_rect(canvas, tr, 12.0, 1.0, th.glass_border);
            draw_text(canvas, atlas, tr.x + 9, tr.y + 6, FontFamily::Sans, 11, Weight::Medium, th.text_primary, &tip_text);
        }

        // 6. Rebuild Dock A11y tree (pushed via `Surface::push_a11y_tree`).
        self.rebuild_a11y(&dl, &apps, model, &hm, &date_short);
    }

    fn draw_status_chip(&self, canvas: &mut Canvas<'_>, r: Rect, th: &Theme, hovered: bool, active: bool) {
        if active {
            fill_rounded_rect(canvas, r, 10.0, th.accent_tint);
        } else if hovered {
            fill_rounded_rect(canvas, r, 10.0, th.surface_elevated.with_alpha(140));
        }
    }

    fn rebuild_a11y(&mut self, dl: &DockLayout, apps: &[DockAppSlot], model: &ShellModel, hm: &str, date_short: &str) {
        self.a11y.clear();
        self.a11y_targets.clear();
        let dock_id = self.a11y.push(A11yNode::new(0, Role::Dock, "Telemetry Rail", "", dl.pill));
        let pid = self
            .a11y
            .push(A11yNode::new(dock_id, Role::Button, "Command Prism", "", dl.prism).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
        self.a11y_targets.push((pid, DockTarget::Prism));

        for (slot, (_, r)) in apps.iter().zip(dl.apps.iter()) {
            let vis = r.intersect(dl.apps_clip);
            if vis.is_empty() {
                continue;
            }
            let val = if slot.focused {
                "Focused"
            } else if slot.running {
                "Running"
            } else if slot.pinned {
                "Pinned"
            } else {
                "Installed"
            };
            let nid = self.a11y.push(
                A11yNode::new(dock_id, Role::Button, slot.name.as_str(), val, vis)
                    .with_state(if slot.focused { STATE_SELECTED } else { 0 })
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
            self.a11y_targets.push((nid, DockTarget::App(slot.app_id.clone())));
        }

        let net_nid = self.a11y.push(
            A11yNode::new(dock_id, Role::Button, "Network", model.net.ipv4_str(), dl.network).with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        self.a11y_targets.push((net_nid, DockTarget::Network));

        let vol_val = if model.audio.muted { String::from("Muted") } else { format!("{}%", model.audio.volume_pct.min(100)) };
        let snd_nid =
            self.a11y.push(A11yNode::new(dock_id, Role::Button, "Audio", vol_val, dl.sound).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
        self.a11y_targets.push((snd_nid, DockTarget::Sound));

        let sh_nid = self.a11y.push(
            A11yNode::new(dock_id, Role::Button, "Active Capabilities", format!("{} grants", model.grants.len()), dl.shield)
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        self.a11y_targets.push((sh_nid, DockTarget::Shield));

        let cc_nid = self.a11y.push(
            A11yNode::new(dock_id, Role::Button, "Control Center", "", dl.control_center).with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        self.a11y_targets.push((cc_nid, DockTarget::ControlCenter));

        let clk_nid = self.a11y.push(
            A11yNode::new(dock_id, Role::Button, "Clock", format!("{hm} {date_short}"), dl.clock)
                .with_state(STATE_LIVE)
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        self.a11y_targets.push((clk_nid, DockTarget::Clock));
    }

    /// Process one [`UiEvent`] on the Dock surface, returning `(needs_redraw, optional ShellCommand)`.
    pub fn handle_event(&mut self, ev: &UiEvent, model: &mut ShellModel) -> (bool, Option<ShellCommand>) {
        match *ev {
            UiEvent::PointerMove { x, y, .. } => {
                let next = self.layout.hit_test(x, y);
                if next != self.hovered {
                    self.hovered = next;
                    return (true, None);
                }
                (false, None)
            }
            UiEvent::PointerLeave => {
                if self.hovered.is_some() || self.pressed.is_some() {
                    self.hovered = None;
                    self.pressed = None;
                    return (true, None);
                }
                (false, None)
            }
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => {
                self.pressed = self.layout.hit_test(x, y);
                (self.pressed.is_some(), None)
            }
            UiEvent::PointerButton { button: 1, pressed: false, x, y, .. } => {
                let was = self.pressed.take();
                let hit = self.layout.hit_test(x, y);
                if let Some(target) = was
                    && hit.as_ref() == Some(&target)
                {
                    return (true, Some(self.activate_target(&target, model)));
                }
                (true, None)
            }
            UiEvent::PointerButton { button: 2, pressed: true, x, y, .. } => {
                if let Some(DockTarget::App(app_id)) = self.layout.hit_test(x, y) {
                    return (true, Some(ShellCommand::OpenPopover(PopoverKind::AppMenu(app_id))));
                }
                (false, None)
            }
            UiEvent::PointerWheel { dx, dy, .. } => {
                if self.layout.max_scroll > 0 {
                    let delta = if dx != 0 { dx } else { -dy } * 28;
                    let next = (model.dock_scroll + delta).clamp(0, self.layout.max_scroll);
                    if next != model.dock_scroll {
                        model.dock_scroll = next;
                        return (true, None);
                    }
                }
                (false, None)
            }
            UiEvent::A11yPerform { node_id, .. } => {
                if let Some((_, target)) = self.a11y_targets.iter().find(|(id, _)| *id == node_id).cloned() {
                    return (true, Some(self.activate_target(&target, model)));
                }
                (false, None)
            }
            _ => (false, None),
        }
    }

    fn activate_target(&self, target: &DockTarget, model: &ShellModel) -> ShellCommand {
        match target {
            DockTarget::Prism => ShellCommand::OpenPrism,
            DockTarget::App(id) => model.dock_app_click(id),
            DockTarget::Network => toggle_popover_cmd(model, PopoverKind::Network),
            DockTarget::Sound => toggle_popover_cmd(model, PopoverKind::Sound),
            DockTarget::Shield => toggle_popover_cmd(model, PopoverKind::Shield),
            DockTarget::ControlCenter => toggle_popover_cmd(model, PopoverKind::ControlCenter),
            DockTarget::Clock => toggle_popover_cmd(model, PopoverKind::Clock),
        }
    }
}

fn toggle_popover_cmd(model: &ShellModel, kind: PopoverKind) -> ShellCommand {
    if model.popover.as_ref() == Some(&kind) { ShellCommand::ClosePopover } else { ShellCommand::OpenPopover(kind) }
}

/// Anchor used by `Compositor::create_panel @17` for the bottom Dock.
pub const DOCK_ANCHOR: Anchor = Anchor::Bottom;
