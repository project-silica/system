//! Grouped controls shared by the preference and device panes.
use super::*;
use alloc::vec;
use silica_protocols::net::tcp::NetConfig;
use silica_ui::brand;
use silica_ui::keymap::KeymapId;
use silica_ui::kit::preferences::OwnedPrefs;
use silica_ui::tokens::{AccentColor, accent_palette};
use silica_ui::tz::ZONES;

pub(super) const fn intro_height(tab: SettingsTab) -> u32 {
    match tab {
        SettingsTab::Appearance => 170,
        SettingsTab::System => brand::SIZE + 57,
        _ => 0,
    }
}

pub(super) const fn position(t: SettingsTab) -> i32 {
    [4, 5, 7, 6, 14, 0, 1, 2, 3, 8, 9, 10, 11, 12, 13][t.index()]
}
pub(super) fn short_label(t: SettingsTab) -> &'static str {
    [
        "Display", "Audio", "Input", "Net", "About", "Style", "Dock", "Access", "Locale", "Time", "Users", "Privacy", "Alerts", "Update",
        "Storage",
    ][t.index()]
}
pub(super) fn symbol(t: SettingsTab) -> SvgIcon {
    use SettingsTab::*;
    match t {
        Appearance => SvgIcon::Sun,
        Dock => SvgIcon::Split,
        Accessibility => SvgIcon::Text,
        Language => SvgIcon::Browser,
        DateTime => SvgIcon::Moon,
        Users => SvgIcon::Lock,
        Privacy => SvgIcon::Shield,
        Notifications => SvgIcon::Bell,
        Updates => SvgIcon::Reload,
        Storage => SvgIcon::Files,
        System => SvgIcon::Info,
        _ => SvgIcon::Settings,
    }
}

impl SettingsApp {
    pub(super) fn render_compact(
        &mut self,
        c: &mut Canvas<'_>,
        th: &Theme,
        w: u32,
        y: i32,
        hits: &mut WindowHeaderHits,
        tree: &mut A11yTree,
    ) {
        let bar = Rect::new(0, y, w, 62);
        let list = tree.push(A11yNode::new(0, Role::TabList, "Settings categories", "", bar));
        let step = (w - 12) / 8;
        hits.tabs.resize(SettingsTab::ALL.len(), Rect::EMPTY);
        for t in SettingsTab::SIDEBAR {
            let pos = position(t);
            let r = Rect::new(6 + (pos % 8) * step as i32, y + pos / 8 * 30, step, 30);
            let active = t == self.tab;
            if active || self.hovered_tab == Some(t) {
                fill_rounded_rect(c, r.inset(1), 9., if active { th.accent_primary } else { th.divider_hairline });
            }
            glass::centered(
                c,
                &mut self.atlas,
                r.inset(2),
                11,
                Weight::Medium,
                if active { th.text_on_accent } else { th.text_primary },
                short_label(t),
            );
            tree.push(
                A11yNode::new(list, Role::Tab, t.label(), "", r)
                    .with_state(if active { STATE_SELECTED } else { 0 })
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
            hits.tabs[t.index()] = r;
        }
    }

    fn add_choice(&mut self, c: &mut Canvas<'_>, th: &Theme, node: A11yNode, choice: Choice, view: Rect) {
        let target = ControlTarget::Choice(choice);
        let r = node.bounds.intersect(view);
        let node = node.with_actions(ACTION_ACTIVATE | ACTION_FOCUS);
        if let Some(nid) = self.push_clipped_a11y(node, view) {
            self.a11y_targets.push((nid, target));
            self.focus_order.push(target);
            self.choices.push((r, choice));
            if self.focused_control == Some(target) {
                draw_focus_ring(c, r.inset(3), th);
            }
        }
    }

    pub(super) fn render_groups(&mut self, c: &mut Canvas<'_>, th: &Theme, view: Rect, scroll: i32, body: u32, groups: &[Group]) {
        let mut y = view.y - scroll + 10;
        let font = (13 * self.extra.prefs.text_scale_pct.clamp(80, 150) / 100) as u16;
        if self.tab == SettingsTab::Appearance {
            let width = view.w.saturating_sub(44) / 2;
            for (index, dark, label) in [(0, false, "Light"), (1, true, "Dark")] {
                let tile = Rect::new(view.x + 16 + index * (width as i32 + 12), y + 6, width, 148);
                let selected = self.dark_theme == dark;
                draw_card_frame(c, tile, th);
                let p = Rect::new(tile.x + 9, tile.y + 9, tile.w.saturating_sub(18), 99);
                if p.w >= 58 {
                    glass::silk(c, p, dark);
                    let sheet = Rect::new(p.x + p.w as i32 / 5, p.y + 14, p.w * 3 / 5, 60);
                    let ink = if dark { Color::rgb(245, 249, 255) } else { Color::rgb(38, 52, 81) };
                    let paper = if dark { Color::rgb(26, 33, 48) } else { Color::rgb(255, 255, 255) };
                    fill_rounded_rect(c, sheet, 6., paper.with_alpha(231));
                    let panel = Rect::new(sheet.x + sheet.w as i32 / 4, sheet.y, sheet.w * 3 / 4, sheet.h);
                    fill_rounded_rect(c, panel, 6., paper);
                    for dy in [10, 20, 30, 40] {
                        fill_rounded_rect(
                            c,
                            Rect::new(sheet.x + 3, sheet.y + dy, sheet.w / 5, 6),
                            2.,
                            if dy == 20 { th.accent_primary } else { ink.with_alpha(30) },
                        );
                    }
                    for dy in [14, 28, 42] {
                        fill_rounded_rect(c, Rect::new(panel.x + 5, sheet.y + dy, panel.w.saturating_sub(10), 7), 3., ink.with_alpha(33));
                    }
                    let dock = Rect::new(p.x + p.w as i32 / 2 - 27, p.bottom() - 17, 54, 13);
                    fill_rounded_rect(c, dock, 6., paper.with_alpha(178));
                    for (i, col) in
                        [Color::rgb(40, 151, 245), Color::rgb(250, 129, 74), Color::rgb(91, 202, 152), ink].into_iter().enumerate()
                    {
                        fill_rounded_rect(c, Rect::new(dock.x + 6 + i as i32 * 11, dock.y + 3, 7, 7), 2., col);
                    }
                }
                if selected {
                    stroke_rounded_rect(c, tile, 14., 2., th.accent_primary);
                }
                glass::centered(
                    c,
                    &mut self.atlas,
                    Rect::new(tile.x, tile.bottom() - 39, tile.w, 36),
                    13,
                    Weight::SemiBold,
                    if selected { th.accent_primary } else { th.text_primary },
                    label,
                );
                self.add_choice(
                    c,
                    th,
                    A11yNode::new(body, Role::Button, label, "", tile).with_state(if selected { STATE_SELECTED } else { 0 }),
                    Choice::Mode(dark),
                    view,
                );
            }
        } else if self.tab == SettingsTab::System && y + intro_height(self.tab) as i32 > view.y {
            brand::draw(c, view.x + view.w as i32 / 2, y + 6, 255);
            let label = Rect::new(view.x, y + brand::SIZE as i32 + 13, view.w, 34);
            glass::centered(c, &mut self.atlas, label, 24, Weight::SemiBold, th.text_primary, "Silica");
            self.push_clipped_a11y(A11yNode::new(body, Role::Label, "Silica", "", label), view);
        }
        y += intro_height(self.tab) as i32;
        for Group(title, rows) in groups {
            let card = Rect::new(view.x + 16, y + 27, view.w.saturating_sub(32), rows.len() as u32 * 42 + 12);
            draw_text(c, &mut self.atlas, card.x + 5, y + 2, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, title);
            y = card.bottom() + 16;
            let Some(parent) = self.push_clipped_a11y(A11yNode::new(body, Role::Panel, *title, "", card), view) else { continue };
            draw_card_frame(c, card, th);
            for (i, Row(label, value, action)) in rows.iter().enumerate() {
                let r = Rect::new(card.x + 14, card.y + 6 + i as i32 * 42, card.w.saturating_sub(28), 42);
                if r.intersect(view).is_empty() {
                    continue;
                }
                if i > 0 {
                    c.blend_rect(Rect::new(r.x, r.y, r.w, 1), th.divider_hairline)
                }
                let toggle = matches!(value.as_str(), "On" | "Off") && *action != Choice::Info;
                let accent = matches!(action, Choice::Accent(_));
                let selected = value == "Selected";
                let edit = matches!(action,Choice::Edit(index) if Some(*index)==self.extra.field);
                let right = if toggle {
                    52
                } else if accent {
                    r.w.saturating_sub(90).min(244)
                } else {
                    r.w / 2
                };
                let max_label = if matches!(action, Choice::Select(..)) {
                    r.w.saturating_sub(34)
                } else if toggle || accent {
                    r.w - right
                } else {
                    (r.w / 2).max(110)
                };
                let inset = if matches!(action, Choice::Select(..)) { 18 } else { 2 };
                draw_text_truncated(
                    c,
                    &mut self.atlas,
                    r.x + inset,
                    r.y + (38 - font as i32) / 2,
                    max_label.saturating_sub(inset as u32 + 4),
                    FontFamily::Sans,
                    font,
                    Weight::Medium,
                    if selected || matches!(action, Choice::Apply | Choice::Password | Choice::Report) {
                        th.accent_primary
                    } else {
                        th.text_primary
                    },
                    label,
                );
                if accent {
                    for color in AccentColor::ALL {
                        let step = right / 8;
                        let button = Rect::new(r.right() - (8 - color as i32) * step as i32, r.y + 5, step, 32);
                        let pal = accent_palette(th.kind, color);
                        let size = step.min(25).saturating_sub(2);
                        let dot = Rect::new(button.x + (step - size) as i32 / 2, r.y + 21 - size as i32 / 2, size, size);
                        fill_rounded_rect(c, dot, size as f32 / 2., pal.primary);
                        let checked = self.extra.prefs.accent == color as u8;
                        if checked {
                            draw_svg_icon(c, SvgIcon::Check, dot.inset(3), pal.text_on_accent);
                        }
                        self.add_choice(
                            c,
                            th,
                            A11yNode::new(parent, Role::Button, color.label(), "", button).with_state(if checked {
                                STATE_SELECTED
                            } else {
                                0
                            }),
                            Choice::Accent(color as u8),
                            view,
                        );
                    }
                    continue;
                }
                if toggle {
                    let state = ToggleState { on: value == "On", ..Default::default() };
                    draw_toggle(c, Rect::new(r.right() - 42, r.y + 9, 42, 24), &state, true, false, th);
                } else if selected {
                    draw_svg_icon(c, SvgIcon::Check, Rect::new(r.right() - 22, r.y + 11, 20, 20), th.accent_primary);
                } else {
                    let arrow = matches!(action, Choice::Options(_) | Choice::Report | Choice::Revoke(_));
                    let end = r.right() - if arrow { 24 } else { 5 };
                    let (width, _) = measure_text(FontFamily::Sans, font, Weight::Regular, value);
                    let width = width.min((end - r.x - max_label as i32).max(0) as u32);
                    if edit && self.extra.replace_input {
                        fill_rounded_rect(c, Rect::new(end - width as i32 - 2, r.y + 8, width + 4, 26), 4., th.accent_tint);
                    }
                    draw_text_truncated(
                        c,
                        &mut self.atlas,
                        end - width as i32,
                        r.y + (38 - font as i32) / 2,
                        width,
                        FontFamily::Sans,
                        font,
                        Weight::Regular,
                        if edit && !self.extra.replace_input { th.accent_primary } else { th.text_secondary },
                        value,
                    );
                    if arrow {
                        draw_svg_icon(c, SvgIcon::ChevronRight, Rect::new(end + 5, r.y + 13, 16, 16), th.text_muted);
                    }
                    if edit {
                        c.fill_rect(Rect::new(end + 1, r.y + 12, 2, 18), th.accent_primary);
                    }
                }
                let role = if toggle {
                    Role::Toggle
                } else if matches!(action, Choice::Edit(_)) {
                    Role::TextInput
                } else if *action == Choice::Info {
                    Role::Row
                } else {
                    Role::Button
                };
                let node = A11yNode::new(parent, role, label, value, r).with_state(if value == "On" {
                    STATE_CHECKED
                } else if selected {
                    STATE_SELECTED
                } else {
                    0
                });
                if *action == Choice::Info {
                    self.push_clipped_a11y(node, view);
                } else {
                    self.add_choice(c, th, node, *action, view);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Choice {
    Info,
    Mode(bool),
    Accent(u8),
    Picture(usize),
    Options(Setting),
    Select(Setting, usize),
    Magnify,
    Hide,
    Motion,
    Transparency,
    Contrast,
    Natural,
    Zone(usize),
    Dnd,
    Revoke(u64),
    Edit(usize),
    Dhcp,
    Apply,
    ResetNetwork,
    Password,
    Report,
    Pin(usize),
    Dismiss(u64),
}
#[derive(Default)]
pub struct NetworkForm {
    pub dhcp: bool,
    pub values: [String; 4],
    pub dirty: bool,
    pub available: bool,
}
impl NetworkForm {
    pub fn load(&mut self, config: NetConfig) {
        self.available = true;
        if self.dirty {
            return;
        }
        self.dhcp = config.dhcp;
        self.values = [format_ipv4(config.ipv4), format!("{}", config.prefix), format_ipv4(config.router), format_ipv4(config.dns)];
    }
    pub fn config(&self) -> Option<NetConfig> {
        let ip = |s: &str| s.parse::<core::net::Ipv4Addr>().ok().map(u32::from);
        let [addr, prefix, router, dns] = &self.values;
        let dns = if dns.is_empty() { 0 } else { ip(dns)? };
        // A hidden, incomplete static draft must not prevent switching to DHCP.
        if self.dhcp {
            return Some(NetConfig { dhcp: true, ipv4: 0, prefix: 0, router: 0, dns });
        }
        let prefix = prefix.parse::<u8>().ok()?;
        let ipv4 = ip(addr)?;
        if prefix == 0 || prefix > 32 || ipv4 == 0 {
            return None;
        }
        Some(NetConfig { dhcp: self.dhcp, ipv4, prefix, router: if router.is_empty() { 0 } else { ip(router)? }, dns })
    }
}

#[derive(Default)]
pub struct Extras {
    pub variable_outputs: Vec<u32>,
    pub prefs: OwnedPrefs,
    pub network: NetworkForm,
    pub pictures: Vec<String>,
    pub apps: Vec<(String, String)>,
    pub grants: Vec<(u64, String, String)>,
    pub notifications: Vec<(u64, String, String)>,
    pub storage: Vec<(String, String)>,
    pub passwords: [String; 3],
    pub field: Option<usize>,
    pub report: bool,
    confirm: Option<u64>,
    pub(super) expanded: Option<Setting>,
    replace_input: bool,
}
impl Extras {
    pub fn cancel_entry(&mut self) {
        self.expanded = None;
        self.field = None;
        self.confirm = None;
        for text in &mut self.passwords {
            let n = text.len();
            text.clear();
            for _ in 0..n {
                text.push('\0');
            }
            core::hint::black_box(&text);
            text.clear();
        }
    }
}
pub(super) struct Group(&'static str, Vec<Row>);
struct Row(String, String, Choice);
fn row(name: &str, value: impl Into<String>, action: Choice) -> Row {
    Row(name.into(), value.into(), action)
}
fn toggle(name: &str, on: bool, action: Choice) -> Row {
    row(name, if on { "On" } else { "Off" }, action)
}
pub(super) fn height(groups: &[Group]) -> u32 {
    groups.iter().map(|g| 55 + g.1.len() as u32 * 42).sum()
}
const REGIONS: [(&str, &str); 8] = [
    ("en-US", "English (US)"),
    ("en-GB", "English (UK)"),
    ("de-DE", "German (Germany)"),
    ("fr-FR", "French (France)"),
    ("es-ES", "Spanish (Spain)"),
    ("pt-BR", "Portuguese (Brazil)"),
    ("ja-JP", "Japanese (Japan)"),
    ("ar-SA", "Arabic (Saudi Arabia)"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Setting {
    Resolution(u32),
    Layout,
    Locale,
    Size,
    Scale,
    TextScale,
    Rate,
    Delay,
    Speed,
}
const MODES: &[(u32, u32)] = &[(800, 600), (1024, 768), (1280, 720), (1280, 800), (1600, 900), (1920, 1080)];
impl Setting {
    fn numbers(self) -> (&'static [u32], &'static str) {
        match self {
            Self::Size => (&[32, 40, 48, 56, 64], " px"),
            Self::Scale => (&[100, 150, 200], "%"),
            Self::TextScale => (&[80, 90, 100, 110, 120, 130, 140, 150], "%"),
            Self::Rate => (&[5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60], " Hz"),
            Self::Delay => (&[200, 300, 400, 500, 600, 700, 800], " ms"),
            Self::Speed => (&[25, 50, 75, 100, 125, 150, 175, 200, 225, 250], "%"),
            _ => (&[], ""),
        }
    }
    fn entries(self, p: &OwnedPrefs) -> Vec<(String, bool)> {
        match self {
            Self::Layout => KeymapId::ALL.iter().map(|l| (l.label().into(), l.id() == p.keyboard_layout)).collect(),
            Self::Locale => REGIONS.iter().map(|&(id, name)| (name.into(), id == p.locale)).collect(),
            _ => {
                let (values, unit) = self.numbers();
                let current = match self {
                    Self::Size => p.dock_size,
                    Self::Scale => p.scale_pct,
                    Self::Rate => p.key_repeat_rate_hz,
                    Self::Speed => p.pointer_speed,
                    Self::TextScale => p.text_scale_pct,
                    Self::Delay => p.key_repeat_delay_ms,
                    _ => return Vec::new(),
                };
                values.iter().map(|v| (format!("{v}{unit}"), current == *v)).collect()
            }
        }
    }
    fn apply(self, index: usize, p: &mut OwnedPrefs) -> Option<()> {
        match self {
            Self::Locale => p.locale = REGIONS.get(index)?.0.into(),
            Self::Layout => p.keyboard_layout = KeymapId::ALL.get(index)?.id().into(),
            _ => {
                let value = *self.numbers().0.get(index)?;
                match self {
                    Self::Size => p.dock_size = value,
                    Self::Scale => p.scale_pct = value,
                    Self::TextScale => p.text_scale_pct = value,
                    Self::Rate => p.key_repeat_rate_hz = value,
                    Self::Delay => p.key_repeat_delay_ms = value,
                    Self::Speed => p.pointer_speed = value,
                    _ => return None,
                }
            }
        }
        Some(())
    }
}

impl SettingsApp {
    pub(super) fn groups(&self) -> Vec<Group> {
        use Choice::*;
        use Setting::*;
        use SettingsTab as T;
        let x = &self.extra;
        let p = &x.prefs;
        let sys = &self.snapshot.system;
        let mut groups = Vec::new();
        let mut group = |title, mut rows: Vec<Row>| {
            if let Some(setting) = x.expanded
                && let Some(at) = rows.iter().position(|r| r.2 == Options(setting))
            {
                let items = if let Setting::Resolution(id) = setting {
                    MODES
                        .iter()
                        .map(|&(w, h)| {
                            (format!("{w} × {h}"), self.snapshot.displays.iter().any(|d| d.id == id && (d.width, d.height) == (w, h)))
                        })
                        .collect()
                } else {
                    setting.entries(p)
                }
                .into_iter()
                .enumerate()
                .map(|(index, (label, checked))| row(&label, if checked { "Selected" } else { "" }, Select(setting, index)));
                rows.splice(at + 1..at + 1, items);
            }
            groups.push(Group(title, rows));
        };
        match self.tab {
            T::Appearance => {
                group("Colors", vec![row("Accent color", AccentColor::from_u8(p.accent).label(), Accent(p.accent))]);
                let mut rows = vec![row("Silica Glass", if p.wallpaper.is_empty() { "Selected" } else { "Automatic" }, Picture(0))];
                for (i, path) in x.pictures.iter().enumerate() {
                    rows.push(row(
                        path.trim_start_matches("Pictures/"),
                        if p.wallpaper == *path { "Selected" } else { "PNG" },
                        Picture(i + 1),
                    ))
                }
                if x.pictures.is_empty() {
                    rows.push(row("Personal wallpapers", "Add a PNG to Pictures", Info))
                }
                group("Wallpaper", rows);
            }
            T::Dock => {
                group(
                    "Dock",
                    vec![
                        row("Icon size", format!("{} px", p.dock_size), Options(Size)),
                        toggle("Magnify on hover", p.dock_magnify, Magnify),
                        toggle("Automatically hide", p.dock_autohide, Hide),
                    ],
                );
                let mut rows = Vec::new();
                for (i, (id, name)) in x.apps.iter().enumerate() {
                    rows.push(toggle(name, p.dock_pins.contains(id), Pin(i)))
                }
                if rows.is_empty() {
                    rows.push(row("Pinned apps", format!("{}", p.dock_pins.len()), Info))
                }
                group("Keep in Dock", rows);
            }
            T::Accessibility => {
                group(
                    "Display",
                    vec![
                        toggle("Reduce transparency", p.reduce_transparency, Transparency),
                        toggle("Increase contrast", p.increase_contrast, Contrast),
                        row("Text size", format!("{}%", p.text_scale_pct), Options(TextScale)),
                    ],
                );
                group("Motion", vec![toggle("Reduce motion", p.reduce_motion, Motion)]);
            }
            T::Language => group(
                "Language & Region",
                vec![
                    row(
                        "Language and region",
                        REGIONS.iter().find(|(id, _)| *id == p.locale).map_or(p.locale.as_str(), |r| r.1),
                        Options(Locale),
                    ),
                    row("Keyboard layout", KeymapId::from_id(&p.keyboard_layout).label(), Options(Layout)),
                ],
            ),
            T::Displays => {
                let mut rows = Vec::new();
                if self.snapshot.displays.is_empty() {
                    rows.push(row("Resolution", "No display", Info));
                }
                for d in &self.snapshot.displays {
                    let label = if self.snapshot.displays.len() == 1 {
                        String::from("Resolution")
                    } else {
                        format!("Display {} · Resolution", d.id + 1)
                    };
                    let live = x.variable_outputs.contains(&d.id);
                    let suffix = if live { "" } else { " · Fixed" };
                    rows.push(row(
                        &label,
                        format!("{} × {}{suffix}", d.width, d.height),
                        if live { Options(Resolution(d.id)) } else { Info },
                    ));
                }
                rows.push(row("Preferred scale", format!("{}%", p.scale_pct), Options(Scale)));
                group("Display settings", rows);
            }
            T::Input => {
                group(
                    "Keyboard",
                    vec![
                        row("Layout", KeymapId::from_id(&p.keyboard_layout).label(), Options(Layout)),
                        row("Delay until repeat", format!("{} ms", p.key_repeat_delay_ms), Options(Delay)),
                        row("Repeat rate", format!("{} Hz", p.key_repeat_rate_hz), Options(Rate)),
                    ],
                );
                group(
                    "Pointer",
                    vec![
                        row("Tracking speed", format!("{}%", p.pointer_speed), Options(Speed)),
                        toggle("Natural scrolling", p.natural_scroll, Natural),
                    ],
                );
            }
            T::Network => {
                let net = &x.network;
                if net.available {
                    let mut rows = vec![toggle("Use DHCP", net.dhcp, Dhcp)];
                    for (i, name) in ["IPv4 address", "Prefix length", "Router", "DNS server"].into_iter().enumerate() {
                        if !net.dhcp || i == 3 {
                            let value = &net.values[i];
                            let automatic = i == 3 && (value.is_empty() || value == "0.0.0.0") && x.field != Some(i);
                            rows.push(row(name, if automatic { "Automatic" } else { value.as_str() }, Edit(i)))
                        }
                    }
                    if net.dirty {
                        rows.push(row("Apply configuration", "Unsaved", Apply));
                        rows.push(row("Discard changes", "", ResetNetwork));
                    }
                    group("TCP/IP", rows);
                }
            }
            T::DateTime => {
                group("Time zone", vec![row("Current zone", &p.timezone, Info)]);
                group(
                    "Choose a time zone",
                    ZONES
                        .iter()
                        .enumerate()
                        .map(|(i, z)| row(z.city, if z.id == p.timezone { "Selected" } else { z.id }, Zone(i)))
                        .collect(),
                );
            }
            T::Users => {
                group("Signed in", vec![row("Account", &sys.session_user, Info)]);
                let mut rows = Vec::new();
                for (i, label) in ["Current passphrase", "New passphrase", "Confirm passphrase"].into_iter().enumerate() {
                    rows.push(row(label, "•".repeat(x.passwords[i].chars().count().min(16)), Edit(i + 4)));
                }
                rows.push(row("Change passphrase", "", Password));
                group("Security", rows);
            }
            T::Privacy => {
                group("Startup security", vec![row("Measured Boot", if sys.tpm_verified { "Verified" } else { "Unverified" }, Info)]);
                let mut rows = Vec::new();
                for (id, app, scope) in &x.grants {
                    rows.push(row(app, if x.confirm == Some(*id) { "Confirm revocation" } else { scope }, Revoke(*id)))
                }
                if rows.is_empty() {
                    rows.push(row("Active grants", "None reported", Info))
                }
                group("App permissions", rows);
            }
            T::Notifications => {
                group("Focus", vec![toggle("Do Not Disturb", p.dnd, Dnd)]);
                let mut rows = Vec::new();
                for (id, app, text) in &x.notifications {
                    rows.push(row(app, format!("{text}  ×"), Dismiss(*id)))
                }
                if rows.is_empty() {
                    rows.push(row("Notifications", "No recent alerts", Info))
                }
                group("Recent alerts", rows);
            }
            T::Updates => {
                let mut rows = Vec::new();
                match &sys.slots {
                    SlotsState::Installed { running, active, trial, tries, slots } => {
                        rows.push(row("Running slot", format!("{running:?}"), Info));
                        rows.push(row("Active slot", format!("{active:?}"), Info));
                        rows.push(row("Trial", format!("{trial:?} · {tries} tries"), Info));
                        for s in slots {
                            rows.push(row(&format!("System {}", s.system), format!("Epoch {} · {} MiB", s.epoch, s.bytes >> 20), Info))
                        }
                    }
                    SlotsState::Live => rows.push(row("Live image", "Install to enable updates", Info)),
                    SlotsState::Unavailable => rows.push(row("Update status", "Unavailable", Info)),
                }
                group("Software Update", rows);
            }
            T::Storage => {
                let mut rows: Vec<_> = x.storage.iter().map(|(a, b)| row(a, b, Info)).collect();
                if rows.is_empty() {
                    rows.push(row("Storage", "No volumes reported", Info))
                }
                group("Volumes", rows);
            }
            T::System => {
                group(
                    "About",
                    vec![row("Version", &sys.os_version, Info), row("System Report", if x.report { "Hide" } else { "Show" }, Report)],
                );
                if x.report {
                    let mut rows = vec![
                        row("Displays", format!("{}", self.snapshot.displays.len()), Info),
                        row("Compositor restarts", format!("{}", sys.compositor_restarts), Info),
                    ];
                    for d in &self.snapshot.input_devices {
                        rows.push(row(&d.driver, format!("0x{:04x}", d.id), Info))
                    }
                    for d in &self.snapshot.network.adapters {
                        rows.push(row(&d.driver, "Network", Info))
                    }
                    group("Hardware", rows);
                }
            }
            T::Audio => {}
        }
        groups
    }
    pub(super) fn choose(&mut self, choice: Choice) -> EventOutcome {
        use Choice::*;
        let x = &mut self.extra;
        x.field = None;
        self.status_note = None;
        let p = &mut x.prefs;
        let mut action = Some(SettingsAction::SavePreferences);
        let expanded = x.expanded.take();
        match choice {
            Info => action = None,
            Mode(dark) => return self.emit_theme(dark),
            Accent(i) => p.accent = i,
            Picture(i) => {
                p.wallpaper = if i == 0 {
                    String::new()
                } else {
                    let Some(path) = x.pictures.get(i - 1) else { return EventOutcome::default() };
                    path.clone()
                }
            }
            Options(s) => {
                if expanded != Some(s) {
                    x.expanded = Some(s);
                }
                action = None;
            }
            Select(Setting::Resolution(id), index) => {
                let Some(&(w, h)) = MODES.get(index) else { return EventOutcome::default() };
                if expanded != Some(Setting::Resolution(id)) || !x.variable_outputs.contains(&id) {
                    return EventOutcome::default();
                }
                action = Some(SettingsAction::SelectMode(id, w, h));
            }
            Select(s, index) => {
                if expanded != Some(s) || s.apply(index, p).is_none() {
                    return EventOutcome::default();
                }
                self.focused_control = Some(ControlTarget::Choice(Options(s)));
            }
            Magnify => p.dock_magnify = !p.dock_magnify,
            Hide => p.dock_autohide = !p.dock_autohide,
            Motion => p.reduce_motion = !p.reduce_motion,
            Transparency => p.reduce_transparency = !p.reduce_transparency,
            Contrast => p.increase_contrast = !p.increase_contrast,
            Natural => p.natural_scroll = !p.natural_scroll,
            Zone(i) => p.timezone = ZONES[i].id.into(),
            Dnd => p.dnd = !p.dnd,
            Pin(i) => {
                let Some((id, _)) = x.apps.get(i) else { return EventOutcome::default() };
                if p.dock_pins.contains(id) { p.dock_pins.retain(|v| v != id) } else { p.dock_pins.push(id.clone()) }
            }
            Edit(i) => {
                x.field = Some(i);
                x.replace_input = i < 4;
                action = None
            }
            Apply => action = Some(SettingsAction::SaveNetwork),
            ResetNetwork => {
                x.network.dirty = false;
                action = Some(SettingsAction::ResetNetwork);
            }
            Dhcp => {
                x.network.dhcp = !x.network.dhcp;
                x.network.dirty = true;
                action = None
            }
            Password => {
                if x.passwords[1] != x.passwords[2] || x.passwords[1].chars().count() < 4 {
                    self.status_note = Some("Enter matching passphrases of at least four characters.".into());
                    action = None
                } else {
                    action = Some(SettingsAction::ChangePassphrase)
                }
            }
            Revoke(id) => {
                if x.confirm == Some(id) {
                    x.confirm = None;
                    action = Some(SettingsAction::Revoke(id))
                } else {
                    x.confirm = Some(id);
                    action = None
                }
            }
            Dismiss(id) => action = Some(SettingsAction::Dismiss(id)),
            Report => {
                x.report = !x.report;
                action = None
            }
        }
        EventOutcome { needs_redraw: true, action }
    }
    pub(super) fn edit_field(&mut self, usage: u16, ch: u32, mods: u8) -> EventOutcome {
        let i = self.extra.field.unwrap();
        if matches!(usage, wkey::ENTER | wkey::TAB | 0x29) {
            self.extra.field = None;
            if usage == wkey::TAB {
                self.step_focus(if mods & MOD_SHIFT != 0 { -1 } else { 1 });
                if let Some(ControlTarget::Choice(Choice::Edit(j))) = self.focused_control {
                    self.extra.replace_input = j < 4;
                    self.extra.field = Some(j)
                }
            }
        } else {
            if usage != 0x2a && (char::from_u32(ch).is_none_or(|c| c.is_control() || (i < 4 && !c.is_ascii_digit() && c != '.'))) {
                return EventOutcome::default();
            }
            let field = if i < 4 {
                self.extra.network.dirty = true;
                &mut self.extra.network.values[i]
            } else {
                &mut self.extra.passwords[i - 4]
            };
            if self.extra.replace_input {
                field.clear();
                self.extra.replace_input = false;
            }
            if usage == 0x2a {
                field.pop();
            } else if let Some(c) = char::from_u32(ch)
                && !c.is_control()
                && field.len() + c.len_utf8() <= 64
                && (i >= 4 || c.is_ascii_digit() || c == '.')
            {
                field.push(c);
            }
        }
        EventOutcome { needs_redraw: true, action: None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn picker_commits_only_a_selected_value() {
        let mut app = SettingsApp::new(false, 820, 620);
        app.set_tab(SettingsTab::Displays);
        assert_eq!(app.choose(Choice::Options(Setting::Scale)).action, None);
        assert_eq!(app.extra.prefs.scale_pct, 100);
        assert_eq!(app.choose(Choice::Select(Setting::Scale, 1)).action, Some(SettingsAction::SavePreferences));
        assert_eq!(app.extra.prefs.scale_pct, 150);
        assert_eq!(app.choose(Choice::Select(Setting::Scale, 2)).action, None);
        assert_eq!(app.extra.prefs.scale_pct, 150);
        app.choose(Choice::Options(Setting::Layout));
        app.set_tab(SettingsTab::Network);
        assert!(app.extra.expanded.is_none());
    }
    #[test]
    fn static_drafts_do_not_block_dhcp_and_dns_is_independent() {
        let mut net = NetworkForm { values: ["10.1.2.3".into(), "24".into(), "".into(), "9.9.9.9".into()], ..Default::default() };
        let cfg = net.config().unwrap();
        assert_eq!(cfg.ipv4, 0x0a010203);
        assert_eq!(cfg.router, 0);
        net.values[0] = "10.".into();
        assert!(net.config().is_none());
        net.dhcp = true;
        let cfg = net.config().unwrap();
        assert_eq!(cfg.dns, 0x09090909);
        assert!(cfg.dhcp);
        net.values[3] = "1.1.1.256".into();
        assert!(net.config().is_none());
    }
}
