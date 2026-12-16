//! Pure `#![no_std]` data model, Dock ordering/overflow engine, Command Prism
//! search index, and shell interaction state for `shelld`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_protocols::session::manager::PowerAction;
use silica_ui::icons::{AppIcon, SvgIcon};

/// Installed application metadata mirrored from `silica.session.Manager::apps`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellApp {
    pub app_id: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub running: bool,
    pub restarts: u32,
}

/// Open window summary mirrored from `silica.ui.Compositor::windows` (MRU order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellWindow {
    pub surface_id: u32,
    pub app_id: String,
    pub title: String,
    pub focused: bool,
    pub minimized: bool,
    pub fullscreen: bool,
}

/// Active capability grant mirrored from `silica.session.Manager::list_grants`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellGrant {
    pub grant_id: u64,
    pub app_id: String,
    pub app_name: String,
    pub scope_label: String,
}

/// Notification item mirrored from `silica.ui.Notifications::list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellNotif {
    pub id: u64,
    pub app_id: String,
    pub title: String,
    pub body: String,
    pub actions: Vec<String>,
    pub timestamp_s: u64,
    pub read: bool,
}

/// Audio output device summary mirrored from `silica.audio.Mixer::list_outputs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioOutput {
    pub id: u32,
    pub name: String,
    pub active: bool,
}

/// Audio capture input device summary mirrored from `silica.audio.Mixer::list_inputs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioInput {
    pub id: u32,
    pub name: String,
    pub active: bool,
}

/// Live audio mixer snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioSnapshot {
    pub volume_pct: u32,
    pub muted: bool,
    pub input_muted: bool,
    pub outputs: Vec<AudioOutput>,
    pub inputs: Vec<AudioInput>,
}

impl Default for AudioSnapshot {
    fn default() -> Self {
        Self { volume_pct: 65, muted: false, input_muted: false, outputs: Vec::new(), inputs: Vec::new() }
    }
}

/// Live network state mirrored from `silica.net.Tcp::inspect` (truthful; zero guessed link speed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetSnapshot {
    pub ipv4: u32,
    pub prefix: u8,
    pub router: u32,
    pub active_conns: u32,
}

impl NetSnapshot {
    pub const fn is_up(&self) -> bool {
        self.ipv4 != 0
    }

    pub fn ipv4_str(&self) -> String {
        if self.ipv4 == 0 {
            return String::from("Offline");
        }
        let b = self.ipv4.to_be_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }

    pub fn router_str(&self) -> String {
        if self.router == 0 {
            return String::from("None");
        }
        let b = self.router.to_be_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }

    pub fn short_label(&self) -> String {
        if self.ipv4 == 0 { String::from("Offline") } else { String::from("Online") }
    }
}

/// Cached home-file search entry (lazily walked, bounded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeFileEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
}

/// Subset of user preferences relevant to the desktop shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellPrefs {
    pub dark_theme: bool,
    pub accent: u8,
    pub dock_pins: Vec<String>,
    pub dock_size: u32,
    pub dock_magnify: bool,
    pub reduce_motion: bool,
    pub dock_autohide: bool,
    pub timezone: String,
    pub locale: String,
    pub dnd: bool,
}

impl Default for ShellPrefs {
    fn default() -> Self {
        Self {
            dark_theme: false,
            accent: 0,
            dock_pins: vec![String::from("files"), String::from("settings"), String::from("terminal"), String::from("browser")],
            dock_size: 48,
            dock_magnify: false,
            reduce_motion: false,
            dock_autohide: false,
            timezone: String::from("UTC"),
            locale: "en-US".into(),
            dnd: false,
        }
    }
}

/// Which Dock popover is currently open (mutually exclusive).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PopoverKind {
    Clock,
    Network,
    Sound,
    Shield,
    ControlCenter,
    AppMenu(String),
}

/// Which centered shell overlay is currently open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayKind {
    None,
    Prism,
    Switcher,
}

/// One visual item on the left (applications) side of the Dock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockAppSlot {
    pub app_id: String,
    pub name: String,
    pub pinned: bool,
    pub running: bool,
    pub focused: bool,
    pub minimized_only: bool,
    pub window_count: usize,
}

/// Grouped result item inside Command Prism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrismResult {
    pub group: &'static str,
    pub title: String,
    pub subtitle: String,
    pub icon: SvgIcon,
    pub command: ShellCommand,
}

/// Concrete side-effect returned by shell UI interactions for `main.rs` to execute over IDL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellCommand {
    LaunchApp(String),
    FocusWindow(u32),
    MinimizeWindow(u32),
    RestoreWindow(u32),
    CloseWindow(u32),
    ForceQuitApp(String),
    TogglePinApp(String),
    MovePin(String, usize),
    SetTheme(bool),
    SetAccent(u8),
    SetDnd(bool),
    SetVolume(u32, bool),
    SelectAudioOutput(u32),
    SelectAudioInput(u32),
    SetInputMute(bool),
    RevokeGrant(u64),
    DismissNotif(u64),
    RespondNotif(u64, u32),
    Power(PowerAction),
    OpenPopover(PopoverKind),
    ClosePopover,
    OpenPrism,
    CloseOverlay,
}

/// Map an `app_id` to its crisp squircle [`AppIcon`] (with deterministic fallback for third-party apps).
pub fn app_icon_for(app_id: &str) -> AppIcon {
    match app_id {
        "files" => AppIcon::Files,
        "settings" => AppIcon::Settings,
        "terminal" => AppIcon::Terminal,
        "browser" | "servo" => AppIcon::Browser,
        "text" | "notes" => AppIcon::Text,
        _ => AppIcon::Files,
    }
}

/// Settings categories searchable directly from Command Prism.
pub const SETTINGS_PAGES: [(&str, &str, &str); 15] = [
    ("Appearance", "Theme, accent color, and wallpaper", "settings:appearance"),
    ("Dock", "Pin order, icon size, magnification, auto-hide", "settings:dock"),
    ("Accessibility", "Reduce transparency, contrast, text size", "settings:accessibility"),
    ("Language & Region", "Locale, formats, keyboard layouts", "settings:language"),
    ("Displays", "Resolution, scale, and arrangement", "settings:displays"),
    ("Sound", "Output device, master volume, alerts", "settings:audio"),
    ("Network", "IPv4 status, DHCP or static config, DNS", "settings:network"),
    ("Keyboard & Pointer", "Repeat rate, pointer speed, scroll", "settings:input"),
    ("Date & Time", "Timezone and automatic clock sync", "settings:datetime"),
    ("Users & Passphrase", "Account name and local passphrase", "settings:users"),
    ("Privacy & Permissions", "Inspect and revoke app capabilities", "settings:privacy"),
    ("Notifications", "Do Not Disturb and per-app alerts", "settings:notifications"),
    ("Software Update", "System slots, updates, and rollback", "settings:updates"),
    ("Storage", "Home and external volumes", "settings:storage"),
    ("About This Machine", "Hardware, storage, startup security", "settings:system"),
];

/// Complete pure shell state synchronized from `sessiond`, `compositor`, `audiod`, and `netd`.
#[derive(Clone, Debug)]
pub struct ShellModel {
    pub locked: bool,
    pub configured: bool,
    pub user: String,
    pub tpm_verified: bool,
    pub prefs: ShellPrefs,
    pub apps: Vec<ShellApp>,
    pub windows: Vec<ShellWindow>,
    pub grants: Vec<ShellGrant>,
    pub notifications: Vec<ShellNotif>,
    pub audio: AudioSnapshot,
    pub net: NetSnapshot,
    pub home_files: Vec<HomeFileEntry>,
    pub wall_secs: Option<u64>,
    pub uptime_secs: u64,
    pub popover: Option<PopoverKind>,
    pub overlay: OverlayKind,
    pub prism_query: String,
    pub prism_selected: usize,
    pub switcher_selected: usize,
    pub dock_scroll: i32,
}

impl Default for ShellModel {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellModel {
    pub fn new() -> Self {
        Self {
            locked: true,
            configured: false,
            user: String::from("silica"),
            tpm_verified: false,
            prefs: ShellPrefs::default(),
            apps: Vec::new(),
            windows: Vec::new(),
            grants: Vec::new(),
            notifications: Vec::new(),
            audio: AudioSnapshot::default(),
            net: NetSnapshot::default(),
            home_files: Vec::new(),
            wall_secs: None,
            uptime_secs: 0,
            popover: None,
            overlay: OverlayKind::None,
            prism_query: String::new(),
            prism_selected: 0,
            switcher_selected: 0,
            dock_scroll: 0,
        }
    }

    /// Resolve local time strings `(hh_mm, date_short, date_long)` using `prefs.timezone`.
    pub fn formatted_clock(&self) -> (String, String, String) {
        match self.wall_secs {
            Some(utc) => {
                let lt = silica_ui::tz::resolve_local_time(utc as i64, &self.prefs.timezone);
                let (day, month, year) = (lt.day, lt.month, lt.year);
                let (short, long) = match self.prefs.locale.as_str() {
                    "en-GB" => (format!("{day} {}", lt.month_short()), format!("{day} {} {year}", lt.month_short())),
                    "de-DE" => (format!("{day:02}.{month:02}."), format!("{day:02}.{month:02}.{year}")),
                    "ja-JP" => (format!("{month:02}/{day:02}"), format!("{year}/{month:02}/{day:02}")),
                    "es-ES" | "fr-FR" | "pt-BR" | "ar-SA" => (format!("{day:02}/{month:02}"), format!("{day:02}/{month:02}/{year}")),
                    _ => (lt.format_date_short(), lt.format_date_long()),
                };
                (lt.format_hm(), short, long)
            }
            None => {
                let days = self.uptime_secs / 86_400;
                let hours = (self.uptime_secs / 3600) % 24;
                let mins = (self.uptime_secs / 60) % 60;
                (format!("{hours:02}:{mins:02}"), format!("UP {days}d"), format!("Uptime {days}d {hours:02}h {mins:02}m"))
            }
        }
    }

    /// Build the ordered list of Dock application slots:
    /// 1. Pinned apps (in `prefs.dock_pins` order, filtered to installed apps).
    /// 2. Running unpinned apps. The full library remains searchable in Prism.
    pub fn dock_apps(&self) -> Vec<DockAppSlot> {
        let mut out = Vec::new();
        let make_slot = |app_id: &str, name: &str, pinned: bool, running_flag: bool| -> DockAppSlot {
            let matching: Vec<&ShellWindow> = self.windows.iter().filter(|w| w.app_id.eq_ignore_ascii_case(app_id)).collect();
            let running = running_flag || !matching.is_empty();
            let focused = matching.iter().any(|w| w.focused && !w.minimized) && self.overlay == OverlayKind::None;
            let minimized_only = !matching.is_empty() && matching.iter().all(|w| w.minimized);
            DockAppSlot {
                app_id: String::from(app_id),
                name: String::from(name),
                pinned,
                running,
                focused,
                minimized_only,
                window_count: matching.len(),
            }
        };

        // 1. Pinned apps in user preference order.
        for pin in &self.prefs.dock_pins {
            if let Some(app) = self.apps.iter().find(|a| a.app_id == *pin)
                && !out.iter().any(|s: &DockAppSlot| s.app_id == app.app_id)
            {
                out.push(make_slot(&app.app_id, &app.name, true, app.running));
            }
        }
        for app in &self.apps {
            if app.running && !out.iter().any(|s| s.app_id == app.app_id) {
                out.push(make_slot(&app.app_id, &app.name, false, true));
            }
        }
        // 3. Any running window whose app_id was not in `self.apps` yet.
        for w in &self.windows {
            if !w.app_id.is_empty() && !out.iter().any(|s| s.app_id.eq_ignore_ascii_case(&w.app_id)) {
                let name = if w.title.is_empty() { w.app_id.as_str() } else { w.title.as_str() };
                out.push(make_slot(&w.app_id, name, false, true));
            }
        }
        out
    }

    /// Click semantics on a Dock app icon:
    /// - Focused visible window -> minimize it.
    /// - Minimized or unfocused window -> focus/restore it.
    /// - Not running -> launch it.
    pub fn dock_app_click(&self, app_id: &str) -> ShellCommand {
        if let Some(w) = self.windows.iter().find(|w| w.app_id.eq_ignore_ascii_case(app_id)) {
            if w.focused && !w.minimized {
                ShellCommand::MinimizeWindow(w.surface_id)
            } else if w.minimized {
                ShellCommand::RestoreWindow(w.surface_id)
            } else {
                ShellCommand::FocusWindow(w.surface_id)
            }
        } else {
            ShellCommand::LaunchApp(String::from(app_id))
        }
    }

    /// Build deduplicated, grouped Command Prism results matching `self.prism_query`.
    pub fn prism_results(&self) -> Vec<PrismResult> {
        let q = self.prism_query.trim();
        let mut results = Vec::new();
        let matches_q = |a: &str, b: &str| -> bool { q.is_empty() || contains_ci(a, q) || contains_ci(b, q) };

        // A category title beats incidental words in an app description.
        let page_match = !q.is_empty() && SETTINGS_PAGES.iter().any(|(title, _, _)| contains_ci(title, q));

        // 1. Applications (strictly deduplicated by app_id).
        let mut seen_apps: Vec<&str> = Vec::new();
        for app in &self.apps {
            if seen_apps.contains(&app.app_id.as_str()) {
                continue;
            }
            if matches_q(&app.name, &app.app_id) || (!page_match && contains_ci(&app.description, q)) {
                seen_apps.push(app.app_id.as_str());
                let subtitle = if !app.description.is_empty() {
                    app.description.clone()
                } else if app.running {
                    String::from("Running application")
                } else {
                    format!("Application · v{}", app.version)
                };
                let icon = match app.app_id.as_str() {
                    "files" => SvgIcon::Files,
                    "settings" => SvgIcon::Settings,
                    "terminal" => SvgIcon::Terminal,
                    "browser" | "servo" => SvgIcon::Browser,
                    "text" => SvgIcon::Text,
                    _ => SvgIcon::Prism,
                };
                results.push(PrismResult {
                    group: "Applications",
                    title: app.name.clone(),
                    subtitle,
                    icon,
                    command: ShellCommand::LaunchApp(app.app_id.clone()),
                });
            }
        }

        // 2. Settings pages (shown on query match, or top 2 when empty).
        let mut settings_added = 0usize;
        for &(title, sub, target) in &SETTINGS_PAGES {
            if q.is_empty() && settings_added >= 2 {
                break;
            }
            if matches_q(title, sub) {
                results.push(PrismResult {
                    group: "Settings",
                    title: String::from(title),
                    subtitle: String::from(sub),
                    icon: SvgIcon::Settings,
                    command: ShellCommand::LaunchApp(String::from(target)),
                });
                settings_added += 1;
            }
        }

        // 3. System Actions.
        let actions: [(&str, &str, SvgIcon, ShellCommand); 5] = [
            (
                if self.prefs.dark_theme { "Switch to Light Theme" } else { "Switch to Dark Theme" },
                "Toggle Light / Dark",
                if self.prefs.dark_theme { SvgIcon::Sun } else { SvgIcon::Moon },
                ShellCommand::SetTheme(!self.prefs.dark_theme),
            ),
            (
                "Open Capability Shield",
                "Inspect and revoke active app permissions",
                SvgIcon::Shield,
                ShellCommand::OpenPopover(PopoverKind::Shield),
            ),
            (
                if self.prefs.dnd { "Turn Off Do Not Disturb" } else { "Turn On Do Not Disturb" },
                "Toggle notification banners",
                SvgIcon::Bell,
                ShellCommand::SetDnd(!self.prefs.dnd),
            ),
            ("Lock Screen", "Lock desktop behind passphrase screen", SvgIcon::Lock, ShellCommand::Power(PowerAction::Lock)),
            ("Shut Down", "Stop services cleanly and power off", SvgIcon::Power, ShellCommand::Power(PowerAction::ShutDown)),
        ];
        for (title, sub, icon, cmd) in actions {
            if matches_q(title, sub) {
                results.push(PrismResult { group: "Actions", title: String::from(title), subtitle: String::from(sub), icon, command: cmd });
            }
        }

        // 4. Home files (shown when query is non-empty, bounded to 6 hits).
        if !q.is_empty() {
            let mut file_hits = 0usize;
            for f in &self.home_files {
                if file_hits >= 6 {
                    break;
                }
                if contains_ci(&f.name, q) || contains_ci(&f.rel_path, q) {
                    results.push(PrismResult {
                        group: "Files",
                        title: f.name.clone(),
                        subtitle: f.rel_path.clone(),
                        icon: if f.is_dir { SvgIcon::Files } else { SvgIcon::Text },
                        command: ShellCommand::LaunchApp(String::from("files")),
                    });
                    file_hits += 1;
                }
            }
        }

        results
    }

    /// Newest unread notification eligible for a top-right glass banner (suppressed when DND is on).
    pub fn banner_notification(&self) -> Option<&ShellNotif> {
        if self.prefs.dnd || self.locked {
            return None;
        }
        self.notifications.iter().rev().find(|n| !n.read)
    }

    /// Insert before the visible pinned slot at the drop position. Hidden
    /// pins for unavailable bundles keep their relative order.
    pub fn move_pin(&mut self, app_id: String, index: usize) {
        self.prefs.dock_pins.retain(|id| id != &app_id);
        let pos = self
            .prefs
            .dock_pins
            .iter()
            .enumerate()
            .filter(|(_, id)| self.apps.iter().any(|a| &a.app_id == *id))
            .nth(index)
            .map_or(self.prefs.dock_pins.len(), |(pos, _)| pos);
        self.prefs.dock_pins.insert(pos, app_id);
    }

    /// Whether `app_id` is currently pinned in the Dock.
    /// Whether any non-minimized window is currently in `Tile::Fullscreen` (hides the Dock).
    pub fn has_fullscreen_window(&self) -> bool {
        self.windows.iter().any(|w| w.fullscreen && !w.minimized)
    }

    /// Whether any active capability grant represents a live user-consented Screen Sharing stream.
    pub fn has_active_screencast(&self) -> bool {
        self.grants.iter().any(|g| g.scope_label.starts_with("Screen sharing:"))
    }

    /// Whether any active capability grant represents a live Microphone capture grant.
    pub fn has_active_microphone(&self) -> bool {
        self.grants.iter().any(|g| g.scope_label == "Microphone")
    }

    /// Whether any active capability grant represents a live Camera capture grant.
    pub fn has_active_camera(&self) -> bool {
        self.grants.iter().any(|g| g.scope_label == "Camera")
    }

    /// Whether any live privacy-sensitive media capture (screen, mic, or camera) is active.
    pub fn has_active_media_capture(&self) -> bool {
        self.has_active_screencast() || self.has_active_microphone() || self.has_active_camera()
    }

    /// Human-readable summary of active media capture grants for the Dock indicator.
    pub fn active_media_capture_summary(&self) -> String {
        let mut parts: Vec<&'static str> = Vec::new();
        if self.has_active_screencast() {
            parts.push("Screen sharing");
        }
        if self.has_active_microphone() {
            parts.push("Microphone");
        }
        if self.has_active_camera() {
            parts.push("Camera");
        }
        parts.join(" + ")
    }

    pub fn is_pinned(&self, app_id: &str) -> bool {
        self.prefs.dock_pins.iter().any(|p| p == app_id)
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.iter().zip(n.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}
