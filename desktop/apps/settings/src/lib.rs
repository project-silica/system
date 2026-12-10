//! Silica OS M6 desktop **Settings** UI engine (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Pure, deterministic, host-testable settings state machine, 5-tab horizontal
//! frosted-glass layout (`Displays`, `Audio`, `Input`, `Network`, `System`),
//! scaled multi-display diagram, live theme/volume/output controls, keyboard-first
//! navigation, and structured `silica.ui.A11y` tree publisher.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_protocols::ui::events::{MOD_CTRL, MOD_SHIFT, UiEvent};
use silica_ui::a11y::{
    A11yError, A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DECREMENT, ACTION_FOCUS, ACTION_INCREMENT, Action as A11yAction, Role,
    STATE_CHECKED, STATE_DISABLED, STATE_FOCUSED, STATE_SELECTED,
};
use silica_ui::chrome::draw_window_header_ex;
use silica_ui::draw::{Icon, draw_icon, draw_pill, fill_circle, fill_rounded_rect, stroke_circle, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text, draw_text_truncated, measure_text};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{Color, Theme, ThemeKind, theme};

/// Default window width in logical pixels.
pub const DEFAULT_WIDTH: u32 = 640;
/// Default window height in logical pixels.
pub const DEFAULT_HEIGHT: u32 = 480;
/// Height of the frosted-glass tabbed window header strip (matches `set_glass_regions`).
pub const HEADER_HEIGHT: u32 = 68;
/// Height of the bottom status & Refresh action bar.
pub const FOOTER_HEIGHT: u32 = 40;
/// Volume step size for `-` / `+` buttons, arrow keys, and A11y increment/decrement.
pub const VOLUME_STEP: u32 = 5;

/// Horizontal tab labels in canonical order (no left sidebar).
pub const TAB_LABELS: [&str; 5] = ["Displays", "Audio", "Input", "Network", "System"];

/// The five top-level Settings panes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SettingsTab {
    #[default]
    Displays = 0,
    Audio = 1,
    Input = 2,
    Network = 3,
    System = 4,
}

impl SettingsTab {
    /// All five tabs in display order.
    pub const ALL: [SettingsTab; 5] =
        [SettingsTab::Displays, SettingsTab::Audio, SettingsTab::Input, SettingsTab::Network, SettingsTab::System];

    /// Construct from zero-based tab index (`0..5`).
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Displays),
            1 => Some(Self::Audio),
            2 => Some(Self::Input),
            3 => Some(Self::Network),
            4 => Some(Self::System),
            _ => None,
        }
    }

    /// Zero-based index of this tab.
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Human-readable tab label.
    #[inline]
    pub const fn label(self) -> &'static str {
        TAB_LABELS[self as usize]
    }

    /// Cycle forward (`Ctrl+Tab`).
    #[inline]
    pub const fn next(self) -> Self {
        match self {
            Self::Displays => Self::Audio,
            Self::Audio => Self::Input,
            Self::Input => Self::Network,
            Self::Network => Self::System,
            Self::System => Self::Displays,
        }
    }

    /// Cycle backward (`Ctrl+Shift+Tab`).
    #[inline]
    pub const fn prev(self) -> Self {
        match self {
            Self::Displays => Self::System,
            Self::Audio => Self::Displays,
            Self::Input => Self::Audio,
            Self::Network => Self::Input,
            Self::System => Self::Network,
        }
    }
}

/// Live display geometry snapshot from `silica.ui.Compositor::displays`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayItem {
    pub id: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
    pub primary: bool,
}

impl DisplayItem {
    /// Whole refresh rate in Hz (rounded from millihertz when `>= 1000`).
    #[inline]
    pub const fn refresh_hz(&self) -> u32 {
        if self.refresh_mhz >= 1000 { (self.refresh_mhz + 500) / 1000 } else { self.refresh_mhz }
    }

    /// Compact resolution + refresh rate label (e.g. `"1280x800 · 60 Hz"`).
    pub fn mode_label(&self) -> String {
        let hz = self.refresh_hz();
        if hz > 0 { format!("{}x{} · {} Hz", self.width, self.height, hz) } else { format!("{}x{}", self.width, self.height) }
    }
}

/// One hardware audio output reported by `silica.audio.Mixer::list_outputs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioOutputItem {
    pub id: u32,
    pub name: String,
    pub sample_rate_hz: u32,
    pub channels: u32,
    pub active: bool,
}

/// Live audio mixer snapshot from `silica.audio.Mixer`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AudioSnapshot {
    pub available: bool,
    pub control_available: bool,
    pub outputs: Vec<AudioOutputItem>,
    pub master_volume_pct: u32,
    pub muted: bool,
    pub frames_mixed: u64,
    pub underruns: u64,
    pub active_streams: u32,
    pub device_restarts: u64,
}

/// Device category shown in Input / Network / System panes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    Input,
    Usb,
    Network,
    Tpm,
}

impl DeviceKind {
    #[inline]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Input => "Input",
            Self::Usb => "USB",
            Self::Network => "Network",
            Self::Tpm => "TPM2",
        }
    }
}

/// One hardware device entry reported by `silica.device.Manager::list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceItem {
    pub id: u32,
    pub kind: DeviceKind,
    pub driver: String,
}

/// Live network snapshot from `silica.device.Manager` (`Class::Network`) and `silica.net.Tcp::inspect`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub available: bool,
    pub adapters: Vec<DeviceItem>,
    pub ipv4: u32,
    pub prefix: u8,
    pub router: u32,
    pub rx_dropped: u64,
    pub active_conns: u32,
    pub time_wait_conns: u32,
    pub listeners: u32,
}

impl NetworkSnapshot {
    /// Whether an active IPv4 lease is held.
    #[inline]
    pub const fn link_up(&self) -> bool {
        self.available && self.ipv4 != 0
    }

    /// Infer nominal link speed from discovered adapter driver names.
    pub fn speed_label(&self) -> &'static str {
        if self.adapters.iter().any(|d| d.driver.contains("i225")) {
            "2.5G"
        } else if !self.adapters.is_empty() {
            "1G"
        } else {
            "Offline"
        }
    }
}

/// One A/B boot slot entry from `silica.system.Slots::status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotEntry {
    pub system: bool,
    pub epoch: u64,
    pub bytes: u64,
    pub size: u64,
}

/// Truthful state of the `silica.system.Slots` backend.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SlotsState {
    Installed {
        running: u8,
        active: u8,
        trial: bool,
        tries: u8,
        slots: Vec<SlotEntry>,
    },
    Live,
    #[default]
    Unavailable,
}

/// Live system & security snapshot from `Slots`, `device.Manager`, `system.Manager`, and `session.Manager`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemSnapshot {
    pub slots: SlotsState,
    pub tpm_verified: bool,
    pub tpm_driver: Option<String>,
    pub services_available: bool,
    pub services_running: u32,
    pub services_total: u32,
    pub services_failed: u32,
    pub mem_free_bytes: u64,
    pub mem_held_bytes: u64,
    pub session_user: String,
    pub compositor_restarts: u32,
    pub os_version: String,
}

impl Default for SystemSnapshot {
    fn default() -> Self {
        Self {
            slots: SlotsState::Unavailable,
            tpm_verified: false,
            tpm_driver: None,
            services_available: false,
            services_running: 0,
            services_total: 0,
            services_failed: 0,
            mem_free_bytes: 0,
            mem_held_bytes: 0,
            session_user: String::from("silica"),
            compositor_restarts: 0,
            os_version: String::from("Silica OS 0.6 (M6 Desktop)"),
        }
    }
}

/// Complete live telemetry & configuration snapshot displayed by [`SettingsApp`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsSnapshot {
    pub displays_available: bool,
    pub displays: Vec<DisplayItem>,
    pub theme_control_available: bool,
    pub devices_available: bool,
    pub input_devices: Vec<DeviceItem>,
    pub audio: AudioSnapshot,
    pub network: NetworkSnapshot,
    pub system: SystemSnapshot,
}

impl Default for SettingsSnapshot {
    fn default() -> Self {
        Self {
            displays_available: false,
            displays: Vec::new(),
            theme_control_available: true,
            devices_available: false,
            input_devices: Vec::new(),
            audio: AudioSnapshot::default(),
            network: NetworkSnapshot::default(),
            system: SystemSnapshot::default(),
        }
    }
}

/// Semantic side-effect emitted by [`SettingsApp`] for the runtime (`src/main.rs`) to execute via IPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsAction {
    /// Persist and apply live desktop theme (`false` = Daylight Quartz, `true` = Dark Prism).
    SetTheme(bool),
    /// Select active hardware audio output by mixer `output_id`.
    SelectOutput(u32),
    /// Update master mixer volume (`0..=100`) and mute state.
    SetVolume(u32, bool),
    /// Re-query all live IPC snapshots.
    Refresh,
    /// Request window close from compositor.
    Close,
    /// Request window tile transition from compositor.
    TileToggle,
    /// Request window maximize/restore transition from compositor.
    ExpandToggle,
}

/// Interactive control identity shared across pointer hit-testing, keyboard focus, and `A11y::perform`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlTarget {
    WindowSplit,
    WindowExpand,
    WindowClose,
    Tab(SettingsTab),
    ThemeToggle,
    ThemeLight,
    ThemeDark,
    MuteToggle,
    VolumeDec,
    VolumeSlider,
    VolumeInc,
    AudioOutput(u32),
    Refresh,
}

/// Result of processing a [`UiEvent`] in [`SettingsApp`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventOutcome {
    pub needs_redraw: bool,
    pub action: Option<SettingsAction>,
}

/// Pure `#![no_std]` Settings application UI state, renderer, and accessibility tree owner.
pub struct SettingsApp {
    tab: SettingsTab,
    dark_theme: bool,
    focused: bool,
    width: u32,
    height: u32,
    snapshot: SettingsSnapshot,
    status_note: Option<String>,
    focused_control: Option<ControlTarget>,
    hovered_control: Option<ControlTarget>,
    focus_order: Vec<ControlTarget>,
    hit_targets: Vec<(Rect, ControlTarget)>,
    slider_track_rect: Rect,
    a11y: A11yTree,
    a11y_targets: Vec<(u32, ControlTarget)>,
    atlas: GlyphAtlas,
}

impl SettingsApp {
    /// Construct a new Settings UI instance initialized with `dark_theme` and window dimensions.
    pub fn new(dark_theme: bool, width: u32, height: u32) -> Self {
        let mut app = Self {
            tab: SettingsTab::Displays,
            dark_theme,
            focused: true,
            width: width.max(360),
            height: height.max(300),
            snapshot: SettingsSnapshot::default(),
            status_note: None,
            focused_control: None,
            hovered_control: None,
            focus_order: Vec::new(),
            hit_targets: Vec::new(),
            slider_track_rect: Rect::EMPTY,
            a11y: A11yTree::new(),
            a11y_targets: Vec::new(),
            atlas: GlyphAtlas::new(),
        };
        app.rebuild_default_focus_order();
        app
    }

    /// Current active horizontal tab.
    #[inline]
    pub const fn active_tab(&self) -> SettingsTab {
        self.tab
    }

    /// Switch directly to `tab`, resetting focus if the previous focus belonged to another pane.
    pub fn set_tab(&mut self, tab: SettingsTab) -> bool {
        if self.tab == tab {
            return false;
        }
        self.tab = tab;
        if let Some(fc) = self.focused_control
            && !matches!(fc, ControlTarget::Tab(_) | ControlTarget::Refresh)
        {
            self.focused_control = Some(ControlTarget::Tab(tab));
        }
        self.rebuild_default_focus_order();
        true
    }

    /// Active visual theme (`false` = Daylight Quartz, `true` = Dark Prism).
    #[inline]
    pub const fn dark_theme(&self) -> bool {
        self.dark_theme
    }

    /// Active semantic [`ThemeKind`].
    #[inline]
    pub const fn theme_kind(&self) -> ThemeKind {
        if self.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz }
    }

    /// Apply a theme update pushed by the compositor or `sessiond`.
    pub fn set_dark_theme(&mut self, dark: bool) -> bool {
        if self.dark_theme == dark {
            return false;
        }
        self.dark_theme = dark;
        true
    }

    /// Current surface dimensions `(width, height)`.
    #[inline]
    pub const fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Update surface dimensions (clamped to safe layout minimums).
    pub fn resize(&mut self, width: u32, height: u32) -> bool {
        let w = width.max(360);
        let h = height.max(300);
        if self.width == w && self.height == h {
            return false;
        }
        self.width = w;
        self.height = h;
        true
    }

    /// Update window focus state.
    pub fn set_focused(&mut self, focused: bool) -> bool {
        if self.focused == focused {
            return false;
        }
        self.focused = focused;
        true
    }

    /// Read the current live snapshot.
    #[inline]
    pub fn snapshot(&self) -> &SettingsSnapshot {
        &self.snapshot
    }

    /// Replace the live snapshot with newly queried IPC data.
    pub fn update_snapshot(&mut self, mut snap: SettingsSnapshot) {
        snap.audio.master_volume_pct = snap.audio.master_volume_pct.min(100);
        self.snapshot = snap;
        self.rebuild_default_focus_order();
    }

    /// Set or clear a short footer status note (e.g. when a capability grant was revoked).
    pub fn set_status_note(&mut self, note: Option<String>) {
        self.status_note = note;
    }

    /// Mark theme control availability (e.g. set to `false` if `session.Manager::set_theme` returned `Revoked`).
    pub fn set_theme_control_available(&mut self, available: bool) {
        self.snapshot.theme_control_available = available;
    }

    /// Mark audio control availability (e.g. set to `false` if `audio.Mixer` control calls returned `Revoked`).
    pub fn set_audio_control_available(&mut self, available: bool) {
        self.snapshot.audio.control_available = available;
    }

    /// Read the most recently published `silica.ui.A11y` tree.
    #[inline]
    pub fn a11y_tree(&self) -> &A11yTree {
        &self.a11y
    }

    /// Handle one decoded [`UiEvent`] from the compositor event ring.
    pub fn handle_event(&mut self, ev: UiEvent) -> EventOutcome {
        match ev {
            UiEvent::Key { usage, pressed: true, mods, ch } => self.handle_key(usage, mods, ch),
            UiEvent::PointerMove { x, y, .. } => {
                let next = self.hit_targets.iter().rev().find(|(r, _)| r.contains(x, y)).map(|(_, t)| *t);
                if next != self.hovered_control {
                    self.hovered_control = next;
                    EventOutcome { needs_redraw: true, action: None }
                } else {
                    EventOutcome::default()
                }
            }
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => self.handle_click(x, y),
            UiEvent::Focus { focused } => {
                let mut dirty = self.set_focused(focused);
                if !focused && self.hovered_control.take().is_some() {
                    dirty = true;
                }
                EventOutcome { needs_redraw: dirty, action: None }
            }
            UiEvent::Theme { dark } => EventOutcome { needs_redraw: self.set_dark_theme(dark), action: None },
            UiEvent::Configure { width, height, flags } => {
                let mut dirty = false;
                if width > 0 && height > 0 {
                    dirty |= self.resize(width, height);
                }
                dirty |= self.set_focused((flags & 1) != 0);
                dirty |= self.set_dark_theme((flags & 2) != 0);
                EventOutcome { needs_redraw: dirty, action: None }
            }
            UiEvent::Close => EventOutcome { needs_redraw: false, action: Some(SettingsAction::Close) },
            _ => EventOutcome::default(),
        }
    }

    /// Perform a semantic `silica.ui.A11y` action on `node_id`.
    pub fn perform_a11y(&mut self, node_id: u32, action: A11yAction) -> Result<EventOutcome, A11yError> {
        let Some(&(_, target)) = self.a11y_targets.iter().find(|&&(id, _)| id == node_id) else {
            return Err(A11yError::UnknownNode);
        };
        if self.is_target_disabled(target) {
            return Err(A11yError::Disabled);
        }
        match action {
            A11yAction::Focus => {
                self.focused_control = Some(target);
                self.a11y.set_focus(Some(node_id));
                Ok(EventOutcome { needs_redraw: true, action: None })
            }
            A11yAction::Activate => {
                self.focused_control = Some(target);
                Ok(self.activate_target(target))
            }
            A11yAction::Increment => {
                if target == ControlTarget::VolumeSlider {
                    self.focused_control = Some(target);
                    Ok(self.adjust_volume(VOLUME_STEP as i32))
                } else {
                    Err(A11yError::UnsupportedAction)
                }
            }
            A11yAction::Decrement => {
                if target == ControlTarget::VolumeSlider {
                    self.focused_control = Some(target);
                    Ok(self.adjust_volume(-(VOLUME_STEP as i32)))
                } else {
                    Err(A11yError::UnsupportedAction)
                }
            }
            _ => Err(A11yError::UnsupportedAction),
        }
    }

    /// Handle a key press (`usage` is USB HID page 7 usage code).
    fn handle_key(&mut self, usage: u16, mods: u8, ch: u32) -> EventOutcome {
        let ctrl = (mods & MOD_CTRL) != 0;
        let shift = (mods & MOD_SHIFT) != 0;

        // Ctrl+Tab / Ctrl+Shift+Tab switches horizontal tabs from anywhere.
        if usage == 0x2B && ctrl {
            let next = if shift { self.tab.prev() } else { self.tab.next() };
            self.set_tab(next);
            return EventOutcome { needs_redraw: true, action: None };
        }

        // Ctrl+R or F5 triggers live Refresh.
        if usage == 0x3E || (ctrl && (usage == 0x15 || ch == b'r' as u32 || ch == b'R' as u32)) {
            return EventOutcome { needs_redraw: true, action: Some(SettingsAction::Refresh) };
        }

        // Tab / Shift+Tab moves keyboard focus across interactive controls.
        if usage == 0x2B {
            if shift {
                self.step_focus(-1);
            } else {
                self.step_focus(1);
            }
            return EventOutcome { needs_redraw: true, action: None };
        }

        // Up / Down arrows traverse interactive controls in the current tab.
        if usage == 0x52 {
            self.step_focus(-1);
            return EventOutcome { needs_redraw: true, action: None };
        }
        if usage == 0x51 {
            self.step_focus(1);
            return EventOutcome { needs_redraw: true, action: None };
        }

        // Left / Right arrows adjust sliders, switch focused tabs, or switch theme mode.
        if usage == 0x50 || usage == 0x4F {
            let delta = if usage == 0x4F { 1i32 } else { -1i32 };
            match self.focused_control {
                Some(ControlTarget::Tab(_)) => {
                    let next = if delta > 0 { self.tab.next() } else { self.tab.prev() };
                    self.set_tab(next);
                    self.focused_control = Some(ControlTarget::Tab(next));
                    return EventOutcome { needs_redraw: true, action: None };
                }
                Some(ControlTarget::VolumeSlider | ControlTarget::VolumeDec | ControlTarget::VolumeInc) => {
                    return self.adjust_volume(delta * (VOLUME_STEP as i32));
                }
                Some(ControlTarget::ThemeToggle | ControlTarget::ThemeLight | ControlTarget::ThemeDark) => {
                    return self.emit_theme(delta > 0);
                }
                _ if self.tab == SettingsTab::Audio => {
                    return self.adjust_volume(delta * (VOLUME_STEP as i32));
                }
                _ => {
                    self.step_focus(delta);
                    return EventOutcome { needs_redraw: true, action: None };
                }
            }
        }

        // Direct `-` / `+` keys on Audio tab adjust master volume cleanly.
        if self.tab == SettingsTab::Audio {
            if ch == b'-' as u32 || usage == 0x2D || usage == 0x56 {
                return self.adjust_volume(-(VOLUME_STEP as i32));
            }
            if ch == b'+' as u32 || ch == b'=' as u32 || usage == 0x2E || usage == 0x57 {
                return self.adjust_volume(VOLUME_STEP as i32);
            }
        }

        // Enter / Space activates the currently focused control.
        if usage == 0x28 || usage == 0x58 || usage == 0x2C || ch == b'\r' as u32 || ch == b'\n' as u32 || ch == b' ' as u32 {
            let target = self.focused_control.or_else(|| self.default_primary_control());
            if let Some(t) = target {
                self.focused_control = Some(t);
                return self.activate_target(t);
            }
        }

        EventOutcome::default()
    }

    /// Handle a primary pointer click at surface-local `(x, y)`.
    fn handle_click(&mut self, x: i32, y: i32) -> EventOutcome {
        // Direct click on the slider track sets exact proportional percentage (0..=100).
        if self.tab == SettingsTab::Audio && !self.slider_track_rect.is_empty() && self.slider_track_rect.contains(x, y) {
            self.focused_control = Some(ControlTarget::VolumeSlider);
            if !self.snapshot.audio.available || !self.snapshot.audio.control_available {
                self.status_note = Some(String::from("Audio mixer control unavailable"));
                return EventOutcome { needs_redraw: true, action: None };
            }
            let rel = (x - self.slider_track_rect.x).clamp(0, self.slider_track_rect.w as i32) as u32;
            let span = self.slider_track_rect.w.max(1);
            let pct = ((rel * 100 + span / 2) / span).min(100);
            return self.set_volume(pct, self.snapshot.audio.muted);
        }

        let hit = self.hit_targets.iter().rev().find(|(r, _)| r.contains(x, y)).map(|(_, t)| *t);
        if let Some(target) = hit {
            self.focused_control = Some(target);
            return self.activate_target(target);
        }
        EventOutcome::default()
    }

    fn is_target_disabled(&self, target: ControlTarget) -> bool {
        match target {
            ControlTarget::MuteToggle
            | ControlTarget::VolumeDec
            | ControlTarget::VolumeSlider
            | ControlTarget::VolumeInc
            | ControlTarget::AudioOutput(_) => !self.snapshot.audio.available || !self.snapshot.audio.control_available,
            _ => false,
        }
    }

    fn default_primary_control(&self) -> Option<ControlTarget> {
        match self.tab {
            SettingsTab::Displays => Some(ControlTarget::ThemeToggle),
            SettingsTab::Audio => Some(ControlTarget::MuteToggle),
            _ => Some(ControlTarget::Refresh),
        }
    }

    fn rebuild_default_focus_order(&mut self) {
        self.focus_order.clear();
        for tab in SettingsTab::ALL {
            self.focus_order.push(ControlTarget::Tab(tab));
        }
        match self.tab {
            SettingsTab::Displays => {
                self.focus_order.push(ControlTarget::ThemeToggle);
                self.focus_order.push(ControlTarget::ThemeLight);
                self.focus_order.push(ControlTarget::ThemeDark);
            }
            SettingsTab::Audio => {
                if self.snapshot.audio.available && self.snapshot.audio.control_available {
                    self.focus_order.push(ControlTarget::MuteToggle);
                    self.focus_order.push(ControlTarget::VolumeDec);
                    self.focus_order.push(ControlTarget::VolumeSlider);
                    self.focus_order.push(ControlTarget::VolumeInc);
                    for out in self.snapshot.audio.outputs.iter().take(4) {
                        self.focus_order.push(ControlTarget::AudioOutput(out.id));
                    }
                }
            }
            SettingsTab::Input | SettingsTab::Network | SettingsTab::System => {}
        }
        self.focus_order.push(ControlTarget::Refresh);
    }

    fn step_focus(&mut self, delta: i32) {
        if self.focus_order.is_empty() {
            self.rebuild_default_focus_order();
        }
        let len = self.focus_order.len();
        if len == 0 {
            self.focused_control = None;
            return;
        }
        let next = match self.focused_control.and_then(|c| self.focus_order.iter().position(|&x| x == c)) {
            Some(pos) => {
                if delta >= 0 {
                    (pos + 1) % len
                } else {
                    (pos + len - 1) % len
                }
            }
            None => {
                if delta >= 0 {
                    0
                } else {
                    len - 1
                }
            }
        };
        self.focused_control = Some(self.focus_order[next]);
    }

    fn emit_theme(&mut self, dark: bool) -> EventOutcome {
        self.dark_theme = dark;
        self.status_note = None;
        EventOutcome { needs_redraw: true, action: Some(SettingsAction::SetTheme(dark)) }
    }

    fn set_volume(&mut self, pct: u32, muted: bool) -> EventOutcome {
        if !self.snapshot.audio.available || !self.snapshot.audio.control_available {
            self.status_note = Some(String::from("Audio mixer control unavailable"));
            return EventOutcome { needs_redraw: true, action: None };
        }
        let clamped = pct.min(100);
        self.snapshot.audio.master_volume_pct = clamped;
        self.snapshot.audio.muted = muted;
        self.status_note = None;
        EventOutcome { needs_redraw: true, action: Some(SettingsAction::SetVolume(clamped, muted)) }
    }

    fn adjust_volume(&mut self, delta: i32) -> EventOutcome {
        let cur = self.snapshot.audio.master_volume_pct.min(100) as i32;
        let next = (cur + delta).clamp(0, 100) as u32;
        self.set_volume(next, self.snapshot.audio.muted)
    }

    fn activate_target(&mut self, target: ControlTarget) -> EventOutcome {
        match target {
            ControlTarget::WindowSplit => EventOutcome { needs_redraw: false, action: Some(SettingsAction::TileToggle) },
            ControlTarget::WindowExpand => EventOutcome { needs_redraw: false, action: Some(SettingsAction::ExpandToggle) },
            ControlTarget::WindowClose => EventOutcome { needs_redraw: false, action: Some(SettingsAction::Close) },
            ControlTarget::Tab(t) => EventOutcome { needs_redraw: self.set_tab(t), action: None },
            ControlTarget::ThemeToggle => self.emit_theme(!self.dark_theme),
            ControlTarget::ThemeLight => self.emit_theme(false),
            ControlTarget::ThemeDark => self.emit_theme(true),
            ControlTarget::MuteToggle => self.set_volume(self.snapshot.audio.master_volume_pct, !self.snapshot.audio.muted),
            ControlTarget::VolumeDec => self.adjust_volume(-(VOLUME_STEP as i32)),
            ControlTarget::VolumeInc => self.adjust_volume(VOLUME_STEP as i32),
            ControlTarget::VolumeSlider => self.adjust_volume(VOLUME_STEP as i32),
            ControlTarget::AudioOutput(id) => {
                if !self.snapshot.audio.available || !self.snapshot.audio.control_available {
                    self.status_note = Some(String::from("Audio mixer control unavailable"));
                    return EventOutcome { needs_redraw: true, action: None };
                }
                for out in &mut self.snapshot.audio.outputs {
                    out.active = out.id == id;
                }
                self.status_note = None;
                EventOutcome { needs_redraw: true, action: Some(SettingsAction::SelectOutput(id)) }
            }
            ControlTarget::Refresh => {
                self.status_note = None;
                EventOutcome { needs_redraw: true, action: Some(SettingsAction::Refresh) }
            }
        }
    }

    /// Render the complete Settings window into `buf` (`BGRA8888`, `width * height` pixels)
    /// and rebuild the full `silica.ui.A11y` tree and hit-target table.
    pub fn render(&mut self, buf: &mut [u32]) {
        let w = self.width;
        let h = self.height;
        if buf.len() < (w as usize).saturating_mul(h as usize) {
            return;
        }
        let th = theme(self.theme_kind());
        let viewport = Rect::new(0, 0, w, h);

        self.hit_targets.clear();
        self.focus_order.clear();
        self.a11y_targets.clear();
        self.slider_track_rect = Rect::EMPTY;
        self.a11y.clear();

        let mut canvas = Canvas::new(buf, w, h, w);

        // Clear to transparent and fill Tier-2 crisp reading surface inside sculpted 12 px corners.
        canvas.pixels.fill(0);
        fill_rounded_rect(&mut canvas, viewport, 12.0, th.surface_primary);

        // Root A11y Window node (`parent = 0`, no siblings -> zero overlap).
        let win_id = self.a11y.push(A11yNode::new(0, Role::Window, "Settings", self.tab.label(), viewport).with_state(if self.focused {
            STATE_FOCUSED
        } else {
            0
        }));

        // 1. Frosted-glass tabbed window header (68 px, 5 horizontal tabs).
        let header_rect = Rect::new(0, 0, w, HEADER_HEIGHT.min(h));
        let theme_badge = if self.dark_theme { "Dark Prism" } else { "Daylight Quartz" };
        let hovered_tab = match self.hovered_control {
            Some(ControlTarget::Tab(t)) => Some(t.index()),
            _ => None,
        };
        let mut hdr_a11y = A11yTree::new();
        let hdr_hits = draw_window_header_ex(
            &mut canvas,
            &mut self.atlas,
            th,
            header_rect,
            "Settings",
            Some((theme_badge, false)),
            &TAB_LABELS,
            self.tab.index(),
            hovered_tab,
            self.focused,
            &mut hdr_a11y,
        );
        self.reparent_header_a11y(win_id, &hdr_a11y);

        self.hit_targets.push((hdr_hits.split, ControlTarget::WindowSplit));
        self.hit_targets.push((hdr_hits.expand, ControlTarget::WindowExpand));
        self.hit_targets.push((hdr_hits.close, ControlTarget::WindowClose));
        for (idx, &tr) in hdr_hits.tabs.iter().enumerate() {
            if let Some(tab) = SettingsTab::from_index(idx) {
                let target = ControlTarget::Tab(tab);
                self.hit_targets.push((tr, target));
                self.focus_order.push(target);
                if self.focused_control == Some(target) {
                    draw_focus_ring(&mut canvas, tr, th);
                }
            }
        }

        // 2. Content body panel (strictly below header, strictly above footer).
        let footer_h = FOOTER_HEIGHT.min(h.saturating_sub(header_rect.h));
        let body_y = header_rect.bottom();
        let body_h = h.saturating_sub(header_rect.h + footer_h);
        let body_rect = Rect::new(0, body_y, w, body_h);
        let body_id = self.a11y.push(A11yNode::new(win_id, Role::Panel, self.tab.label(), "", body_rect));

        if !body_rect.is_empty() {
            match self.tab {
                SettingsTab::Displays => self.render_displays_tab(&mut canvas, th, body_rect, body_id),
                SettingsTab::Audio => self.render_audio_tab(&mut canvas, th, body_rect, body_id),
                SettingsTab::Input => self.render_input_tab(&mut canvas, th, body_rect, body_id),
                SettingsTab::Network => self.render_network_tab(&mut canvas, th, body_rect, body_id),
                SettingsTab::System => self.render_system_tab(&mut canvas, th, body_rect, body_id),
            }
        }

        // 3. Bottom status & Refresh action bar (strictly disjoint from body).
        if footer_h > 0 {
            let footer_rect = Rect::new(0, (h - footer_h) as i32, w, footer_h);
            self.render_footer(&mut canvas, th, footer_rect, win_id);
        }

        // Crisp 12 px outer hairline frame matching compositor rounded clip.
        stroke_rounded_rect(
            &mut canvas,
            viewport,
            12.0,
            1.0,
            if self.focused { th.accent_primary.with_alpha(150) } else { th.glass_border },
        );

        // Sync A11y tree focus state with `self.focused_control`.
        if let Some(fc) = self.focused_control
            && let Some(&(nid, _)) = self.a11y_targets.iter().find(|&&(_, t)| t == fc)
        {
            self.a11y.set_focus(Some(nid));
        }
    }

    /// Re-parent nodes emitted by `draw_window_header` under `win_id` and register A11y targets.
    fn reparent_header_a11y(&mut self, win_id: u32, hdr_tree: &A11yTree) {
        let mut id_map: Vec<(u32, u32)> = Vec::with_capacity(hdr_tree.nodes().len());
        let mut tab_idx = 0usize;
        for src in hdr_tree.nodes() {
            let mapped_parent = if src.parent == 0 {
                win_id
            } else {
                id_map.iter().find(|&&(old, _)| old == src.parent).map_or(win_id, |&(_, new_id)| new_id)
            };
            let target = match src.role {
                Role::Button if src.name == "Tile Window" => Some(ControlTarget::WindowSplit),
                Role::Button if src.name == "Expand Window" => Some(ControlTarget::WindowExpand),
                Role::Button if src.name == "Close Window" => Some(ControlTarget::WindowClose),
                Role::Tab => {
                    let t = SettingsTab::from_index(tab_idx).map(ControlTarget::Tab);
                    tab_idx += 1;
                    t
                }
                _ => None,
            };
            let mut node = A11yNode::new(mapped_parent, src.role, src.name.clone(), src.value.clone(), src.bounds)
                .with_state(src.state_flags)
                .with_actions(src.actions);
            if let Some(t) = target
                && self.focused_control == Some(t)
            {
                node.state_flags |= STATE_FOCUSED;
            }
            let new_id = self.a11y.push(node);
            id_map.push((src.id, new_id));
            if let Some(t) = target {
                self.a11y_targets.push((new_id, t));
            }
        }
    }

    fn render_footer(&mut self, canvas: &mut Canvas<'_>, th: &Theme, rect: Rect, win_id: u32) {
        canvas.blend_rect(Rect::new(rect.x + 1, rect.y, rect.w.saturating_sub(2), 1), th.divider_hairline);
        let footer_id = self.a11y.push(A11yNode::new(win_id, Role::Panel, "Actions", "", rect));

        let btn_w: u32 = 88;
        let btn_h: u32 = 26;
        let btn_rect = Rect::new(rect.right() - 16 - (btn_w as i32), rect.y + ((rect.h as i32 - btn_h as i32) / 2), btn_w, btn_h);
        let note_w = (btn_rect.x - rect.x - 28).max(40) as u32;
        let note_rect = Rect::new(rect.x + 16, rect.y + 8, note_w, rect.h.saturating_sub(16).max(12));

        let (note_text, note_col) = match &self.status_note {
            Some(msg) => (msg.as_str(), th.status_warn),
            None => ("Ctrl+Tab tabs  ·  Tab focus  ·  Arrows adjust", th.text_muted),
        };
        let (_, nh) = measure_text(FontFamily::Sans, 11, Weight::Regular, note_text);
        draw_text_truncated(
            canvas,
            &mut self.atlas,
            note_rect.x,
            note_rect.y + ((note_rect.h as i32 - nh as i32) / 2),
            note_rect.w,
            FontFamily::Sans,
            11,
            Weight::Regular,
            note_col,
            note_text,
        );
        self.a11y.push(A11yNode::new(footer_id, Role::Label, "Status", note_text, note_rect));

        let focused = self.focused_control == Some(ControlTarget::Refresh);
        let hovered = self.hovered_control == Some(ControlTarget::Refresh);
        fill_rounded_rect(canvas, btn_rect, 6.0, if focused || hovered { th.accent_tint } else { th.surface_elevated });
        stroke_rounded_rect(canvas, btn_rect, 6.0, 1.0, if focused || hovered { th.accent_primary } else { th.divider_hairline });
        draw_icon(canvas, Icon::Refresh, Rect::new(btn_rect.x + 10, btn_rect.y + 6, 14, 14), th.text_primary);
        let (_, rh) = measure_text(FontFamily::Sans, 12, Weight::Medium, "Refresh");
        draw_text(
            canvas,
            &mut self.atlas,
            btn_rect.x + 28,
            btn_rect.y + ((btn_rect.h as i32 - rh as i32) / 2),
            FontFamily::Sans,
            12,
            Weight::Medium,
            th.text_primary,
            "Refresh",
        );
        if focused {
            draw_focus_ring(canvas, btn_rect, th);
        }

        let nid = self.a11y.push(
            A11yNode::new(footer_id, Role::Button, "Refresh", "", btn_rect)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        self.a11y_targets.push((nid, ControlTarget::Refresh));
        self.hit_targets.push((btn_rect, ControlTarget::Refresh));
        self.focus_order.push(ControlTarget::Refresh);
    }

    /// Tab 1: **Displays** — Scaled dual-display arrangement diagram + live Appearance theme toggle.
    fn render_displays_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, body: Rect, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = body.w.saturating_sub((pad * 2) as u32);
        let avail_h = body.h.saturating_sub(24);
        let card2_h: u32 = 116.min(avail_h / 2);
        let card1_h: u32 = avail_h.saturating_sub(card2_h + gap as u32);

        // Card 1: Display Arrangement Diagram
        let card1 = Rect::new(body.x + pad, body.y + 12, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Display Arrangement", "", card1));

        let hdr_rect = Rect::new(card1.x + 16, card1.y + 10, card1.w.saturating_sub(140).max(80), 20);
        draw_text(
            canvas,
            &mut self.atlas,
            hdr_rect.x,
            hdr_rect.y + 2,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "DISPLAY ARRANGEMENT",
        );

        let count_label = if !self.snapshot.displays_available {
            String::from("Unavailable")
        } else if self.snapshot.displays.len() == 1 {
            String::from("1 output")
        } else {
            format!("{} outputs", self.snapshot.displays.len())
        };
        let (cw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &count_label);
        let pill_w = (cw + 16).min(112);
        let pill_r = Rect::new(card1.right() - 16 - (pill_w as i32), card1.y + 10, pill_w, 20);
        let (p_fill, p_fg) = if self.snapshot.displays_available && !self.snapshot.displays.is_empty() {
            (th.status_ok_tint, th.status_ok)
        } else {
            (th.surface_primary, th.text_secondary)
        };
        draw_pill(canvas, pill_r, p_fill, None, Some((&mut self.atlas, &count_label, p_fg)));
        self.a11y.push(A11yNode::new(card1_id, Role::Badge, "Display Count", count_label, pill_r));

        // Diagram stage inside Card 1
        let stage_top = card1.y + 38;
        let stage_h = card1.h.saturating_sub(74).max(48);
        let stage = Rect::new(card1.x + 16, stage_top, card1.w.saturating_sub(32), stage_h);
        fill_rounded_rect(canvas, stage, 8.0, th.surface_primary);
        stroke_rounded_rect(canvas, stage, 8.0, 1.0, th.divider_hairline);

        if self.snapshot.displays.is_empty() {
            let msg = if self.snapshot.displays_available {
                "No active display outputs reported"
            } else {
                "Compositor display snapshot unavailable"
            };
            let (mw, mh) = measure_text(FontFamily::Sans, 12, Weight::Regular, msg);
            draw_text(
                canvas,
                &mut self.atlas,
                stage.x + ((stage.w as i32 - mw as i32) / 2),
                stage.y + ((stage.h as i32 - mh as i32) / 2),
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                msg,
            );
            self.a11y.push(A11yNode::new(card1_id, Role::Label, "Display Status", msg, stage));
        } else {
            let tiles = layout_display_diagram(&self.snapshot.displays, stage.inset(12));
            let diagram_id = self.a11y.push(A11yNode::new(card1_id, Role::Panel, "Display Layout Diagram", "", stage));
            for (idx, (disp, tile)) in self.snapshot.displays.iter().zip(tiles.iter()).enumerate() {
                if tile.is_empty() {
                    continue;
                }
                let fill = if disp.primary { th.accent_tint } else { th.surface_elevated };
                let border = if disp.primary { th.accent_primary } else { th.divider_hairline };
                let stroke_w = if disp.primary { 2.0 } else { 1.0 };
                fill_rounded_rect(canvas, *tile, 6.0, fill);
                stroke_rounded_rect(canvas, *tile, 6.0, stroke_w, border);

                let name = if disp.primary { format!("Display {} · Primary", idx + 1) } else { format!("Display {}", idx + 1) };
                let mode = disp.mode_label();

                let (nw, nh) = measure_text(FontFamily::Sans, 12, Weight::SemiBold, &name);
                let (mw, mh) = measure_text(FontFamily::Mono, 11, Weight::Regular, &mode);
                let total_th = (nh + mh + 4) as i32;
                let ty = tile.y + ((tile.h as i32 - total_th) / 2).max(4);
                let max_tw = tile.w.saturating_sub(12).max(20);

                let nx = tile.x + ((tile.w as i32 - (nw.min(max_tw) as i32)) / 2);
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    nx,
                    ty,
                    max_tw,
                    FontFamily::Sans,
                    12,
                    Weight::SemiBold,
                    if disp.primary { th.accent_primary } else { th.text_primary },
                    &name,
                );
                let mx = tile.x + ((tile.w as i32 - (mw.min(max_tw) as i32)) / 2);
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    mx,
                    ty + (nh as i32) + 4,
                    max_tw,
                    FontFamily::Mono,
                    11,
                    Weight::Regular,
                    th.text_secondary,
                    &mode,
                );

                self.a11y.push(A11yNode::new(diagram_id, Role::Label, name, mode, *tile).with_state(if disp.primary {
                    STATE_SELECTED
                } else {
                    0
                }));
            }
        }

        // Bottom display summary line inside Card 1
        let sum_y = stage.bottom() + 8;
        let sum_h = (card1.bottom() - sum_y - 6).max(12) as u32;
        let sum_rect = Rect::new(card1.x + 16, sum_y, card1.w.saturating_sub(32), sum_h);
        let summary = if let Some(p) = self.snapshot.displays.iter().find(|d| d.primary).or_else(|| self.snapshot.displays.first()) {
            format!("Primary #{}: {}  ·  Origin ({}, {})", p.id, p.mode_label(), p.x, p.y)
        } else {
            String::from("Connect a display or click Refresh to query outputs")
        };
        draw_text_truncated(
            canvas,
            &mut self.atlas,
            sum_rect.x,
            sum_rect.y,
            sum_rect.w,
            FontFamily::Sans,
            11,
            Weight::Regular,
            th.text_secondary,
            &summary,
        );
        self.a11y.push(A11yNode::new(card1_id, Role::Label, "Primary Display Summary", summary, sum_rect));

        // Card 2: Appearance (Live Daylight Quartz / Dark Prism toggle)
        let card2 = Rect::new(body.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Appearance", "", card2));

        draw_text(canvas, &mut self.atlas, card2.x + 16, card2.y + 10, FontFamily::Sans, 11, Weight::SemiBold, th.text_muted, "APPEARANCE");
        if !self.snapshot.theme_control_available {
            let warn = "Session control revoked";
            let (ww, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, warn);
            draw_text(
                canvas,
                &mut self.atlas,
                card2.right() - 16 - (ww as i32),
                card2.y + 10,
                FontFamily::Sans,
                11,
                Weight::Medium,
                th.status_warn,
                warn,
            );
        }

        // Toggle row
        let row_rect = Rect::new(card2.x + 16, card2.y + 28, card2.w.saturating_sub(32), 36);
        let toggle_w: u32 = 44;
        let toggle_h: u32 = 24;
        let toggle_rect =
            Rect::new(row_rect.right() - (toggle_w as i32), row_rect.y + ((row_rect.h as i32 - toggle_h as i32) / 2), toggle_w, toggle_h);
        let label_rect = Rect::new(row_rect.x, row_rect.y, (toggle_rect.x - row_rect.x - 12).max(60) as u32, row_rect.h);

        let icon = if self.dark_theme { Icon::Moon } else { Icon::Sun };
        draw_icon(canvas, icon, Rect::new(label_rect.x, label_rect.y + 9, 18, 18), th.accent_primary);
        draw_text(
            canvas,
            &mut self.atlas,
            label_rect.x + 26,
            label_rect.y + 2,
            FontFamily::Sans,
            13,
            Weight::Medium,
            th.text_primary,
            "Dark Prism Theme",
        );
        let theme_sub = if self.dark_theme { "Dark Prism (Dark) active" } else { "Daylight Quartz (Light) active" };
        draw_text_truncated(
            canvas,
            &mut self.atlas,
            label_rect.x + 26,
            label_rect.y + 19,
            label_rect.w.saturating_sub(26),
            FontFamily::Sans,
            11,
            Weight::Regular,
            th.text_secondary,
            theme_sub,
        );
        self.a11y.push(A11yNode::new(card2_id, Role::Label, "Theme Description", theme_sub, label_rect));

        let tog_focused = self.focused_control == Some(ControlTarget::ThemeToggle);
        draw_toggle_pill(canvas, toggle_rect, self.dark_theme, th);
        if tog_focused {
            draw_focus_ring(canvas, toggle_rect, th);
        }
        let tog_state = (if self.dark_theme { STATE_CHECKED } else { 0 }) | (if tog_focused { STATE_FOCUSED } else { 0 });
        let tog_nid = self.a11y.push(
            A11yNode::new(card2_id, Role::Toggle, "Dark Prism Theme", if self.dark_theme { "On" } else { "Off" }, toggle_rect)
                .with_state(tog_state)
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        self.a11y_targets.push((tog_nid, ControlTarget::ThemeToggle));
        self.hit_targets.push((toggle_rect, ControlTarget::ThemeToggle));
        self.focus_order.push(ControlTarget::ThemeToggle);

        // Two explicit theme mode buttons below toggle row (non-overlapping siblings)
        let btn_y = row_rect.bottom() + 8;
        let btn_h = (card2.bottom() - btn_y - 10).clamp(0, 32) as u32;
        if btn_h >= 24 {
            let half_w = (card2.w.saturating_sub(44)) / 2;
            let light_rect = Rect::new(card2.x + 16, btn_y, half_w, btn_h);
            let dark_rect = Rect::new(light_rect.right() + 12, btn_y, card2.w.saturating_sub(32 + half_w + 12), btn_h);

            self.draw_theme_mode_button(
                canvas,
                th,
                card2_id,
                light_rect,
                "Daylight Quartz (Light)",
                Icon::Sun,
                !self.dark_theme,
                ControlTarget::ThemeLight,
            );
            self.draw_theme_mode_button(
                canvas,
                th,
                card2_id,
                dark_rect,
                "Dark Prism (Dark)",
                Icon::Moon,
                self.dark_theme,
                ControlTarget::ThemeDark,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_theme_mode_button(
        &mut self,
        canvas: &mut Canvas<'_>,
        th: &Theme,
        parent_id: u32,
        rect: Rect,
        label: &str,
        icon: Icon,
        selected: bool,
        target: ControlTarget,
    ) {
        let focused = self.focused_control == Some(target);
        let hovered = self.hovered_control == Some(target);
        let fill = if selected {
            th.accent_tint
        } else if hovered {
            th.surface_elevated
        } else {
            th.surface_primary
        };
        let border = if selected || focused || hovered { th.accent_primary } else { th.divider_hairline };
        fill_rounded_rect(canvas, rect, 8.0, fill);
        stroke_rounded_rect(canvas, rect, 8.0, if selected { 1.5 } else { 1.0 }, border);
        draw_icon(
            canvas,
            icon,
            Rect::new(rect.x + 10, rect.y + ((rect.h as i32 - 16) / 2), 16, 16),
            if selected { th.accent_primary } else { th.text_secondary },
        );
        let (_, lh) = measure_text(FontFamily::Sans, 12, Weight::Medium, label);
        draw_text_truncated(
            canvas,
            &mut self.atlas,
            rect.x + 32,
            rect.y + ((rect.h as i32 - lh as i32) / 2),
            rect.w.saturating_sub(40),
            FontFamily::Sans,
            12,
            Weight::Medium,
            if selected { th.text_primary } else { th.text_secondary },
            label,
        );
        if focused {
            draw_focus_ring(canvas, rect, th);
        }
        let state = (if selected { STATE_SELECTED } else { 0 }) | (if focused { STATE_FOCUSED } else { 0 });
        let nid = self.a11y.push(
            A11yNode::new(parent_id, Role::Button, label, if selected { "Selected" } else { "" }, rect)
                .with_state(state)
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
        );
        self.a11y_targets.push((nid, target));
        self.hit_targets.push((rect, target));
        self.focus_order.push(target);
    }

    /// Tab 2: **Audio** — Master volume slider, Mute toggle, live mixer telemetry, and hardware outputs list.
    fn render_audio_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, body: Rect, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = body.w.saturating_sub((pad * 2) as u32);
        let avail_h = body.h.saturating_sub(24);
        let card1_h: u32 = 120.min(avail_h / 2);
        let card2_h: u32 = avail_h.saturating_sub(card1_h + gap as u32);

        let audio_avail = self.snapshot.audio.available;
        let ctrl_avail = audio_avail && self.snapshot.audio.control_available;
        let vol = self.snapshot.audio.master_volume_pct.min(100);
        let muted = self.snapshot.audio.muted;

        // Card 1: Master Volume & Telemetry
        let card1 = Rect::new(body.x + pad, body.y + 12, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Master Audio", "", card1));

        let title_r = Rect::new(card1.x + 16, card1.y + 10, 140, 20);
        draw_text(
            canvas,
            &mut self.atlas,
            title_r.x,
            title_r.y + 2,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "MASTER VOLUME",
        );

        // Mute toggle pill (top-right of Card 1)
        let mute_w: u32 = 76;
        let mute_h: u32 = 24;
        let mute_rect = Rect::new(card1.right() - 16 - (mute_w as i32), card1.y + 8, mute_w, mute_h);
        let mute_focused = self.focused_control == Some(ControlTarget::MuteToggle);
        let mute_hovered = self.hovered_control == Some(ControlTarget::MuteToggle);
        let (m_fill, m_fg, m_border) = if !ctrl_avail {
            (th.surface_primary, th.text_muted, th.divider_hairline)
        } else if muted {
            (th.status_danger.with_alpha(if mute_hovered { 56 } else { 36 }), th.status_danger, th.status_danger)
        } else if mute_hovered {
            (th.accent_tint, th.accent_primary, th.accent_primary)
        } else {
            (th.surface_primary, th.text_primary, th.divider_hairline)
        };
        draw_pill(canvas, mute_rect, m_fill, Some(m_border), Some((&mut self.atlas, if muted { "Muted" } else { "Mute" }, m_fg)));
        if mute_focused {
            draw_focus_ring(canvas, mute_rect, th);
        }
        let mut mute_state = if muted { STATE_CHECKED } else { 0 };
        if mute_focused {
            mute_state |= STATE_FOCUSED;
        }
        if !ctrl_avail {
            mute_state |= STATE_DISABLED;
        }
        let mute_nid = self.a11y.push(
            A11yNode::new(card1_id, Role::Toggle, "Mute Audio", if muted { "Muted" } else { "Unmuted" }, mute_rect)
                .with_state(mute_state)
                .with_actions(if ctrl_avail { ACTION_ACTIVATE | ACTION_FOCUS } else { 0 }),
        );
        self.a11y_targets.push((mute_nid, ControlTarget::MuteToggle));
        self.hit_targets.push((mute_rect, ControlTarget::MuteToggle));
        if ctrl_avail {
            self.focus_order.push(ControlTarget::MuteToggle);
        }

        // Percentage readout to left of Mute pill
        let pct_str = if !audio_avail {
            String::from("Unavailable")
        } else if muted {
            format!("{vol}% (Muted)")
        } else {
            format!("{vol}%")
        };
        let (pw, _) = measure_text(FontFamily::Mono, 13, Weight::SemiBold, &pct_str);
        let pct_x = (mute_rect.x - 12 - (pw as i32)).max(title_r.right() + 8);
        draw_text(
            canvas,
            &mut self.atlas,
            pct_x,
            card1.y + 11,
            FontFamily::Mono,
            13,
            Weight::SemiBold,
            if muted || !audio_avail { th.text_secondary } else { th.text_primary },
            &pct_str,
        );

        // Volume `-` [slider] `+` row
        let row_y = card1.y + 42;
        let btn_s: u32 = 28;
        let dec_rect = Rect::new(card1.x + 16, row_y, btn_s, btn_s);
        let inc_rect = Rect::new(card1.right() - 16 - (btn_s as i32), row_y, btn_s, btn_s);
        let slider_rect = Rect::new(dec_rect.right() + 12, row_y, (inc_rect.x - dec_rect.right() - 24).max(64) as u32, btn_s);
        self.slider_track_rect = slider_rect;

        self.draw_step_button(canvas, th, card1_id, dec_rect, "-", "Decrease Volume", ControlTarget::VolumeDec, ctrl_avail);

        // Slider track + active fill + circular thumb
        let track_h: u32 = 6;
        let track_r = Rect::new(
            slider_rect.x + 6,
            slider_rect.y + ((slider_rect.h as i32 - track_h as i32) / 2),
            slider_rect.w.saturating_sub(12),
            track_h,
        );
        fill_rounded_rect(canvas, track_r, 3.0, th.surface_primary);
        stroke_rounded_rect(canvas, track_r, 3.0, 1.0, th.divider_hairline);
        let fill_w = (track_r.w * vol) / 100;
        let accent = if muted || !ctrl_avail { th.text_muted } else { th.accent_primary };
        if fill_w > 0 {
            fill_rounded_rect(canvas, Rect::new(track_r.x, track_r.y, fill_w.max(6).min(track_r.w), track_h), 3.0, accent);
        }
        let thumb_cx = (track_r.x as f32) + ((track_r.w as f32) * (vol as f32) / 100.0);
        let thumb_cy = (track_r.y as f32) + (track_h as f32) * 0.5;
        let slider_hovered = self.hovered_control == Some(ControlTarget::VolumeSlider);
        let thumb_r = if slider_hovered { 8.0 } else { 7.0 };
        fill_circle(canvas, thumb_cx, thumb_cy, thumb_r, th.surface_primary);
        stroke_circle(canvas, thumb_cx, thumb_cy, thumb_r - 0.5, if slider_hovered { 2.5 } else { 2.0 }, accent);

        let slider_focused = self.focused_control == Some(ControlTarget::VolumeSlider);
        if slider_focused {
            draw_focus_ring(canvas, slider_rect, th);
        }
        let mut slider_state = if slider_focused { STATE_FOCUSED } else { 0 };
        if !ctrl_avail {
            slider_state |= STATE_DISABLED;
        }
        let slider_nid = self.a11y.push(
            A11yNode::new(card1_id, Role::Slider, "Master Volume", pct_str, slider_rect)
                .with_state(slider_state)
                .with_actions(if ctrl_avail { ACTION_FOCUS | ACTION_INCREMENT | ACTION_DECREMENT | ACTION_ACTIVATE } else { 0 }),
        );
        self.a11y_targets.push((slider_nid, ControlTarget::VolumeSlider));
        self.hit_targets.push((slider_rect, ControlTarget::VolumeSlider));
        if ctrl_avail {
            self.focus_order.push(ControlTarget::VolumeSlider);
        }

        self.draw_step_button(canvas, th, card1_id, inc_rect, "+", "Increase Volume", ControlTarget::VolumeInc, ctrl_avail);

        // Live mixer telemetry footer inside Card 1
        let tel_y = row_y + (btn_s as i32) + 12;
        let tel_h = (card1.bottom() - tel_y - 8).max(14) as u32;
        let tel_rect = Rect::new(card1.x + 16, tel_y, card1.w.saturating_sub(32), tel_h);
        let (tel_text, tel_col) = if audio_avail {
            let s = format!(
                "Mixed: {} frames  ·  Underruns: {}  ·  Streams: {}",
                self.snapshot.audio.frames_mixed, self.snapshot.audio.underruns, self.snapshot.audio.active_streams
            );
            let col = if self.snapshot.audio.underruns > 0 { th.status_warn } else { th.text_secondary };
            (s, col)
        } else {
            (String::from("Audio mixer service unavailable or capability revoked"), th.status_warn)
        };
        draw_text_truncated(
            canvas,
            &mut self.atlas,
            tel_rect.x,
            tel_rect.y,
            tel_rect.w,
            FontFamily::Mono,
            11,
            Weight::Regular,
            tel_col,
            &tel_text,
        );
        self.a11y.push(A11yNode::new(card1_id, Role::Label, "Audio Telemetry", tel_text, tel_rect));

        // Card 2: Hardware Audio Outputs
        let card2 = Rect::new(body.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Output Devices", "", card2));

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "HARDWARE OUTPUTS",
        );
        let out_count = if audio_avail { format!("{} devices", self.snapshot.audio.outputs.len()) } else { String::from("Unavailable") };
        let (ocw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &out_count);
        let oc_r = Rect::new(card2.right() - 16 - ((ocw + 16) as i32), card2.y + 10, ocw + 16, 20);
        draw_pill(canvas, oc_r, th.surface_primary, Some(th.divider_hairline), Some((&mut self.atlas, &out_count, th.text_secondary)));

        let list_rect = Rect::new(card2.x + 16, card2.y + 38, card2.w.saturating_sub(32), card2.h.saturating_sub(48).max(20));
        if !audio_avail || self.snapshot.audio.outputs.is_empty() {
            let msg =
                if audio_avail { "No hardware audio outputs reported by audiod" } else { "Audio mixer capability unavailable or revoked" };
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                list_rect.x,
                list_rect.y + 12,
                list_rect.w,
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                msg,
            );
            self.a11y.push(A11yNode::new(card2_id, Role::Label, "Output Devices Status", msg, list_rect));
        } else {
            let list_id = self.a11y.push(A11yNode::new(card2_id, Role::List, "Audio Outputs", "", list_rect));
            let row_h: u32 = 38;
            let row_gap: i32 = 6;
            let outputs: Vec<AudioOutputItem> = self.snapshot.audio.outputs.iter().take(4).cloned().collect();
            let mut ry = list_rect.y;
            for out in &outputs {
                if ry + (row_h as i32) > list_rect.bottom() {
                    break;
                }
                let rr = Rect::new(list_rect.x, ry, list_rect.w, row_h);
                let target = ControlTarget::AudioOutput(out.id);
                let focused = self.focused_control == Some(target);
                let hovered = self.hovered_control == Some(target);

                let fill = if out.active {
                    th.accent_tint
                } else if hovered {
                    th.surface_elevated
                } else {
                    th.surface_primary
                };
                let border = if out.active || focused || hovered { th.accent_primary } else { th.divider_hairline };
                fill_rounded_rect(canvas, rr, 8.0, fill);
                stroke_rounded_rect(canvas, rr, 8.0, if out.active { 1.5 } else { 1.0 }, border);

                draw_icon(
                    canvas,
                    Icon::Volume,
                    Rect::new(rr.x + 10, rr.y + 10, 18, 18),
                    if out.active { th.accent_primary } else { th.text_secondary },
                );

                let right_reserve = if out.active { 76 } else { 14 };
                let text_w = rr.w.saturating_sub(40 + right_reserve).max(40);
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    rr.x + 36,
                    rr.y + 4,
                    text_w,
                    FontFamily::Sans,
                    13,
                    Weight::Medium,
                    th.text_primary,
                    &out.name,
                );
                let sub = format!("{} Hz · {} ch · id #{}", out.sample_rate_hz, out.channels, out.id);
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    rr.x + 36,
                    rr.y + 20,
                    text_w,
                    FontFamily::Mono,
                    11,
                    Weight::Regular,
                    th.text_secondary,
                    &sub,
                );

                if out.active {
                    let active_r = Rect::new(rr.right() - 68, rr.y + 9, 58, 20);
                    draw_pill(canvas, active_r, th.status_ok_tint, None, Some((&mut self.atlas, "Active", th.status_ok)));
                }
                if focused {
                    draw_focus_ring(canvas, rr, th);
                }

                let mut state = if out.active { STATE_SELECTED } else { 0 };
                if focused {
                    state |= STATE_FOCUSED;
                }
                if !ctrl_avail {
                    state |= STATE_DISABLED;
                }
                let nid = self.a11y.push(
                    A11yNode::new(list_id, Role::Button, out.name.clone(), if out.active { "Active" } else { "Available" }, rr)
                        .with_state(state)
                        .with_actions(if ctrl_avail { ACTION_ACTIVATE | ACTION_FOCUS } else { 0 }),
                );
                self.a11y_targets.push((nid, target));
                self.hit_targets.push((rr, target));
                if ctrl_avail {
                    self.focus_order.push(target);
                }
                ry += (row_h as i32) + row_gap;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_step_button(
        &mut self,
        canvas: &mut Canvas<'_>,
        th: &Theme,
        parent_id: u32,
        rect: Rect,
        glyph: &str,
        a11y_name: &str,
        target: ControlTarget,
        enabled: bool,
    ) {
        let focused = self.focused_control == Some(target);
        let hovered = enabled && self.hovered_control == Some(target);
        fill_rounded_rect(canvas, rect, 6.0, if focused || hovered { th.accent_tint } else { th.surface_primary });
        stroke_rounded_rect(canvas, rect, 6.0, 1.0, if focused || hovered { th.accent_primary } else { th.divider_hairline });
        let (gw, gh) = measure_text(FontFamily::Mono, 14, Weight::SemiBold, glyph);
        draw_text(
            canvas,
            &mut self.atlas,
            rect.x + ((rect.w as i32 - gw as i32) / 2),
            rect.y + ((rect.h as i32 - gh as i32) / 2),
            FontFamily::Mono,
            14,
            Weight::SemiBold,
            if enabled { th.text_primary } else { th.text_muted },
            glyph,
        );
        if focused {
            draw_focus_ring(canvas, rect, th);
        }
        let mut state = if focused { STATE_FOCUSED } else { 0 };
        if !enabled {
            state |= STATE_DISABLED;
        }
        let nid = self.a11y.push(A11yNode::new(parent_id, Role::Button, a11y_name, "", rect).with_state(state).with_actions(if enabled {
            ACTION_ACTIVATE | ACTION_FOCUS
        } else {
            0
        }));
        self.a11y_targets.push((nid, target));
        self.hit_targets.push((rect, target));
        if enabled {
            self.focus_order.push(target);
        }
    }

    /// Tab 3: **Input** — Live `Class::Input` & `Class::Usb` devices + keyboard shortcuts reference card.
    fn render_input_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, body: Rect, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = body.w.saturating_sub((pad * 2) as u32);
        let avail_h = body.h.saturating_sub(24);
        let card2_h: u32 = 152.min(avail_h / 2);
        let card1_h: u32 = avail_h.saturating_sub(card2_h + gap as u32);

        // Card 1: Connected Input & USB Devices
        let card1 = Rect::new(body.x + pad, body.y + 12, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Connected Input Devices", "", card1));

        draw_text(
            canvas,
            &mut self.atlas,
            card1.x + 16,
            card1.y + 10,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "CONNECTED INPUT & USB DEVICES",
        );
        let badge = if !self.snapshot.devices_available {
            String::from("Unavailable")
        } else {
            format!("{} active", self.snapshot.input_devices.len())
        };
        let (bw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &badge);
        let pill_r = Rect::new(card1.right() - 16 - ((bw + 16) as i32), card1.y + 10, bw + 16, 20);
        let (p_fill, p_fg) = if self.snapshot.devices_available && !self.snapshot.input_devices.is_empty() {
            (th.status_ok_tint, th.status_ok)
        } else {
            (th.surface_primary, th.text_secondary)
        };
        draw_pill(canvas, pill_r, p_fill, None, Some((&mut self.atlas, &badge, p_fg)));

        let list_rect = Rect::new(card1.x + 16, card1.y + 38, card1.w.saturating_sub(32), card1.h.saturating_sub(48).max(20));
        if !self.snapshot.devices_available || self.snapshot.input_devices.is_empty() {
            let msg = if self.snapshot.devices_available {
                "No input or USB host devices currently attached"
            } else {
                "Device manager observe capability unavailable or revoked"
            };
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                list_rect.x,
                list_rect.y + 12,
                list_rect.w,
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                msg,
            );
            self.a11y.push(A11yNode::new(card1_id, Role::Label, "Input Devices Status", msg, list_rect));
        } else {
            let list_id = self.a11y.push(A11yNode::new(card1_id, Role::List, "Input Devices List", "", list_rect));
            let row_h: u32 = 30;
            let row_gap: i32 = 4;
            let mut ry = list_rect.y;
            for dev in self.snapshot.input_devices.iter().take(4) {
                if ry + (row_h as i32) > list_rect.bottom() {
                    break;
                }
                let rr = Rect::new(list_rect.x, ry, list_rect.w, row_h);
                fill_rounded_rect(canvas, rr, 4.0, th.surface_primary);
                stroke_rounded_rect(canvas, rr, 4.0, 1.0, th.divider_hairline);

                let kind_r = Rect::new(rr.x + 8, rr.y + 5, 52, 20);
                draw_pill(canvas, kind_r, th.accent_tint, None, Some((&mut self.atlas, dev.kind.badge_label(), th.accent_primary)));

                let id_str = format!("dev 0x{:04x}", dev.id);
                let (iw, ih) = measure_text(FontFamily::Mono, 11, Weight::Regular, &id_str);
                draw_text(
                    canvas,
                    &mut self.atlas,
                    rr.right() - 12 - (iw as i32),
                    rr.y + ((rr.h as i32 - ih as i32) / 2),
                    FontFamily::Mono,
                    11,
                    Weight::Regular,
                    th.text_muted,
                    &id_str,
                );

                let drv_w = (rr.right() - 24 - (iw as i32) - (kind_r.right() + 10)).max(40) as u32;
                let (_, dh) = measure_text(FontFamily::Mono, 12, Weight::Medium, &dev.driver);
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    kind_r.right() + 10,
                    rr.y + ((rr.h as i32 - dh as i32) / 2),
                    drv_w,
                    FontFamily::Mono,
                    12,
                    Weight::Medium,
                    th.text_primary,
                    &dev.driver,
                );

                self.a11y.push(A11yNode::new(
                    list_id,
                    Role::Row,
                    dev.driver.clone(),
                    format!("{} · {}", dev.kind.badge_label(), id_str),
                    rr,
                ));
                ry += (row_h as i32) + row_gap;
            }
        }

        // Card 2: Keyboard Shortcuts Reference
        let card2 = Rect::new(body.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Keyboard Shortcuts", "", card2));

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "DESKTOP KEYBOARD SHORTCUTS",
        );

        const SHORTCUTS: [(&str, &str); 4] = [
            ("Super", "Command Prism launcher"),
            ("Super + Arrows", "Tile left, right, maximize, or restore"),
            ("Super + S", "Capability Shield active grants popover"),
            ("Super + L", "Lock desktop session immediately"),
        ];
        let mut sy = card2.y + 34;
        let row_h: u32 = 24;
        for (keys, desc) in SHORTCUTS {
            if sy + (row_h as i32) > card2.bottom() - 6 {
                break;
            }
            let rr = Rect::new(card2.x + 16, sy, card2.w.saturating_sub(32), row_h);
            let cap_w: u32 = 128;
            let cap_r = Rect::new(rr.x, rr.y + 1, cap_w, 22);
            fill_rounded_rect(canvas, cap_r, 4.0, th.surface_primary);
            stroke_rounded_rect(canvas, cap_r, 4.0, 1.0, th.divider_hairline);
            let (kw, kh) = measure_text(FontFamily::Mono, 11, Weight::Medium, keys);
            draw_text(
                canvas,
                &mut self.atlas,
                cap_r.x + ((cap_r.w as i32 - kw as i32) / 2),
                cap_r.y + ((cap_r.h as i32 - kh as i32) / 2),
                FontFamily::Mono,
                11,
                Weight::Medium,
                th.text_primary,
                keys,
            );
            let (_, dh) = measure_text(FontFamily::Sans, 12, Weight::Regular, desc);
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                cap_r.right() + 14,
                rr.y + ((rr.h as i32 - dh as i32) / 2),
                rr.w.saturating_sub(cap_w + 18),
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                desc,
            );
            self.a11y.push(A11yNode::new(card2_id, Role::Row, keys, desc, rr));
            sy += (row_h as i32) + 4;
        }
    }

    /// Tab 4: **Network** — Live `Class::Network` adapter + `net.Tcp::inspect()` snapshot.
    fn render_network_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, body: Rect, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = body.w.saturating_sub((pad * 2) as u32);
        let avail_h = body.h.saturating_sub(24);
        let card1_h: u32 = 164.min(avail_h / 2 + 8);
        let card2_h: u32 = avail_h.saturating_sub(card1_h + gap as u32);

        // Card 1: Interface & Addressing
        let card1 = Rect::new(body.x + pad, body.y + 12, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Network Interface", "", card1));

        draw_text(
            canvas,
            &mut self.atlas,
            card1.x + 16,
            card1.y + 10,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "NETWORK INTERFACE",
        );

        let (link_badge, p_fill, p_fg) = if !self.snapshot.network.available {
            (String::from("Unavailable"), th.surface_primary, th.status_warn)
        } else if self.snapshot.network.link_up() {
            (format!("Up · {}", self.snapshot.network.speed_label()), th.status_ok_tint, th.status_ok)
        } else {
            (String::from("Offline"), th.surface_primary, th.text_secondary)
        };
        let (lw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &link_badge);
        let pill_r = Rect::new(card1.right() - 16 - ((lw + 16) as i32), card1.y + 10, lw + 16, 20);
        draw_pill(canvas, pill_r, p_fill, None, Some((&mut self.atlas, &link_badge, p_fg)));
        self.a11y.push(A11yNode::new(card1_id, Role::Badge, "Link Status", link_badge, pill_r));

        let adapter_str = if !self.snapshot.devices_available && self.snapshot.network.adapters.is_empty() {
            String::from("Unavailable")
        } else if self.snapshot.network.adapters.is_empty() {
            String::from("No network adapter")
        } else {
            let mut out = String::new();
            for (i, a) in self.snapshot.network.adapters.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&a.driver);
            }
            out
        };

        let ip_str = if !self.snapshot.network.available {
            String::from("Unavailable")
        } else if self.snapshot.network.ipv4 == 0 {
            String::from("No DHCP lease")
        } else if self.snapshot.network.prefix > 0 {
            format!("{}/{}", format_ipv4(self.snapshot.network.ipv4), self.snapshot.network.prefix)
        } else {
            format_ipv4(self.snapshot.network.ipv4)
        };

        let gw_str = if self.snapshot.network.available && self.snapshot.network.router != 0 {
            format_ipv4(self.snapshot.network.router)
        } else {
            String::from("—")
        };

        let link_detail = if !self.snapshot.network.available {
            String::from("TCP observe revoked")
        } else if self.snapshot.network.link_up() {
            format!("Connected ({})", self.snapshot.network.speed_label())
        } else {
            String::from("Waiting for link / lease")
        };

        let rows = [
            ("Adapter", adapter_str.as_str(), FontFamily::Mono),
            ("IPv4 Address", ip_str.as_str(), FontFamily::Mono),
            ("Gateway", gw_str.as_str(), FontFamily::Mono),
            ("Link State", link_detail.as_str(), FontFamily::Sans),
        ];
        let mut ry = card1.y + 38;
        let row_h: u32 = 26;
        for (idx, (k, v, fam)) in rows.iter().enumerate() {
            if ry + (row_h as i32) > card1.bottom() - 6 {
                break;
            }
            let rr = Rect::new(card1.x + 16, ry, card1.w.saturating_sub(32), row_h);
            if idx > 0 {
                canvas.blend_rect(Rect::new(rr.x, rr.y - 2, rr.w, 1), th.divider_hairline);
            }
            draw_text(canvas, &mut self.atlas, rr.x, rr.y + 5, FontFamily::Sans, 12, Weight::Regular, th.text_secondary, k);
            let val_x = rr.x + 132;
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                val_x,
                rr.y + 5,
                rr.w.saturating_sub(136),
                *fam,
                12,
                Weight::Medium,
                th.text_primary,
                v,
            );
            self.a11y.push(A11yNode::new(card1_id, Role::Row, *k, *v, rr));
            ry += (row_h as i32) + 4;
        }

        // Card 2: TCP Stack Counters (`net.Tcp::inspect()`)
        let card2 = Rect::new(body.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "TCP Stack Telemetry", "", card2));

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "TCP STACK TELEMETRY",
        );

        let grid = Rect::new(card2.x + 16, card2.y + 34, card2.w.saturating_sub(32), card2.h.saturating_sub(44).max(32));
        if !self.snapshot.network.available {
            let msg = "Network observe capability unavailable or revoked";
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                grid.x,
                grid.y + 12,
                grid.w,
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.status_warn,
                msg,
            );
            self.a11y.push(A11yNode::new(card2_id, Role::Label, "TCP Telemetry Status", msg, grid));
        } else {
            let tile_w = (grid.w.saturating_sub(12)) / 2;
            let tile_h = (grid.h.saturating_sub(10)) / 2;
            let metrics = [
                ("Active Connections", format!("{}", self.snapshot.network.active_conns), th.text_primary),
                ("Listeners", format!("{}", self.snapshot.network.listeners), th.text_primary),
                ("TIME_WAIT", format!("{}", self.snapshot.network.time_wait_conns), th.text_secondary),
                (
                    "RX Dropped",
                    format!("{}", self.snapshot.network.rx_dropped),
                    if self.snapshot.network.rx_dropped > 0 { th.status_warn } else { th.status_ok },
                ),
            ];
            for (i, (label, val, val_col)) in metrics.iter().enumerate() {
                let col = (i % 2) as i32;
                let row = (i / 2) as i32;
                let tr = Rect::new(grid.x + col * ((tile_w as i32) + 12), grid.y + row * ((tile_h as i32) + 10), tile_w, tile_h);
                if tr.is_empty() {
                    continue;
                }
                fill_rounded_rect(canvas, tr, 4.0, th.surface_primary);
                stroke_rounded_rect(canvas, tr, 4.0, 1.0, th.divider_hairline);
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    tr.x + 12,
                    tr.y + 8,
                    tr.w.saturating_sub(24),
                    FontFamily::Sans,
                    11,
                    Weight::Medium,
                    th.text_muted,
                    label,
                );
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    tr.x + 12,
                    tr.y + 24,
                    tr.w.saturating_sub(24),
                    FontFamily::Mono,
                    15,
                    Weight::SemiBold,
                    *val_col,
                    val,
                );
                self.a11y.push(A11yNode::new(card2_id, Role::Label, *label, val.clone(), tr));
            }
        }
    }

    /// Tab 5: **System** — Live A/B slot status, TPM2 Verified badge, running service count, OS summary.
    fn render_system_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, body: Rect, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = body.w.saturating_sub((pad * 2) as u32);
        let avail_h = body.h.saturating_sub(24);
        let card1_h: u32 = 168.min(avail_h / 2 + 8);
        let card2_h: u32 = avail_h.saturating_sub(card1_h + gap as u32);

        // Card 1: A/B System Slots (`silica.system.Slots::status`)
        let card1 = Rect::new(body.x + pad, body.y + 12, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "System Slots", "", card1));

        draw_text(
            canvas,
            &mut self.atlas,
            card1.x + 16,
            card1.y + 10,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "A/B SYSTEM SLOTS",
        );

        let (slot_badge, s_fill, s_fg) = match &self.snapshot.system.slots {
            SlotsState::Installed { trial: true, tries, .. } => (format!("Trial ({tries} left)"), th.surface_primary, th.status_warn),
            SlotsState::Installed { trial: false, .. } => (String::from("Installed"), th.status_ok_tint, th.status_ok),
            SlotsState::Live => (String::from("Live Image"), th.surface_primary, th.text_secondary),
            SlotsState::Unavailable => (String::from("Unavailable"), th.surface_primary, th.status_warn),
        };
        let (sbw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &slot_badge);
        let sp_r = Rect::new(card1.right() - 16 - ((sbw + 16) as i32), card1.y + 10, sbw + 16, 20);
        draw_pill(canvas, sp_r, s_fill, None, Some((&mut self.atlas, &slot_badge, s_fg)));
        self.a11y.push(A11yNode::new(card1_id, Role::Badge, "Slots Mode", slot_badge, sp_r));

        let slots_area = Rect::new(card1.x + 16, card1.y + 38, card1.w.saturating_sub(32), card1.h.saturating_sub(48).max(32));
        match &self.snapshot.system.slots {
            SlotsState::Installed { running, active, trial, tries, slots } => {
                let tile_w = (slots_area.w.saturating_sub(12)) / 2;
                let tile_h = slots_area.h;
                for idx in 0..2usize {
                    let tx = slots_area.x + (idx as i32) * ((tile_w as i32) + 12);
                    let tr = Rect::new(tx, slots_area.y, tile_w, tile_h);
                    let is_running = (*running as usize) == idx;
                    let is_active = (*active as usize) == idx;
                    let slot_name = if idx == 0 { "Slot A" } else { "Slot B" };

                    fill_rounded_rect(canvas, tr, 4.0, if is_running { th.accent_tint } else { th.surface_primary });
                    stroke_rounded_rect(
                        canvas,
                        tr,
                        4.0,
                        if is_running { 1.5 } else { 1.0 },
                        if is_running { th.accent_primary } else { th.divider_hairline },
                    );

                    draw_text(
                        canvas,
                        &mut self.atlas,
                        tr.x + 12,
                        tr.y + 10,
                        FontFamily::Sans,
                        13,
                        Weight::SemiBold,
                        th.text_primary,
                        slot_name,
                    );

                    let state_lbl = if is_running && *trial {
                        format!("Running · Trial ({tries})")
                    } else if is_running {
                        String::from("Running")
                    } else if is_active {
                        String::from("Next Boot")
                    } else {
                        String::from("Standby")
                    };
                    let state_col = if is_running && *trial {
                        th.status_warn
                    } else if is_running {
                        th.accent_primary
                    } else {
                        th.text_secondary
                    };
                    draw_text_truncated(
                        canvas,
                        &mut self.atlas,
                        tr.x + 12,
                        tr.y + 30,
                        tr.w.saturating_sub(24),
                        FontFamily::Sans,
                        12,
                        Weight::Medium,
                        state_col,
                        &state_lbl,
                    );

                    let detail = match slots.get(idx) {
                        Some(se) if se.system => format!("Epoch {}  ·  {} / {} MiB", se.epoch, se.bytes >> 20, se.size >> 20),
                        Some(se) => format!("Empty slot  ·  {} MiB", se.size >> 20),
                        None => String::from("No slot metadata"),
                    };
                    draw_text_truncated(
                        canvas,
                        &mut self.atlas,
                        tr.x + 12,
                        tr.y + 52,
                        tr.w.saturating_sub(24),
                        FontFamily::Mono,
                        11,
                        Weight::Regular,
                        th.text_secondary,
                        &detail,
                    );

                    self.a11y.push(
                        A11yNode::new(card1_id, Role::Panel, slot_name, format!("{state_lbl} ({detail})"), tr).with_state(if is_running {
                            STATE_SELECTED
                        } else {
                            0
                        }),
                    );
                }
            }
            SlotsState::Live => {
                fill_rounded_rect(canvas, slots_area, 4.0, th.surface_primary);
                stroke_rounded_rect(canvas, slots_area, 4.0, 1.0, th.divider_hairline);
                let msg = "Running from live boot image (disk A/B slots not installed)";
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    slots_area.x + 14,
                    slots_area.y + 18,
                    slots_area.w.saturating_sub(28),
                    FontFamily::Sans,
                    12,
                    Weight::Medium,
                    th.text_primary,
                    msg,
                );
                let sub = "Install to a disk to enable signed A/B atomic updates and rollback.";
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    slots_area.x + 14,
                    slots_area.y + 40,
                    slots_area.w.saturating_sub(28),
                    FontFamily::Sans,
                    11,
                    Weight::Regular,
                    th.text_secondary,
                    sub,
                );
                self.a11y.push(A11yNode::new(card1_id, Role::Label, "Slots Status", msg, slots_area));
            }
            SlotsState::Unavailable => {
                fill_rounded_rect(canvas, slots_area, 4.0, th.surface_primary);
                stroke_rounded_rect(canvas, slots_area, 4.0, 1.0, th.divider_hairline);
                let msg = "Slots service capability unavailable or revoked";
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    slots_area.x + 14,
                    slots_area.y + 24,
                    slots_area.w.saturating_sub(28),
                    FontFamily::Sans,
                    12,
                    Weight::Regular,
                    th.status_warn,
                    msg,
                );
                self.a11y.push(A11yNode::new(card1_id, Role::Label, "Slots Status", msg, slots_area));
            }
        }

        // Card 2: Hardware Trust (TPM2), Running Services, OS Version
        let card2 = Rect::new(body.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_id = self.a11y.push(A11yNode::new(body_id, Role::Panel, "Platform and Services", "", card2));

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            11,
            Weight::SemiBold,
            th.text_muted,
            "PLATFORM & SECURITY",
        );

        let tpm_label = if self.snapshot.system.tpm_verified { "TPM2 Verified" } else { "TPM2 Absent" };
        let (tw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, tpm_label);
        let tpm_r = Rect::new(card2.right() - 16 - ((tw + 16) as i32), card2.y + 10, tw + 16, 20);
        let (t_fill, t_fg) =
            if self.snapshot.system.tpm_verified { (th.status_ok_tint, th.status_ok) } else { (th.surface_primary, th.text_secondary) };
        draw_pill(canvas, tpm_r, t_fill, None, Some((&mut self.atlas, tpm_label, t_fg)));
        self.a11y.push(A11yNode::new(card2_id, Role::Badge, "TPM2 Status", tpm_label, tpm_r));

        let os_line = format!("{}  ·  User: {}", self.snapshot.system.os_version, self.snapshot.system.session_user);
        let svc_line = if self.snapshot.system.services_available {
            if self.snapshot.system.services_failed > 0 {
                format!(
                    "{} running / {} declared ({} failed)",
                    self.snapshot.system.services_running, self.snapshot.system.services_total, self.snapshot.system.services_failed
                )
            } else {
                format!("{} running / {} declared", self.snapshot.system.services_running, self.snapshot.system.services_total)
            }
        } else {
            String::from("Service manager observe unavailable")
        };
        let trust_line = match (&self.snapshot.system.tpm_driver, self.snapshot.system.tpm_verified) {
            (Some(drv), true) => format!("Measured Boot · TPM 2.0 ({drv})"),
            (None, true) => String::from("Measured Boot · TPM 2.0 verified"),
            (_, false) => String::from("No TPM 2.0 device present"),
        };
        let mem_line = if self.snapshot.system.mem_free_bytes > 0 || self.snapshot.system.mem_held_bytes > 0 {
            format!("{} MiB held  ·  {} MiB free", self.snapshot.system.mem_held_bytes >> 20, self.snapshot.system.mem_free_bytes >> 20)
        } else {
            format!("Compositor restarts: {}", self.snapshot.system.compositor_restarts)
        };

        let sys_rows = [
            ("Silica OS", os_line.as_str()),
            ("Services", svc_line.as_str()),
            ("Attestation", trust_line.as_str()),
            ("Memory", mem_line.as_str()),
        ];
        let mut sy = card2.y + 36;
        let row_h: u32 = 24;
        for (idx, (k, v)) in sys_rows.iter().enumerate() {
            if sy + (row_h as i32) > card2.bottom() - 6 {
                break;
            }
            let rr = Rect::new(card2.x + 16, sy, card2.w.saturating_sub(32), row_h);
            if idx > 0 {
                canvas.blend_rect(Rect::new(rr.x, rr.y - 2, rr.w, 1), th.divider_hairline);
            }
            draw_text(canvas, &mut self.atlas, rr.x, rr.y + 4, FontFamily::Sans, 12, Weight::Regular, th.text_secondary, k);
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                rr.x + 112,
                rr.y + 4,
                rr.w.saturating_sub(116),
                FontFamily::Mono,
                11,
                Weight::Medium,
                th.text_primary,
                v,
            );
            self.a11y.push(A11yNode::new(card2_id, Role::Row, *k, *v, rr));
            sy += (row_h as i32) + 4;
        }
    }
}

/// Draw a standard Tier-2 elevated Settings card (`8 px` radius, 1 px hairline border).
fn draw_card_frame(canvas: &mut Canvas<'_>, rect: Rect, th: &Theme) {
    fill_rounded_rect(canvas, rect, 8.0, th.surface_elevated);
    stroke_rounded_rect(canvas, rect, 8.0, 1.0, th.divider_hairline);
}

/// Draw a `2 px` `accent_primary` keyboard focus outline around `rect`.
fn draw_focus_ring(canvas: &mut Canvas<'_>, rect: Rect, th: &Theme) {
    let ring = rect.inset(-2).intersect(canvas.bounds());
    if !ring.is_empty() {
        stroke_rounded_rect(canvas, ring, 8.0, 2.0, th.accent_primary);
    }
}

/// Draw an architectural pill toggle switch (`radius = h / 2`).
fn draw_toggle_pill(canvas: &mut Canvas<'_>, rect: Rect, checked: bool, th: &Theme) {
    let r = (rect.h as f32) * 0.5;
    let fill = if checked { th.accent_primary } else { th.surface_primary };
    fill_rounded_rect(canvas, rect, r, fill);
    if !checked {
        stroke_rounded_rect(canvas, rect, r, 1.0, th.divider_hairline);
    }
    let knob_r = ((rect.h as f32) * 0.5 - 3.0).max(4.0);
    let cy = (rect.y as f32) + (rect.h as f32) * 0.5;
    let cx = if checked { (rect.right() as f32) - r } else { (rect.x as f32) + r };
    let knob_col = if checked { if th.kind.is_dark() { th.surface_primary } else { Color::rgb(255, 255, 255) } } else { th.text_muted };
    fill_circle(canvas, cx, cy, knob_r, knob_col);
}

/// Format a network-order (first byte highest) IPv4 `u32` as dotted-quad ASCII.
pub fn format_ipv4(ip: u32) -> String {
    let [a, b, c, d] = ip.to_be_bytes();
    format!("{a}.{b}.{c}.{d}")
}

/// Scale all reported `displays` uniformly into `stage` preserving aspect ratios and
/// relative `(x, y)` coordinates, with a `2 px` inset between touching tiles so sibling
/// A11y bounds never overlap.
pub fn layout_display_diagram(displays: &[DisplayItem], stage: Rect) -> Vec<Rect> {
    if displays.is_empty() || stage.is_empty() {
        return Vec::new();
    }

    let mut min_x = i64::MAX;
    let mut min_y = i64::MAX;
    let mut max_x = i64::MIN;
    let mut max_y = i64::MIN;
    for d in displays {
        let x0 = i64::from(d.x);
        let y0 = i64::from(d.y);
        let x1 = x0 + i64::from(d.width.max(1));
        let y1 = y0 + i64::from(d.height.max(1));
        min_x = min_x.min(x0);
        min_y = min_y.min(y0);
        max_x = max_x.max(x1);
        max_y = max_y.max(y1);
    }

    let span_w = (max_x - min_x).max(1) as f32;
    let span_h = (max_y - min_y).max(1) as f32;
    let scale = ((stage.w as f32) / span_w).min((stage.h as f32) / span_h);

    let drawn_w = (span_w * scale) as i32;
    let drawn_h = (span_h * scale) as i32;
    let off_x = stage.x + ((stage.w as i32 - drawn_w) / 2);
    let off_y = stage.y + ((stage.h as i32 - drawn_h) / 2);

    let mut out = Vec::with_capacity(displays.len());
    for d in displays {
        let rx0 = off_x + (((i64::from(d.x) - min_x) as f32) * scale) as i32;
        let ry0 = off_y + (((i64::from(d.y) - min_y) as f32) * scale) as i32;
        let rx1 = off_x + (((i64::from(d.x) + i64::from(d.width.max(1)) - min_x) as f32) * scale) as i32;
        let ry1 = off_y + (((i64::from(d.y) + i64::from(d.height.max(1)) - min_y) as f32) * scale) as i32;

        // Inset by 2 px when multiple displays exist so adjacent tiles have a crisp 4 px gap
        // and strictly non-overlapping bounds.
        let inset = if displays.len() > 1 { 2 } else { 0 };
        let x0 = (rx0 + inset).clamp(stage.x, stage.right() - 1);
        let y0 = (ry0 + inset).clamp(stage.y, stage.bottom() - 1);
        let x1 = (rx1 - inset).clamp(x0 + 1, stage.right());
        let y1 = (ry1 - inset).clamp(y0 + 1, stage.bottom());
        out.push(Rect::new(x0, y0, (x1 - x0) as u32, (y1 - y0) as u32));
    }
    out
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use silica_ui::a11y::{verify_no_sibling_overlap, verify_within_bounds};
    use silica_ui::png::fnv1a_bgra;

    use super::*;

    fn rich_snapshot() -> SettingsSnapshot {
        SettingsSnapshot {
            displays_available: true,
            displays: vec![
                DisplayItem { id: 1, x: 0, y: 0, width: 1280, height: 800, refresh_mhz: 60_000, primary: true },
                DisplayItem { id: 2, x: 1280, y: 0, width: 1920, height: 1080, refresh_mhz: 60_000, primary: false },
            ],
            theme_control_available: true,
            devices_available: true,
            input_devices: vec![
                DeviceItem { id: 0x0010, kind: DeviceKind::Input, driver: String::from("virtio-input") },
                DeviceItem { id: 0x0018, kind: DeviceKind::Usb, driver: String::from("xhci") },
                DeviceItem { id: 0x0019, kind: DeviceKind::Input, driver: String::from("usb-hid") },
            ],
            audio: AudioSnapshot {
                available: true,
                control_available: true,
                outputs: vec![
                    AudioOutputItem { id: 1, name: String::from("HDA Analog Out"), sample_rate_hz: 48_000, channels: 2, active: true },
                    AudioOutputItem { id: 2, name: String::from("virtio-sound"), sample_rate_hz: 48_000, channels: 2, active: false },
                ],
                master_volume_pct: 65,
                muted: false,
                frames_mixed: 192_000,
                underruns: 0,
                active_streams: 2,
                device_restarts: 0,
            },
            network: NetworkSnapshot {
                available: true,
                adapters: vec![DeviceItem { id: 0x0020, kind: DeviceKind::Network, driver: String::from("i225") }],
                ipv4: 0x0A00_020F,
                prefix: 24,
                router: 0x0A00_0202,
                rx_dropped: 0,
                active_conns: 4,
                time_wait_conns: 1,
                listeners: 2,
            },
            system: SystemSnapshot {
                slots: SlotsState::Installed {
                    running: 0,
                    active: 0,
                    trial: false,
                    tries: 0,
                    slots: vec![
                        SlotEntry { system: true, epoch: 12, bytes: 24 << 20, size: 64 << 20 },
                        SlotEntry { system: true, epoch: 11, bytes: 22 << 20, size: 64 << 20 },
                    ],
                },
                tpm_verified: true,
                tpm_driver: Some(String::from("tpm2")),
                services_available: true,
                services_running: 14,
                services_total: 15,
                services_failed: 0,
                mem_free_bytes: 128 << 20,
                mem_held_bytes: 96 << 20,
                session_user: String::from("operator"),
                compositor_restarts: 0,
                os_version: String::from("Silica OS 0.6 (M6 Desktop)"),
            },
        }
    }

    fn verify_full_a11y_tree(app: &SettingsApp) {
        let (w, h) = app.size();
        let viewport = Rect::new(0, 0, w, h);
        let tree = app.a11y_tree();
        assert!(!tree.nodes().is_empty(), "a11y tree must not be empty");
        assert_eq!(tree.nodes()[0].role, Role::Window, "root node must be Role::Window");
        verify_within_bounds(tree, viewport).expect("all a11y nodes must fit inside viewport without clipping");
        verify_no_sibling_overlap(tree, 0).expect("root must have zero sibling overlap");
        for node in tree.nodes() {
            verify_no_sibling_overlap(tree, node.id).expect("no sibling overlap at any tree level");
        }
    }

    #[test]
    fn all_five_tabs_render_cleanly_in_both_themes_with_zero_a11y_overlap() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        for dark in [false, true] {
            let mut app = SettingsApp::new(dark, DEFAULT_WIDTH, DEFAULT_HEIGHT);
            app.update_snapshot(rich_snapshot());
            for tab in SettingsTab::ALL {
                app.set_tab(tab);
                app.render(&mut buf);
                verify_full_a11y_tree(&app);

                let tree = app.a11y_tree();
                assert!(tree.nodes().iter().any(|n| n.role == Role::TabList), "{tab:?} missing TabList");
                assert_eq!(tree.nodes().iter().filter(|n| n.role == Role::Tab).count(), 5, "{tab:?} must publish 5 Tabs");
                assert!(tree.nodes().iter().any(|n| n.role == Role::Button && n.name == "Refresh"), "{tab:?} missing Refresh button");

                if tab == SettingsTab::Displays {
                    let tog = tree.nodes().iter().find(|n| n.role == Role::Toggle && n.name == "Dark Prism Theme").expect("theme toggle");
                    assert_eq!((tog.state_flags & STATE_CHECKED) != 0, dark);
                }
                if tab == SettingsTab::Audio {
                    let slider = tree.nodes().iter().find(|n| n.role == Role::Slider && n.name == "Master Volume").expect("volume slider");
                    assert_ne!(slider.actions & ACTION_INCREMENT, 0);
                    assert_ne!(slider.actions & ACTION_DECREMENT, 0);
                    assert!(tree.nodes().iter().any(|n| n.role == Role::Toggle && n.name == "Mute Audio"));
                    assert!(tree.nodes().iter().any(|n| n.role == Role::Button && n.name == "HDA Analog Out"));
                    assert!(tree.nodes().iter().any(|n| n.role == Role::Button && n.name == "virtio-sound"));
                }
            }
        }
    }

    #[test]
    fn theme_volume_mute_output_and_ctrl_tab_emit_exact_actions() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut app = SettingsApp::new(false, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        app.update_snapshot(rich_snapshot());
        app.render(&mut buf);

        // 1. Toggle Dark Prism via A11y Activate -> SetTheme(true)
        let theme_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Toggle && n.name == "Dark Prism Theme").unwrap().id;
        let out = app.perform_a11y(theme_id, A11yAction::Activate).unwrap();
        assert_eq!(out.action, Some(SettingsAction::SetTheme(true)));
        assert!(app.dark_theme());

        // Toggle back via Daylight Quartz button -> SetTheme(false)
        app.render(&mut buf);
        let light_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Button && n.name == "Daylight Quartz (Light)").unwrap().id;
        let out = app.perform_a11y(light_id, A11yAction::Activate).unwrap();
        assert_eq!(out.action, Some(SettingsAction::SetTheme(false)));
        assert!(!app.dark_theme());

        // 2. Switch to Audio tab via Ctrl+Tab
        let out = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, mods: MOD_CTRL, ch: 0 });
        assert!(out.needs_redraw);
        assert_eq!(app.active_tab(), SettingsTab::Audio);
        app.render(&mut buf);

        // 3. Volume +/- clamping (0..=100) via A11y Increment/Decrement & keyboard Left/Right
        let slider_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Slider).unwrap().id;
        assert_eq!(app.perform_a11y(slider_id, A11yAction::Increment).unwrap().action, Some(SettingsAction::SetVolume(70, false)));
        assert_eq!(app.perform_a11y(slider_id, A11yAction::Decrement).unwrap().action, Some(SettingsAction::SetVolume(65, false)));

        // Clamp upper bound at 100
        for _ in 0..10 {
            let _ = app.handle_event(UiEvent::Key { usage: 0x4F, pressed: true, mods: 0, ch: 0 });
        }
        let upper = app.handle_event(UiEvent::Key { usage: 0x4F, pressed: true, mods: 0, ch: 0 });
        assert_eq!(upper.action, Some(SettingsAction::SetVolume(100, false)));

        // Clamp lower bound at 0
        for _ in 0..25 {
            let _ = app.handle_event(UiEvent::Key { usage: 0x50, pressed: true, mods: 0, ch: 0 });
        }
        let lower = app.handle_event(UiEvent::Key { usage: 0x50, pressed: true, mods: 0, ch: 0 });
        assert_eq!(lower.action, Some(SettingsAction::SetVolume(0, false)));

        // 4. Mute toggle
        app.render(&mut buf);
        let mute_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Toggle && n.name == "Mute Audio").unwrap().id;
        assert_eq!(app.perform_a11y(mute_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SetVolume(0, true)));
        assert!(app.snapshot().audio.muted);
        assert_eq!(app.perform_a11y(mute_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SetVolume(0, false)));
        assert!(!app.snapshot().audio.muted);

        // 5. Audio output selection -> SelectOutput(2)
        app.render(&mut buf);
        let out2_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Button && n.name == "virtio-sound").unwrap().id;
        assert_eq!(app.perform_a11y(out2_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SelectOutput(2)));
        assert!(app.snapshot().audio.outputs.iter().find(|o| o.id == 2).unwrap().active);

        // 6. Refresh button -> Refresh
        app.render(&mut buf);
        let ref_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Button && n.name == "Refresh").unwrap().id;
        assert_eq!(app.perform_a11y(ref_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::Refresh));
    }

    #[test]
    fn graceful_degradation_when_optional_backends_unavailable_or_revoked() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut app = SettingsApp::new(true, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        // Default snapshot has Displays, Devices, Mixer, Tcp, Slots, Services all unavailable.
        for tab in SettingsTab::ALL {
            app.set_tab(tab);
            app.render(&mut buf);
            verify_full_a11y_tree(&app);
        }

        // Disabled audio controls refuse A11y activation cleanly with A11yError::Disabled.
        app.set_tab(SettingsTab::Audio);
        app.render(&mut buf);
        let slider_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Slider).unwrap().id;
        assert_eq!(app.perform_a11y(slider_id, A11yAction::Increment), Err(A11yError::Disabled));
        // Keyboard Left/Right on unavailable audio produces no panic and no SetVolume action.
        let out = app.handle_event(UiEvent::Key { usage: 0x4F, pressed: true, mods: 0, ch: 0 });
        assert_eq!(out.action, None);

        // System tab Live image mode also renders cleanly without overlap.
        let mut live_snap = SettingsSnapshot::default();
        live_snap.system.slots = SlotsState::Live;
        app.update_snapshot(live_snap);
        app.set_tab(SettingsTab::System);
        app.render(&mut buf);
        verify_full_a11y_tree(&app);
    }

    #[test]
    fn deterministic_frame_hashes_across_all_five_tabs() {
        let mut buf_a = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut buf_b = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let snap = rich_snapshot();

        let mut prev_hashes = Vec::new();
        for tab in SettingsTab::ALL {
            let mut app_a = SettingsApp::new(false, DEFAULT_WIDTH, DEFAULT_HEIGHT);
            let mut app_b = SettingsApp::new(false, DEFAULT_WIDTH, DEFAULT_HEIGHT);
            app_a.update_snapshot(snap.clone());
            app_b.update_snapshot(snap.clone());
            app_a.set_tab(tab);
            app_b.set_tab(tab);
            app_a.render(&mut buf_a);
            app_b.render(&mut buf_b);

            let ha = fnv1a_bgra(&buf_a);
            let hb = fnv1a_bgra(&buf_b);
            assert_eq!(ha, hb, "{tab:?} render must be bit-deterministic");
            assert!(!prev_hashes.contains(&ha), "{tab:?} must produce distinct visual output");
            prev_hashes.push(ha);
        }

        // Light vs Dark on Displays must differ visibly.
        let mut dark_app = SettingsApp::new(true, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        dark_app.update_snapshot(snap);
        dark_app.render(&mut buf_b);
        assert_ne!(prev_hashes[0], fnv1a_bgra(&buf_b));
    }

    #[test]
    fn click_on_tab_and_volume_slider_updates_state() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut app = SettingsApp::new(false, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        app.update_snapshot(rich_snapshot());
        app.render(&mut buf);

        // Click on the "Audio" tab via its A11y bounds
        let audio_tab_rect = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Tab && n.name == "Audio").unwrap().bounds;
        let out = app.handle_event(UiEvent::PointerButton {
            button: 1,
            pressed: true,
            x: audio_tab_rect.x + 6,
            y: audio_tab_rect.y + 6,
            mods: 0,
        });
        assert!(out.needs_redraw);
        assert_eq!(app.active_tab(), SettingsTab::Audio);
        app.render(&mut buf);

        // Click halfway across the slider bar -> ~50%
        let slider_r = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Slider).unwrap().bounds;
        let out = app.handle_event(UiEvent::PointerButton {
            button: 1,
            pressed: true,
            x: slider_r.x + (slider_r.w as i32) / 2,
            y: slider_r.y + (slider_r.h as i32) / 2,
            mods: 0,
        });
        assert_eq!(out.action, Some(SettingsAction::SetVolume(50, false)));
    }

    #[test]
    fn keyboard_tab_traversal_and_resize_preserve_invariants() {
        for (w, h) in [(520u32, 400u32), (640, 480), (1024, 720)] {
            let mut buf = vec![0u32; (w * h) as usize];
            let mut app = SettingsApp::new(false, w, h);
            app.update_snapshot(rich_snapshot());

            // Ctrl+Tab forward through all 5 tabs and Ctrl+Shift+Tab back
            for expected in [SettingsTab::Audio, SettingsTab::Input, SettingsTab::Network, SettingsTab::System, SettingsTab::Displays] {
                let out = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, mods: MOD_CTRL, ch: 0 });
                assert!(out.needs_redraw);
                assert_eq!(app.active_tab(), expected);
                app.render(&mut buf);
                verify_full_a11y_tree(&app);
            }
            let out = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, mods: MOD_CTRL | MOD_SHIFT, ch: 0 });
            assert!(out.needs_redraw);
            assert_eq!(app.active_tab(), SettingsTab::System);

            // Tab / Shift+Tab focus cycling on Audio tab
            app.set_tab(SettingsTab::Audio);
            app.render(&mut buf);
            for _ in 0..8 {
                let o = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, mods: 0, ch: 0 });
                assert!(o.needs_redraw);
                app.render(&mut buf);
                verify_full_a11y_tree(&app);
            }
            let o = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, mods: MOD_SHIFT, ch: 0 });
            assert!(o.needs_redraw);
        }
    }
}
