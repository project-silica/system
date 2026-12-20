//! Silica OS M6 desktop **Settings** UI engine (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Pure, deterministic, host-testable settings state machine, adaptive
//! frosted-glass layout (`Displays`, `Audio`, `Input`, `Network`, `System`),
//! real `silica-ui` widgets (`SliderState`, `ScrollbarState`, `ButtonState`,
//! `ToggleState`), scaled multi-display diagram, live theme/volume/output controls
//! with rollback, keyboard-first navigation, and structured `silica.ui.A11y` tree publisher.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_protocols::ui::events::{CONFIGURE_DARK, CONFIGURE_FOCUSED, MOD_CTRL, MOD_SHIFT, UiEvent, configure_tile};
use silica_protocols::ui::surface::Cursor;
use silica_ui::a11y::{
    A11yError, A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DECREMENT, ACTION_FOCUS, ACTION_INCREMENT, Action as A11yAction, Role,
    STATE_CHECKED, STATE_DISABLED, STATE_FOCUSED, STATE_SELECTED,
};
use silica_ui::chrome::{WINDOW_HEADER_TABBED_H, WindowHeaderA11yIds, WindowHeaderButton, WindowHeaderHits, WindowHeaderOpts};
use silica_ui::draw::{Icon, draw_icon, draw_pill, fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text, draw_text_truncated, measure_text};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::icons::{SvgIcon, draw_svg_icon};
use silica_ui::kit::glass;
use silica_ui::tokens::{Color, Theme, ThemeKind};
use silica_ui::widgets::{
    ButtonState, ButtonStyle, ScrollbarEvent, ScrollbarState, SliderEvent, SliderState, ToggleState, draw_scrollbar, draw_toggle,
    key as wkey,
};

/// Default window width in logical pixels.
pub const DEFAULT_WIDTH: u32 = 820;
/// Default window height in logical pixels.
pub const DEFAULT_HEIGHT: u32 = 620;
/// Height of the frosted-glass tabbed window header strip (matches `set_glass_regions`).
pub const HEADER_HEIGHT: u32 = WINDOW_HEADER_TABBED_H;
/// Height of the bottom status banner shown only when a warning/revocation notice is active.
pub const FOOTER_HEIGHT: u32 = 34;
/// Volume step size for `-` / `+` buttons, arrow keys, and A11y increment/decrement.
pub const VOLUME_STEP: u32 = 5;
/// Standard Ethernet MTU displayed for active network adapters.
pub const DEFAULT_ETH_MTU: u32 = 1500;

mod pages;
use pages::Choice;
pub use pages::{Extras, NetworkForm};

pub const TAB_LABELS: [&str; 15] = [
    "Displays",
    "Audio",
    "Keyboard & Pointer",
    "Network",
    "About",
    "Appearance",
    "Dock",
    "Accessibility",
    "Language & Region",
    "Date & Time",
    "Users & Passphrase",
    "Privacy & Permissions",
    "Notifications",
    "Software Update",
    "Storage",
];
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SettingsTab {
    #[default]
    Displays,
    Audio,
    Input,
    Network,
    System,
    Appearance,
    Dock,
    Accessibility,
    Language,
    DateTime,
    Users,
    Privacy,
    Notifications,
    Updates,
    Storage,
}
impl SettingsTab {
    pub const ALL: [Self; 15] = [
        Self::Displays,
        Self::Audio,
        Self::Input,
        Self::Network,
        Self::System,
        Self::Appearance,
        Self::Dock,
        Self::Accessibility,
        Self::Language,
        Self::DateTime,
        Self::Users,
        Self::Privacy,
        Self::Notifications,
        Self::Updates,
        Self::Storage,
    ];
    /// The indices used for launch arguments and hit testing are stable.
    /// Keyboard traversal follows the visible rows instead.
    const SIDEBAR: [Self; Self::ALL.len()] = {
        let mut tabs = Self::ALL;
        let mut i = 0;
        while i < tabs.len() {
            let tab = Self::ALL[i];
            tabs[pages::position(tab) as usize] = tab;
            i += 1;
        }
        tabs
    };
    pub const fn from_index(idx: usize) -> Option<Self> {
        if idx < Self::ALL.len() { Some(Self::ALL[idx]) } else { None }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        let name = name.trim();
        match name.to_ascii_lowercase().as_str() {
            "display" => Some(Self::Displays),
            "sound" => Some(Self::Audio),
            "net" => Some(Self::Network),
            "sys" => Some(Self::System),
            _ => Self::ALL.into_iter().find(|tab| tab.label().eq_ignore_ascii_case(name) || format!("{tab:?}").eq_ignore_ascii_case(name)),
        }
    }
    pub const fn index(self) -> usize {
        self as usize
    }
    pub const fn label(self) -> &'static str {
        TAB_LABELS[self.index()]
    }
    pub const fn next(self) -> Self {
        Self::SIDEBAR[(pages::position(self) as usize + 1) % Self::SIDEBAR.len()]
    }
    pub const fn prev(self) -> Self {
        Self::SIDEBAR[(pages::position(self) as usize + Self::SIDEBAR.len() - 1) % Self::SIDEBAR.len()]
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub available: bool,
    pub adapters: Vec<DeviceItem>,
    pub ipv4: u32,
    pub prefix: u8,
    pub router: u32,
    pub mtu: u32,
    pub rx_dropped: u64,
    pub active_conns: u32,
    pub time_wait_conns: u32,
    pub listeners: u32,
}

impl Default for NetworkSnapshot {
    fn default() -> Self {
        Self {
            available: false,
            adapters: Vec::new(),
            ipv4: 0,
            prefix: 0,
            router: 0,
            mtu: DEFAULT_ETH_MTU,
            rx_dropped: 0,
            active_conns: 0,
            time_wait_conns: 0,
            listeners: 0,
        }
    }
}

impl NetworkSnapshot {
    /// Whether an active IPv4 lease is held.
    #[inline]
    pub const fn link_up(&self) -> bool {
        self.available && self.ipv4 != 0
    }

    /// Honest interface summary showing actual driver name (never guessed link speed).
    pub fn primary_driver(&self) -> Option<&str> {
        self.adapters.first().map(|d| d.driver.as_str())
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
            os_version: alloc::format!("Silica OS ({})", silica_rt::ARCH),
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
    SelectMode(u32, u32, u32),
    SavePreferences,
    SaveNetwork,
    ResetNetwork,
    ChangePassphrase,
    Revoke(u64),
    Dismiss(u64),
    /// Persist and apply live desktop theme (`false` = Light, `true` = Dark).
    SetTheme(bool),
    /// Select active hardware audio output by mixer `output_id`.
    SelectOutput(u32),
    /// Update master mixer volume (`0..=100`) and mute state.
    SetVolume(u32, bool),
    /// Request window minimize from compositor.
    Minimize,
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
    Choice(Choice),
    WindowMinimize,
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
}

/// Result of processing a [`UiEvent`] in [`SettingsApp`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventOutcome {
    pub needs_redraw: bool,
    pub action: Option<SettingsAction>,
}

/// Pure `#![no_std]` Settings application UI state, renderer, and accessibility tree owner.
pub struct SettingsApp {
    pub extra: Extras,
    choices: Vec<(Rect, Choice)>,
    tab: SettingsTab,
    dark_theme: bool,
    confirmed_dark_theme: bool,
    confirmed_volume: (u32, bool),
    confirmed_output_id: Option<u32>,
    focused: bool,
    maximized_or_tiled: bool,
    width: u32,
    height: u32,
    snapshot: SettingsSnapshot,
    status_note: Option<String>,
    focused_control: Option<ControlTarget>,
    hovered_tab: Option<SettingsTab>,
    hovered_header_btn: Option<WindowHeaderButton>,
    pressed_header_btn: Option<WindowHeaderButton>,
    hovered_output_id: Option<u32>,
    pressed_output_id: Option<u32>,
    volume_slider: SliderState,
    scrollbars: [ScrollbarState; 15],
    theme_toggle: ToggleState,
    theme_light_btn: ButtonState,
    theme_dark_btn: ButtonState,
    mute_btn: ButtonState,
    vol_dec_btn: ButtonState,
    vol_inc_btn: ButtonState,
    focus_order: Vec<ControlTarget>,
    header_hits: WindowHeaderHits,
    body_rect: Rect,
    scrollbar_track_rect: Rect,
    theme_row_rect: Rect,
    theme_light_rect: Rect,
    theme_dark_rect: Rect,
    mute_rect: Rect,
    vol_dec_rect: Rect,
    vol_inc_rect: Rect,
    slider_track_rect: Rect,
    audio_output_rects: Vec<(u32, Rect)>,
    a11y: A11yTree,
    a11y_targets: Vec<(u32, ControlTarget)>,
    atlas: GlyphAtlas,
}

impl SettingsApp {
    /// Construct a new Settings UI instance initialized with `dark_theme` and window dimensions.
    pub fn new(dark_theme: bool, width: u32, height: u32) -> Self {
        let mut slider = SliderState::new(0, 100, 0);
        slider.set_enabled(false);
        let mut app = Self {
            extra: Extras::default(),
            choices: Vec::new(),
            tab: SettingsTab::Displays,
            dark_theme,
            confirmed_dark_theme: dark_theme,
            confirmed_volume: (0, false),
            confirmed_output_id: None,
            focused: true,
            maximized_or_tiled: false,
            width: width.max(360),
            height: height.max(300),
            snapshot: SettingsSnapshot::default(),
            status_note: None,
            focused_control: None,
            hovered_tab: None,
            hovered_header_btn: None,
            pressed_header_btn: None,
            hovered_output_id: None,
            pressed_output_id: None,
            volume_slider: slider,
            scrollbars: [ScrollbarState::default(); 15],
            theme_toggle: ToggleState::new(dark_theme),
            theme_light_btn: ButtonState::new(),
            theme_dark_btn: ButtonState::new(),
            mute_btn: ButtonState::new(),
            vol_dec_btn: ButtonState::new(),
            vol_inc_btn: ButtonState::new(),
            focus_order: Vec::new(),
            header_hits: WindowHeaderHits::default(),
            body_rect: Rect::EMPTY,
            scrollbar_track_rect: Rect::EMPTY,
            theme_row_rect: Rect::EMPTY,
            theme_light_rect: Rect::EMPTY,
            theme_dark_rect: Rect::EMPTY,
            mute_rect: Rect::EMPTY,
            vol_dec_rect: Rect::EMPTY,
            vol_inc_rect: Rect::EMPTY,
            slider_track_rect: Rect::EMPTY,
            audio_output_rects: Vec::new(),
            a11y: A11yTree::new(),
            a11y_targets: Vec::new(),
            atlas: GlyphAtlas::new(),
        };
        app.rebuild_default_focus_order();
        app
    }

    /// Current active category.
    #[inline]
    pub const fn active_tab(&self) -> SettingsTab {
        self.tab
    }

    /// Current active tab scrollbar state (for inspection & tests).
    #[inline]
    pub const fn active_scrollbar(&self) -> &ScrollbarState {
        &self.scrollbars[self.tab.index()]
    }

    /// Current volume slider widget state.
    #[inline]
    pub const fn volume_slider(&self) -> &SliderState {
        &self.volume_slider
    }

    /// Switch directly to `tab`, resetting focus if the previous focus belonged to another pane.
    pub fn set_tab(&mut self, tab: SettingsTab) -> bool {
        if self.tab == tab {
            return false;
        }
        self.extra.cancel_entry();
        self.choices.clear();
        self.status_note = None;
        self.tab = tab;
        self.volume_slider.dragging = false;
        self.volume_slider.hovered = false;
        self.pressed_output_id = None;
        self.hovered_output_id = None;
        self.theme_toggle.pressed = false;
        self.theme_toggle.hovered = false;
        self.theme_light_btn.cancel();
        self.theme_dark_btn.cancel();
        self.mute_btn.cancel();
        self.vol_dec_btn.cancel();
        self.vol_inc_btn.cancel();
        if self.focused_control.is_some() {
            self.focused_control = Some(ControlTarget::Tab(tab));
        }
        self.rebuild_default_focus_order();
        true
    }

    /// Active visual theme (`false` = Light, `true` = Dark).
    #[inline]
    pub const fn dark_theme(&self) -> bool {
        self.dark_theme
    }

    /// Currently active Settings category tab.
    #[inline]
    pub const fn tab(&self) -> SettingsTab {
        self.tab
    }

    /// Whether the Settings window currently holds keyboard focus.
    #[inline]
    pub const fn focused(&self) -> bool {
        self.focused
    }

    /// Active semantic [`ThemeKind`].
    #[inline]
    pub const fn theme_kind(&self) -> ThemeKind {
        if self.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz }
    }

    /// Apply a confirmed theme update pushed by the compositor or `sessiond`.
    pub fn set_dark_theme(&mut self, dark: bool) -> bool {
        self.confirmed_dark_theme = dark;
        self.theme_toggle.on = dark;
        if self.dark_theme == dark {
            return false;
        }
        self.dark_theme = dark;
        true
    }

    /// Confirm that `session.Manager::set_theme(dark)` succeeded.
    pub fn confirm_theme(&mut self, dark: bool) {
        self.confirmed_dark_theme = dark;
        self.dark_theme = dark;
        self.theme_toggle.on = dark;
    }

    /// Roll back local theme state when `session.Manager::set_theme` fails or is revoked.
    pub fn rollback_theme(&mut self, note: Option<String>) {
        self.dark_theme = self.confirmed_dark_theme;
        self.theme_toggle.on = self.confirmed_dark_theme;
        self.status_note = note;
    }

    /// Confirm that `audio.Mixer::set_master_volume` succeeded.
    pub fn confirm_volume(&mut self, pct: u32, muted: bool) {
        let clamped = pct.min(100);
        self.confirmed_volume = (clamped, muted);
        self.snapshot.audio.master_volume_pct = clamped;
        self.snapshot.audio.muted = muted;
        self.volume_slider.set_value(clamped);
    }

    /// Roll back local volume/mute state when `audio.Mixer::set_master_volume` fails or is revoked.
    pub fn rollback_volume(&mut self, note: Option<String>) {
        let (pct, muted) = self.confirmed_volume;
        self.snapshot.audio.master_volume_pct = pct;
        self.snapshot.audio.muted = muted;
        self.volume_slider.set_value(pct);
        self.status_note = note;
    }

    /// Confirm that `audio.Mixer::select_output(id)` succeeded.
    pub fn confirm_output(&mut self, id: u32) {
        self.confirmed_output_id = Some(id);
        for out in &mut self.snapshot.audio.outputs {
            out.active = out.id == id;
        }
    }

    /// Roll back active audio output selection when `audio.Mixer::select_output` fails or is revoked.
    pub fn rollback_output(&mut self, note: Option<String>) {
        let active_id = self.confirmed_output_id;
        for out in &mut self.snapshot.audio.outputs {
            out.active = Some(out.id) == active_id;
        }
        self.status_note = note;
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

    /// Update maximized/tiled presentation mode (controls 0 px vs 12 px corners & Restore icon).
    pub fn set_maximized_or_tiled(&mut self, maximized_or_tiled: bool) -> bool {
        if self.maximized_or_tiled == maximized_or_tiled {
            return false;
        }
        self.maximized_or_tiled = maximized_or_tiled;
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
        let ctrl_avail = snap.audio.available && snap.audio.control_available;
        self.confirmed_volume = (snap.audio.master_volume_pct, snap.audio.muted);
        self.confirmed_output_id = snap.audio.outputs.iter().find(|o| o.active).map(|o| o.id);
        self.volume_slider.set_value(snap.audio.master_volume_pct);
        self.volume_slider.set_enabled(ctrl_avail);
        self.snapshot = snap;
        self.rebuild_default_focus_order();
    }

    /// Set or clear a short footer status note (e.g. when a capability grant was revoked).
    pub fn set_status_note(&mut self, note: Option<String>) {
        self.status_note = note;
    }

    /// Read the current footer status note.
    #[inline]
    pub fn status_note(&self) -> Option<&str> {
        self.status_note.as_deref()
    }

    /// Mark theme control availability (e.g. set to `false` if `session.Manager::set_theme` returned `Revoked`).
    pub fn set_theme_control_available(&mut self, available: bool) {
        self.snapshot.theme_control_available = available;
        if !available {
            self.theme_toggle.hovered = false;
            self.theme_toggle.pressed = false;
            self.theme_light_btn = ButtonState::new();
            self.theme_dark_btn = ButtonState::new();
        }
    }

    /// Mark audio control availability (e.g. set to `false` if `audio.Mixer` control calls returned `Revoked`).
    pub fn set_audio_control_available(&mut self, available: bool) {
        self.snapshot.audio.control_available = available;
        let enabled = self.snapshot.audio.available && available;
        self.volume_slider.set_enabled(enabled);
        if !enabled {
            self.mute_btn = ButtonState::new();
            self.vol_dec_btn = ButtonState::new();
            self.vol_inc_btn = ButtonState::new();
            self.hovered_output_id = None;
            self.pressed_output_id = None;
        }
    }

    /// Surface-local geometry of the most recently painted title bar.
    pub fn header_hits(&self) -> &WindowHeaderHits {
        &self.header_hits
    }

    /// Read the most recently published `silica.ui.A11y` tree.
    #[inline]
    pub fn a11y_tree(&self) -> &A11yTree {
        &self.a11y
    }

    /// Desired compositor cursor shape for the current interaction state.
    pub fn desired_cursor(&self) -> Cursor {
        if self.volume_slider.dragging || self.scrollbars[self.tab.index()].dragging {
            return Cursor::Grabbing;
        }
        if self.hovered_header_btn.is_some() || self.hovered_tab.is_some() || self.scrollbars[self.tab.index()].hovered {
            return Cursor::Pointer;
        }
        match self.tab {
            SettingsTab::Displays => {
                if self.snapshot.theme_control_available
                    && (self.theme_toggle.hovered || self.theme_light_btn.hovered || self.theme_dark_btn.hovered)
                {
                    return Cursor::Pointer;
                }
            }
            SettingsTab::Audio => {
                let ctrl = self.snapshot.audio.available && self.snapshot.audio.control_available;
                if ctrl
                    && (self.volume_slider.hovered
                        || self.mute_btn.hovered
                        || self.vol_dec_btn.hovered
                        || self.vol_inc_btn.hovered
                        || self.hovered_output_id.is_some())
                {
                    return Cursor::Pointer;
                }
            }
            _ => {}
        }
        Cursor::Default
    }

    /// Handle one decoded [`UiEvent`] from the compositor event ring.
    pub fn handle_event(&mut self, ev: UiEvent) -> EventOutcome {
        match ev {
            UiEvent::Key { usage, pressed: true, mods, ch, .. } => self.handle_key(usage, mods, ch),
            UiEvent::PointerMove { x, y, .. } => self.handle_pointer_move(x, y),
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => self.handle_pointer_down(x, y),
            UiEvent::PointerButton { button: 1, pressed: false, x, y, .. } => self.handle_pointer_up(x, y),
            UiEvent::PointerWheel { dy, .. } => self.handle_wheel(if self.extra.prefs.natural_scroll { dy.saturating_neg() } else { dy }),
            UiEvent::PointerLeave => self.handle_pointer_leave(),
            UiEvent::Configure { width, height, flags, .. } => {
                let mut dirty = false;
                if width > 0 && height > 0 {
                    dirty |= self.resize(width, height);
                }
                let focused = flags & CONFIGURE_FOCUSED != 0;
                dirty |= self.set_focused(focused);
                if !focused {
                    dirty |= self.clear_hover_states();
                }
                dirty |= self.set_dark_theme(flags & CONFIGURE_DARK != 0);
                dirty |= self.set_maximized_or_tiled(matches!(configure_tile(flags), 2..=4));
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

        if usage == 0x29 && self.extra.expanded.take().is_some() {
            return EventOutcome { needs_redraw: true, action: None };
        }
        if self.extra.field.is_some() && !ctrl {
            return self.edit_field(usage, ch, mods);
        }
        // Ctrl+Tab / Ctrl+Shift+Tab switches categories from anywhere.
        if usage == wkey::TAB && ctrl {
            let next = if shift { self.tab.prev() } else { self.tab.next() };
            self.set_tab(next);
            return EventOutcome { needs_redraw: true, action: None };
        }
        let _ = ch;

        // Tab / Shift+Tab moves keyboard focus across interactive controls.
        if usage == wkey::TAB {
            if shift {
                self.step_focus(-1);
            } else {
                self.step_focus(1);
            }
            return EventOutcome { needs_redraw: true, action: None };
        }

        // Up / Down arrows traverse interactive controls in the current tab.
        if usage == wkey::UP {
            self.step_focus(-1);
            return EventOutcome { needs_redraw: true, action: None };
        }
        if usage == wkey::DOWN {
            self.step_focus(1);
            return EventOutcome { needs_redraw: true, action: None };
        }

        // Home / End / PageUp / PageDown when VolumeSlider is focused adjust the slider cleanly.
        if self.focused_control == Some(ControlTarget::VolumeSlider)
            && matches!(usage, wkey::LEFT | wkey::RIGHT | wkey::HOME | wkey::END | wkey::PAGE_UP | wkey::PAGE_DOWN)
        {
            if !self.snapshot.audio.available || !self.snapshot.audio.control_available {
                self.status_note = Some(String::from("Audio mixer control unavailable"));
                return EventOutcome { needs_redraw: true, action: None };
            }
            let prev = self.volume_slider.value;
            let ev = self.volume_slider.key(usage, VOLUME_STEP);
            let next = match ev {
                SliderEvent::Changed(v) | SliderEvent::Committed(v) => v,
                SliderEvent::None => prev,
            };
            return self.set_volume(next, self.snapshot.audio.muted);
        }

        // Left / Right arrows switch focused tabs or theme mode (NEVER hijack volume when focus is elsewhere).
        if usage == wkey::LEFT || usage == wkey::RIGHT {
            let delta = if usage == wkey::RIGHT { 1i32 } else { -1i32 };
            match self.focused_control {
                Some(ControlTarget::Tab(_)) => {
                    let next = if delta > 0 { self.tab.next() } else { self.tab.prev() };
                    self.set_tab(next);
                    self.focused_control = Some(ControlTarget::Tab(next));
                    return EventOutcome { needs_redraw: true, action: None };
                }
                Some(ControlTarget::ThemeToggle | ControlTarget::ThemeLight | ControlTarget::ThemeDark) => {
                    return self.emit_theme(delta > 0);
                }
                _ => {
                    self.step_focus(delta);
                    return EventOutcome { needs_redraw: true, action: None };
                }
            }
        }

        // PageUp / PageDown scroll active content pane when not on VolumeSlider.
        if usage == wkey::PAGE_UP || usage == wkey::PAGE_DOWN {
            let dy = if usage == wkey::PAGE_UP { 1 } else { -1 };
            let page = self.scrollbars[self.tab.index()].viewport_len.max(48);
            if matches!(self.scrollbars[self.tab.index()].wheel(dy, page), ScrollbarEvent::Scrolled(_)) {
                return EventOutcome { needs_redraw: true, action: None };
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
        if usage == wkey::ENTER
            || usage == wkey::KP_ENTER
            || usage == wkey::SPACE
            || ch == b'\r' as u32
            || ch == b'\n' as u32
            || ch == b' ' as u32
        {
            let target = self.focused_control.or_else(|| self.default_primary_control());
            if let Some(t) = target {
                self.focused_control = Some(t);
                return self.activate_target(t);
            }
        }

        EventOutcome::default()
    }

    fn header_btn_at(&self, x: i32, y: i32) -> Option<WindowHeaderButton> {
        if self.header_hits.minimize.contains(x, y) {
            Some(WindowHeaderButton::Minimize)
        } else if self.header_hits.split.contains(x, y) {
            Some(WindowHeaderButton::Split)
        } else if self.header_hits.expand.contains(x, y) {
            Some(WindowHeaderButton::Expand)
        } else if self.header_hits.close.contains(x, y) {
            Some(WindowHeaderButton::Close)
        } else {
            None
        }
    }

    fn tab_at(&self, x: i32, y: i32) -> Option<SettingsTab> {
        for (idx, tr) in self.header_hits.tabs.iter().enumerate() {
            if tr.contains(x, y) {
                return SettingsTab::from_index(idx);
            }
        }
        None
    }

    fn handle_pointer_down(&mut self, x: i32, y: i32) -> EventOutcome {
        if let Some((_, choice)) = self.choices.iter().find(|(r, _)| r.contains(x, y)).copied() {
            self.focused_control = Some(ControlTarget::Choice(choice));
            return self.choose(choice);
        }
        // 1. Window header chrome buttons (press-capture-release-inside)
        if let Some(btn) = self.header_btn_at(x, y) {
            self.pressed_header_btn = Some(btn);
            self.hovered_header_btn = Some(btn);
            return EventOutcome { needs_redraw: true, action: None };
        }

        // 2. Category tabs (immediate switch on press)
        if let Some(tab) = self.tab_at(x, y) {
            self.focused_control = Some(ControlTarget::Tab(tab));
            let changed = self.set_tab(tab);
            return EventOutcome { needs_redraw: changed, action: None };
        }

        // 3. Vertical content scrollbar
        let sb_idx = self.tab.index();
        if self.scrollbars[sb_idx].is_visible() && self.scrollbar_track_rect.contains(x, y) {
            let _ = self.scrollbars[sb_idx].pointer_down(x, y, self.scrollbar_track_rect);
            return EventOutcome { needs_redraw: true, action: None };
        }

        // 5. Scrollable body controls (must be inside clipped body viewport)
        if !self.body_rect.contains(x, y) {
            return EventOutcome::default();
        }

        match self.tab {
            SettingsTab::Displays => {
                if !self.snapshot.theme_control_available {
                    if self.theme_row_rect.contains(x, y) || self.theme_light_rect.contains(x, y) || self.theme_dark_rect.contains(x, y) {
                        self.status_note = Some(String::from("Session theme control unavailable"));
                        return EventOutcome { needs_redraw: true, action: None };
                    }
                    return EventOutcome::default();
                }
                if self.theme_toggle.pointer_down(x, y, self.theme_row_rect) {
                    self.focused_control = Some(ControlTarget::ThemeToggle);
                    return EventOutcome { needs_redraw: true, action: None };
                }
                if self.theme_light_btn.pointer_down(x, y, self.theme_light_rect) {
                    self.focused_control = Some(ControlTarget::ThemeLight);
                    return EventOutcome { needs_redraw: true, action: None };
                }
                if self.theme_dark_btn.pointer_down(x, y, self.theme_dark_rect) {
                    self.focused_control = Some(ControlTarget::ThemeDark);
                    return EventOutcome { needs_redraw: true, action: None };
                }
            }
            SettingsTab::Audio => {
                let ctrl_avail = self.snapshot.audio.available && self.snapshot.audio.control_available;
                if !self.slider_track_rect.is_empty() && self.slider_track_rect.contains(x, y) {
                    self.focused_control = Some(ControlTarget::VolumeSlider);
                    if !ctrl_avail {
                        self.status_note = Some(String::from("Audio mixer control unavailable"));
                        return EventOutcome { needs_redraw: true, action: None };
                    }
                    if let SliderEvent::Changed(v) = self.volume_slider.pointer_down(x, y, self.slider_track_rect) {
                        return self.set_volume(v, self.snapshot.audio.muted);
                    }
                    return EventOutcome { needs_redraw: true, action: None };
                }
                if !ctrl_avail {
                    let hit_any = self.mute_rect.contains(x, y)
                        || self.vol_dec_rect.contains(x, y)
                        || self.vol_inc_rect.contains(x, y)
                        || self.audio_output_rects.iter().any(|(_, r)| r.contains(x, y));
                    if hit_any {
                        self.status_note = Some(String::from("Audio mixer control unavailable"));
                        return EventOutcome { needs_redraw: true, action: None };
                    }
                    return EventOutcome::default();
                }
                if self.mute_btn.pointer_down(x, y, self.mute_rect) {
                    self.focused_control = Some(ControlTarget::MuteToggle);
                    return EventOutcome { needs_redraw: true, action: None };
                }
                if self.vol_dec_btn.pointer_down(x, y, self.vol_dec_rect) {
                    self.focused_control = Some(ControlTarget::VolumeDec);
                    return EventOutcome { needs_redraw: true, action: None };
                }
                if self.vol_inc_btn.pointer_down(x, y, self.vol_inc_rect) {
                    self.focused_control = Some(ControlTarget::VolumeInc);
                    return EventOutcome { needs_redraw: true, action: None };
                }
                if let Some(&(id, _)) = self.audio_output_rects.iter().find(|(_, r)| r.contains(x, y)) {
                    self.pressed_output_id = Some(id);
                    self.hovered_output_id = Some(id);
                    self.focused_control = Some(ControlTarget::AudioOutput(id));
                    return EventOutcome { needs_redraw: true, action: None };
                }
            }
            _ => {}
        }

        EventOutcome::default()
    }

    fn handle_pointer_move(&mut self, x: i32, y: i32) -> EventOutcome {
        // Active slider drag tracks pointer smoothly even outside slider_track_rect / window.
        if self.volume_slider.dragging {
            let prev_hov = self.volume_slider.hovered;
            match self.volume_slider.pointer_move(x, y, self.slider_track_rect) {
                SliderEvent::Changed(v) => {
                    self.snapshot.audio.master_volume_pct = v;
                    self.status_note = None;
                    return EventOutcome { needs_redraw: true, action: Some(SettingsAction::SetVolume(v, self.snapshot.audio.muted)) };
                }
                SliderEvent::Committed(v) => {
                    self.snapshot.audio.master_volume_pct = v;
                    return EventOutcome { needs_redraw: true, action: Some(SettingsAction::SetVolume(v, self.snapshot.audio.muted)) };
                }
                SliderEvent::None => {
                    return EventOutcome { needs_redraw: prev_hov != self.volume_slider.hovered, action: None };
                }
            }
        }

        // Active scrollbar drag tracks pointer smoothly even outside track_rect.
        let sb_idx = self.tab.index();
        if self.scrollbars[sb_idx].dragging {
            let ev = self.scrollbars[sb_idx].pointer_move(x, y, self.scrollbar_track_rect);
            return EventOutcome { needs_redraw: matches!(ev, ScrollbarEvent::Scrolled(_)), action: None };
        }

        let mut dirty = false;

        let next_hdr = self.header_btn_at(x, y);
        if next_hdr != self.hovered_header_btn {
            self.hovered_header_btn = next_hdr;
            dirty = true;
        }

        let next_tab = self.tab_at(x, y);
        if next_tab != self.hovered_tab {
            self.hovered_tab = next_tab;
            dirty = true;
        }

        if self.scrollbars[sb_idx].is_visible() {
            let prev_sb_hov = self.scrollbars[sb_idx].hovered;
            let _ = self.scrollbars[sb_idx].pointer_move(x, y, self.scrollbar_track_rect);
            if prev_sb_hov != self.scrollbars[sb_idx].hovered {
                dirty = true;
            }
        }

        let in_body = self.body_rect.contains(x, y);
        match self.tab {
            SettingsTab::Displays => {
                if self.snapshot.theme_control_available && in_body {
                    dirty |= self.theme_toggle.pointer_move(x, y, self.theme_row_rect);
                    dirty |= self.theme_light_btn.pointer_move(x, y, self.theme_light_rect);
                    dirty |= self.theme_dark_btn.pointer_move(x, y, self.theme_dark_rect);
                } else {
                    dirty |= self.theme_toggle.pointer_leave();
                    dirty |= self.theme_light_btn.pointer_leave();
                    dirty |= self.theme_dark_btn.pointer_leave();
                }
            }
            SettingsTab::Audio => {
                let ctrl_avail = self.snapshot.audio.available && self.snapshot.audio.control_available;
                if ctrl_avail && in_body {
                    let prev_sl = self.volume_slider.hovered;
                    let _ = self.volume_slider.pointer_move(x, y, self.slider_track_rect);
                    if prev_sl != self.volume_slider.hovered {
                        dirty = true;
                    }
                    dirty |= self.mute_btn.pointer_move(x, y, self.mute_rect);
                    dirty |= self.vol_dec_btn.pointer_move(x, y, self.vol_dec_rect);
                    dirty |= self.vol_inc_btn.pointer_move(x, y, self.vol_inc_rect);
                    let next_out = self.audio_output_rects.iter().find(|(_, r)| r.contains(x, y)).map(|&(id, _)| id);
                    if next_out != self.hovered_output_id {
                        self.hovered_output_id = next_out;
                        dirty = true;
                    }
                } else {
                    if self.volume_slider.hovered {
                        self.volume_slider.pointer_leave();
                        dirty = true;
                    }
                    dirty |= self.mute_btn.pointer_leave();
                    dirty |= self.vol_dec_btn.pointer_leave();
                    dirty |= self.vol_inc_btn.pointer_leave();
                    if self.hovered_output_id.take().is_some() {
                        dirty = true;
                    }
                }
            }
            _ => {}
        }

        EventOutcome { needs_redraw: dirty, action: None }
    }

    fn handle_pointer_up(&mut self, x: i32, y: i32) -> EventOutcome {
        // 1. Volume slider drag commit
        if self.volume_slider.dragging {
            if let SliderEvent::Committed(v) = self.volume_slider.pointer_up(x, y, self.slider_track_rect) {
                self.snapshot.audio.master_volume_pct = v;
                self.status_note = None;
                return EventOutcome { needs_redraw: true, action: Some(SettingsAction::SetVolume(v, self.snapshot.audio.muted)) };
            }
            return EventOutcome { needs_redraw: true, action: None };
        }

        // 2. Scrollbar drag release
        let sb_idx = self.tab.index();
        if self.scrollbars[sb_idx].dragging {
            self.scrollbars[sb_idx].pointer_up(x, y, self.scrollbar_track_rect);
            return EventOutcome { needs_redraw: true, action: None };
        }

        // 3. Header chrome button release-inside activation
        if let Some(pressed) = self.pressed_header_btn.take() {
            let hit = self.header_btn_at(x, y);
            self.hovered_header_btn = hit;
            if hit == Some(pressed) {
                let action = match pressed {
                    WindowHeaderButton::Minimize => SettingsAction::Minimize,
                    WindowHeaderButton::Split => SettingsAction::TileToggle,
                    WindowHeaderButton::Expand => SettingsAction::ExpandToggle,
                    WindowHeaderButton::Close => SettingsAction::Close,
                };
                return EventOutcome { needs_redraw: true, action: Some(action) };
            }
            return EventOutcome { needs_redraw: true, action: None };
        }

        let in_body = self.body_rect.contains(x, y);
        match self.tab {
            SettingsTab::Displays => {
                let tog_pressed = self.theme_toggle.pressed;
                let light_pressed = self.theme_light_btn.pressed;
                let dark_pressed = self.theme_dark_btn.pressed;
                if in_body && self.snapshot.theme_control_available {
                    if self.theme_toggle.pointer_up(x, y, self.theme_row_rect) {
                        return self.emit_theme(self.theme_toggle.on);
                    }
                    if self.theme_light_btn.pointer_up(x, y, self.theme_light_rect) {
                        return self.emit_theme(false);
                    }
                    if self.theme_dark_btn.pointer_up(x, y, self.theme_dark_rect) {
                        return self.emit_theme(true);
                    }
                } else {
                    self.theme_toggle.pressed = false;
                    self.theme_light_btn.cancel();
                    self.theme_dark_btn.cancel();
                }
                if tog_pressed || light_pressed || dark_pressed {
                    return EventOutcome { needs_redraw: true, action: None };
                }
            }
            SettingsTab::Audio => {
                let ctrl_avail = self.snapshot.audio.available && self.snapshot.audio.control_available;
                let any_pressed =
                    self.mute_btn.pressed || self.vol_dec_btn.pressed || self.vol_inc_btn.pressed || self.pressed_output_id.is_some();
                if in_body && ctrl_avail {
                    if self.mute_btn.pointer_up(x, y, self.mute_rect) {
                        return self.set_volume(self.snapshot.audio.master_volume_pct, !self.snapshot.audio.muted);
                    }
                    if self.vol_dec_btn.pointer_up(x, y, self.vol_dec_rect) {
                        return self.adjust_volume(-(VOLUME_STEP as i32));
                    }
                    if self.vol_inc_btn.pointer_up(x, y, self.vol_inc_rect) {
                        return self.adjust_volume(VOLUME_STEP as i32);
                    }
                    if let Some(pid) = self.pressed_output_id.take() {
                        let hit = self.audio_output_rects.iter().find(|(_, r)| r.contains(x, y)).map(|&(id, _)| id);
                        self.hovered_output_id = hit;
                        if hit == Some(pid) {
                            return self.select_output_local(pid);
                        }
                        return EventOutcome { needs_redraw: true, action: None };
                    }
                } else {
                    self.mute_btn.cancel();
                    self.vol_dec_btn.cancel();
                    self.vol_inc_btn.cancel();
                    self.pressed_output_id = None;
                }
                if any_pressed {
                    return EventOutcome { needs_redraw: true, action: None };
                }
            }
            _ => {}
        }

        EventOutcome::default()
    }

    fn handle_wheel(&mut self, dy: i32) -> EventOutcome {
        if dy == 0 {
            return EventOutcome::default();
        }
        // Mouse wheel over the volume slider nudges volume directly.
        if self.tab == SettingsTab::Audio && self.volume_slider.hovered && self.volume_slider.enabled {
            if let SliderEvent::Changed(v) = self.volume_slider.wheel(dy) {
                return self.set_volume(v, self.snapshot.audio.muted);
            }
            return EventOutcome::default();
        }
        let sb = &mut self.scrollbars[self.tab.index()];
        if matches!(sb.wheel(dy, 36), ScrollbarEvent::Scrolled(_)) {
            EventOutcome { needs_redraw: true, action: None }
        } else {
            EventOutcome::default()
        }
    }

    fn handle_pointer_leave(&mut self) -> EventOutcome {
        EventOutcome { needs_redraw: self.clear_hover_states(), action: None }
    }

    fn clear_hover_states(&mut self) -> bool {
        let mut dirty = false;
        if self.hovered_tab.take().is_some() {
            dirty = true;
        }
        if self.hovered_header_btn.take().is_some() {
            dirty = true;
        }
        if self.hovered_output_id.take().is_some() {
            dirty = true;
        }
        if self.volume_slider.hovered {
            self.volume_slider.pointer_leave();
            dirty = true;
        }
        for sb in &mut self.scrollbars {
            if sb.hovered {
                sb.pointer_leave();
                dirty = true;
            }
        }
        dirty |= self.theme_toggle.pointer_leave();
        dirty |= self.theme_light_btn.pointer_leave();
        dirty |= self.theme_dark_btn.pointer_leave();
        dirty |= self.mute_btn.pointer_leave();
        dirty |= self.vol_dec_btn.pointer_leave();
        dirty |= self.vol_inc_btn.pointer_leave();
        dirty
    }

    fn is_target_disabled(&self, target: ControlTarget) -> bool {
        match target {
            ControlTarget::ThemeToggle | ControlTarget::ThemeLight | ControlTarget::ThemeDark => !self.snapshot.theme_control_available,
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
            _ => Some(ControlTarget::Tab(self.tab)),
        }
    }

    fn rebuild_default_focus_order(&mut self) {
        self.focus_order.clear();
        for tab in SettingsTab::SIDEBAR {
            self.focus_order.push(ControlTarget::Tab(tab));
        }
        match self.tab {
            SettingsTab::Displays => {
                if self.snapshot.theme_control_available {
                    self.focus_order.push(ControlTarget::ThemeToggle);
                    self.focus_order.push(ControlTarget::ThemeLight);
                    self.focus_order.push(ControlTarget::ThemeDark);
                }
            }
            SettingsTab::Audio if self.snapshot.audio.available && self.snapshot.audio.control_available => {
                self.focus_order.push(ControlTarget::MuteToggle);
                self.focus_order.push(ControlTarget::VolumeDec);
                self.focus_order.push(ControlTarget::VolumeSlider);
                self.focus_order.push(ControlTarget::VolumeInc);
                for out in &self.snapshot.audio.outputs {
                    self.focus_order.push(ControlTarget::AudioOutput(out.id));
                }
            }
            _ => {}
        }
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
        if !self.snapshot.theme_control_available {
            self.status_note = Some(String::from("Session theme control unavailable"));
            return EventOutcome { needs_redraw: true, action: None };
        }
        self.dark_theme = dark;
        self.theme_toggle.on = dark;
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
        self.volume_slider.set_value(clamped);
        self.status_note = None;
        EventOutcome { needs_redraw: true, action: Some(SettingsAction::SetVolume(clamped, muted)) }
    }

    fn adjust_volume(&mut self, delta: i32) -> EventOutcome {
        let cur = self.snapshot.audio.master_volume_pct.min(100) as i32;
        let next = (cur + delta).clamp(0, 100) as u32;
        self.set_volume(next, self.snapshot.audio.muted)
    }

    fn select_output_local(&mut self, id: u32) -> EventOutcome {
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

    fn activate_target(&mut self, target: ControlTarget) -> EventOutcome {
        match target {
            ControlTarget::Choice(choice) => self.choose(choice),
            ControlTarget::WindowMinimize => EventOutcome { needs_redraw: false, action: Some(SettingsAction::Minimize) },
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
            ControlTarget::AudioOutput(id) => self.select_output_local(id),
        }
    }

    /// Render the complete Settings window into `buf` (`BGRA8888`, `width * height` pixels)
    /// and rebuild the full `silica.ui.A11y` tree and widget hit-target geometry.
    pub fn render(&mut self, buf: &mut [u32]) {
        let w = self.width;
        let h = self.height;
        if buf.len() < (w as usize).saturating_mul(h as usize) {
            return;
        }
        let mut colors =
            glass::palette(&Theme::with_accent(self.theme_kind(), silica_ui::tokens::AccentColor::from_u8(self.extra.prefs.accent)));
        if self.extra.prefs.increase_contrast {
            colors.text_secondary = colors.text_primary;
            colors.text_muted = colors.text_primary;
            colors.divider_hairline = colors.text_primary.with_alpha(75);
            colors.glass_border = colors.text_primary.with_alpha(105);
        }
        let th = &colors;
        let viewport = Rect::new(0, 0, w, h);

        self.choices.clear();
        self.focus_order.clear();
        self.a11y_targets.clear();
        self.header_hits = WindowHeaderHits::default();
        self.body_rect = Rect::EMPTY;
        self.scrollbar_track_rect = Rect::EMPTY;
        self.theme_row_rect = Rect::EMPTY;
        self.theme_light_rect = Rect::EMPTY;
        self.theme_dark_rect = Rect::EMPTY;
        self.mute_rect = Rect::EMPTY;
        self.vol_dec_rect = Rect::EMPTY;
        self.vol_inc_rect = Rect::EMPTY;
        self.slider_track_rect = Rect::EMPTY;
        self.audio_output_rects.clear();
        self.a11y.clear();

        let mut canvas = Canvas::new(buf, w, h, w);

        // Fill rectangular reading surface; outer 16 px corners and border rim are owned by the compositor.
        canvas.fill_rect(viewport, th.surface_primary);

        // Root A11y Window node (`parent = 0`, no siblings -> zero overlap).
        let win_id = self.a11y.push(A11yNode::new(0, Role::Window, "Settings", self.tab.label(), viewport).with_state(if self.focused {
            STATE_FOCUSED
        } else {
            0
        }));

        // Keep a usable detail pane when tiled. Both arrangements publish the
        // same tabs, in the same order, through the window's existing hit map.
        let sidebar = w >= 560;
        let rail_w = if sidebar { (w * 7 / 24).clamp(194, 222) } else { 0 };
        let detail_w = w - rail_w;
        let header_rect = Rect::new(rail_w as i32, 0, detail_w, if sidebar { 48 } else { 38 });
        let opts = WindowHeaderOpts {
            title: self.tab.label(),
            badge: None,
            tabs: &[],
            active_tab: self.tab.index(),
            hovered_tab: self.hovered_tab.map(SettingsTab::index),
            focused: self.focused,
            maximized_or_tiled: self.maximized_or_tiled,
            hovered_btn: self.hovered_header_btn,
            pressed_btn: self.pressed_header_btn,
        };
        let mut hdr_a11y = A11yTree::new();
        let mut hdr_hits =
            glass::header(&mut canvas, &mut self.atlas, th, header_rect, &opts, &mut hdr_a11y, (!sidebar).then_some(SvgIcon::Settings));
        if sidebar {
            self.render_sidebar(&mut canvas, th, Rect::new(0, 0, rail_w, h), &mut hdr_hits, &mut hdr_a11y);
        }
        if !sidebar {
            self.render_compact(&mut canvas, th, w, header_rect.bottom(), &mut hdr_hits, &mut hdr_a11y);
        }
        self.reparent_header_a11y(win_id, &hdr_a11y, hdr_hits.a11y);

        for tab in SettingsTab::SIDEBAR {
            let target = ControlTarget::Tab(tab);
            self.focus_order.push(target);
            if self.focused_control == Some(target) {
                draw_focus_ring(&mut canvas, hdr_hits.tabs[tab.index()], th);
            }
        }
        self.header_hits = hdr_hits;

        // 2. Scrollable content body panel (only reserve a slim status strip when an error/warning banner is active).
        let footer_h = if self.status_note.is_some() { FOOTER_HEIGHT.min(h.saturating_sub(header_rect.h)) } else { 0 };
        let body_y = header_rect.bottom() + if sidebar { 0 } else { 62 };
        let body_h = h.saturating_sub(body_y as u32 + footer_h);
        let body_rect = Rect::new(header_rect.x, body_y, detail_w, body_h);
        self.body_rect = body_rect;
        let body_id = self.a11y.push(A11yNode::new(win_id, Role::Panel, self.tab.label(), "", body_rect));

        if !body_rect.is_empty() {
            let groups = self.groups();
            let extra_h = pages::height(&groups) + pages::intro_height(self.tab);
            let base = Rect::new(body_rect.x, body_rect.y, body_rect.w, body_rect.h.saturating_sub(extra_h));
            let content_h = self.tab_virtual_height(base) + extra_h;
            let sb_idx = self.tab.index();
            self.scrollbars[sb_idx].set_metrics(content_h, body_rect.h);
            let scroll_y = self.scrollbars[sb_idx].offset as i32;
            let sb_visible = self.scrollbars[sb_idx].is_visible();

            let content_w = if sb_visible { body_rect.w.saturating_sub(14) } else { body_rect.w };
            let gutter = content_w.saturating_sub(880) / 2;
            let content_view = Rect::new(body_rect.x + gutter as i32, body_rect.y, content_w - 2 * gutter, body_rect.h);

            {
                let mut body_canvas = canvas.with_clip(content_view);
                self.render_groups(&mut body_canvas, th, content_view, scroll_y, body_id, &groups);
                let scroll_y = scroll_y - extra_h as i32;

                match self.tab {
                    SettingsTab::Displays => self.render_displays_tab(&mut body_canvas, th, content_view, scroll_y, body_id),
                    SettingsTab::Audio => self.render_audio_tab(&mut body_canvas, th, content_view, scroll_y, body_id),
                    SettingsTab::Input => self.render_input_tab(&mut body_canvas, th, content_view, scroll_y, body_id),
                    SettingsTab::Network => self.render_network_tab(&mut body_canvas, th, content_view, scroll_y, body_id),
                    SettingsTab::System => self.render_system_tab(&mut body_canvas, th, content_view, scroll_y, body_id),
                    _ => {}
                }
            }

            if sb_visible {
                let track = Rect::new(body_rect.right() - 12, body_rect.y + 8, 8, body_rect.h.saturating_sub(16));
                self.scrollbar_track_rect = track;
                draw_scrollbar(&mut canvas, track, &self.scrollbars[sb_idx], th);
            }
        }

        // 3. Bottom status & Refresh action bar (strictly disjoint from body).
        if footer_h > 0 {
            let footer_rect = Rect::new(header_rect.x, (h - footer_h) as i32, detail_w, footer_h);
            self.render_footer(&mut canvas, th, footer_rect, win_id);
        }

        // Sync A11y tree focus state with `self.focused_control`.
        if let Some(fc) = self.focused_control
            && let Some(&(nid, _)) = self.a11y_targets.iter().find(|&&(_, t)| t == fc)
        {
            self.a11y.set_focus(Some(nid));
        }
    }

    fn render_sidebar(&mut self, c: &mut Canvas<'_>, th: &Theme, rail: Rect, hits: &mut WindowHeaderHits, tree: &mut A11yTree) {
        let (top, bottom) = if th.kind.is_dark() {
            (Color::rgb(39, 46, 65), Color::rgb(28, 32, 46))
        } else {
            (Color::rgb(230, 239, 252), Color::rgb(227, 229, 245))
        };
        let panel_rect = Rect::new(5, 5, rail.w - 5, rail.h - 10);
        glass::gradient(c, panel_rect, 15., top, bottom);
        stroke_rounded_rect(c, panel_rect, 15., 1., th.divider_hairline);
        draw_text(c, &mut self.atlas, 18, 13, FontFamily::Sans, 18, Weight::SemiBold, th.text_primary, "Settings");

        let panel = tree.push(A11yNode::new(0, Role::Panel, "Settings", "", rail));
        let user = &self.snapshot.system.session_user;
        let mut y = 52;
        if rail.h >= 570
            && let Some(initial) = user.chars().next()
        {
            let avatar = Rect::new(16, y, 38, 38);
            glass::gradient(c, avatar, 19., Color::rgb(87, 150, 246), Color::rgb(95, 75, 193));
            glass::centered(
                c,
                &mut self.atlas,
                avatar,
                18,
                Weight::SemiBold,
                Color::rgb(255, 255, 255),
                &format!("{}", initial.to_ascii_uppercase()),
            );
            draw_text_truncated(c, &mut self.atlas, 64, y + 1, rail.w - 76, FontFamily::Sans, 14, Weight::SemiBold, th.text_primary, user);
            draw_text(c, &mut self.atlas, 64, y + 20, FontFamily::Sans, 12, Weight::Regular, th.text_secondary, "Signed in");
            tree.push(A11yNode::new(panel, Role::Label, "Signed in", user.as_str(), Rect::new(16, y, rail.w - 32, 38)));
            y += 52;
            c.blend_rect(Rect::new(16, y, rail.w - 32, 1), th.divider_hairline);
            y += 13;
        }
        let list = tree.push(A11yNode::new(panel, Role::TabList, "Settings categories", "", Rect::new(0, y, rail.w, rail.h - y as u32)));
        let cols = if rail.h < 490 { 2 } else { 1 };
        let step = ((rail.h as i32 - y - 10) / ((15 + cols - 1) / cols)).min(40);
        let cell_w = (rail.w as i32 - 19) / cols;
        // Hit rectangles retain stable category IDs. The tree follows the visible rows.
        hits.tabs.resize(SettingsTab::ALL.len(), Rect::EMPTY);
        for tab in SettingsTab::SIDEBAR {
            let pos = pages::position(tab);
            let row_y = y + pos / cols * step;
            let r = Rect::new(12 + pos % cols * cell_w, row_y, cell_w as u32 - 1, (step - 2) as u32);
            let selected = self.tab == tab;
            let ink = if selected && self.focused {
                glass::gradient(c, r, 11., Color::rgb(37, 124, 241), Color::rgb(15, 99, 223));
                Color::rgb(255, 255, 255)
            } else {
                if selected || self.hovered_tab == Some(tab) {
                    fill_rounded_rect(c, r, 11., th.divider_hairline);
                }
                th.text_primary
            };
            let cy = r.y + r.h as i32 / 2;
            category_icon(c, tab, Rect::new(r.x + 5, cy - 12, 24, 24));
            let size = if cols == 2 { 11 } else { 13 };
            let text = if cols == 2 { pages::short_label(tab) } else { tab.label() };
            let weight = if selected { Weight::SemiBold } else { Weight::Medium };
            let (_, lh) = measure_text(FontFamily::Sans, size, weight, text);
            draw_text_truncated(c, &mut self.atlas, r.x + 34, cy - lh as i32 / 2, r.w - 36, FontFamily::Sans, size, weight, ink, text);
            tree.push(
                A11yNode::new(list, Role::Tab, tab.label(), if selected { "Selected" } else { "" }, r)
                    .with_state(if selected { STATE_SELECTED } else { 0 })
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
            hits.tabs[tab.index()] = r;
        }
    }

    /// Compute the natural virtual content height for the active tab inside `body`.
    fn tab_virtual_height(&self, body: Rect) -> u32 {
        let pad_v = 24u32;
        let gap = 12u32;
        match self.tab {
            SettingsTab::Displays => {
                let card2_h = 124u32;
                let min_card1_h = 168u32;
                let natural = pad_v + min_card1_h + gap + card2_h;
                natural.max(body.h)
            }
            SettingsTab::Audio => {
                let card1_h = 126u32;
                let rows_h = if !self.snapshot.audio.available || self.snapshot.audio.outputs.is_empty() {
                    44u32
                } else {
                    let n = self.snapshot.audio.outputs.len() as u32;
                    n * 38 + n.saturating_sub(1) * 6 + 6
                };
                let min_card2_h = (44 + rows_h).max(96);
                let natural = pad_v + card1_h + gap + min_card2_h;
                natural.max(body.h)
            }
            SettingsTab::Input => {
                let rows_h = if !self.snapshot.devices_available || self.snapshot.input_devices.is_empty() {
                    40u32
                } else {
                    let n = self.snapshot.input_devices.len() as u32;
                    n * 30 + n.saturating_sub(1) * 4 + 6
                };
                let min_card1_h = (44 + rows_h).max(92);
                let card2_h = 152u32;
                let natural = pad_v + min_card1_h + gap + card2_h;
                natural.max(body.h)
            }
            SettingsTab::Network => {
                let card1_h = 168u32;
                let card2_h = 156u32;
                let natural = pad_v + card1_h + gap + card2_h;
                natural.max(body.h)
            }
            SettingsTab::System => {
                let card1_h = 152u32;
                let card2_h = 164u32;
                let natural = pad_v + card1_h + gap + card2_h;
                natural.max(body.h)
            }
            _ => 0,
        }
    }

    /// Re-parent nodes emitted by `glass::header` under `win_id` and register A11y targets.
    /// Window controls are recognised by the IDs the header drew them with, never by name.
    fn reparent_header_a11y(&mut self, win_id: u32, hdr_tree: &A11yTree, controls: WindowHeaderA11yIds) {
        let mut id_map: Vec<(u32, u32)> = Vec::with_capacity(hdr_tree.nodes().len());
        let mut tab_idx = 0usize;
        for src in hdr_tree.nodes() {
            let mapped_parent = if src.parent == 0 {
                win_id
            } else {
                id_map.iter().find(|&&(old, _)| old == src.parent).map_or(win_id, |&(_, new_id)| new_id)
            };
            let target = match (controls.control(src.id), src.role) {
                (Some(WindowHeaderButton::Minimize), _) => Some(ControlTarget::WindowMinimize),
                (Some(WindowHeaderButton::Split), _) => Some(ControlTarget::WindowSplit),
                (Some(WindowHeaderButton::Expand), _) => Some(ControlTarget::WindowExpand),
                (Some(WindowHeaderButton::Close), _) => Some(ControlTarget::WindowClose),
                (None, Role::Tab) => {
                    let t = SettingsTab::SIDEBAR.get(tab_idx).copied().map(ControlTarget::Tab);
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
        let Some(note_text) = self.status_note.clone() else { return };
        canvas.blend_rect(Rect::new(rect.x + 1, rect.y, rect.w.saturating_sub(2), 1), th.divider_hairline);
        let footer_id = self.a11y.push(A11yNode::new(win_id, Role::Panel, "Status", "", rect));
        let note_rect = Rect::new(rect.x + 16, rect.y + 6, rect.w.saturating_sub(32).max(40), rect.h.saturating_sub(12).max(12));
        let (_, nh) = measure_text(FontFamily::Sans, 12, Weight::Regular, &note_text);
        draw_text_truncated(
            canvas,
            &mut self.atlas,
            note_rect.x,
            note_rect.y + ((note_rect.h as i32 - nh as i32) / 2),
            note_rect.w,
            FontFamily::Sans,
            12,
            Weight::Regular,
            th.status_warn,
            &note_text,
        );
        self.a11y.push(A11yNode::new(footer_id, Role::Label, "Status", note_text, note_rect));
    }

    /// Push a clipped A11y node strictly inside `clip`, skipping completely scrolled-out items.
    fn push_clipped_a11y(&mut self, node: A11yNode, clip: Rect) -> Option<u32> {
        let vis = node.bounds.intersect(clip);
        if vis.is_empty() {
            return None;
        }
        let mut clipped = node;
        clipped.bounds = vis;
        Some(self.a11y.push(clipped))
    }

    /// Tab 1: **Displays** — Scaled dual-display arrangement diagram + live Appearance theme toggle.
    fn render_displays_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, view: Rect, scroll_y: i32, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = view.w.saturating_sub((pad * 2) as u32);
        let card2_h: u32 = 124;
        let avail_for_card1 = self.body_rect.h.saturating_sub(pages::height(&self.groups())).saturating_sub(24 + card2_h + (gap as u32));
        let card1_h: u32 = avail_for_card1.clamp(168, 380);

        // Card 1: Display Arrangement Diagram
        let card1 = Rect::new(view.x + pad, view.y + 12 - scroll_y, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_vis = card1.intersect(view);
        let card1_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Display Arrangement", "", card1), view);

        let hdr_rect = Rect::new(card1.x + 16, card1.y + 10, card1.w.saturating_sub(140).max(80), 20);
        draw_text(
            canvas,
            &mut self.atlas,
            hdr_rect.x,
            hdr_rect.y + 2,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "Display arrangement",
        );

        let count_label = if !self.snapshot.displays_available {
            String::from("Unavailable")
        } else if self.snapshot.displays.len() == 1 {
            String::from("1 output")
        } else {
            format!("{} outputs", self.snapshot.displays.len())
        };
        let (cw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, &count_label);
        let pill_w = (cw + 16).min(112);
        let pill_r = Rect::new(card1.right() - 16 - (pill_w as i32), card1.y + 10, pill_w, 20);
        let (p_fill, p_fg) = if self.snapshot.displays_available && !self.snapshot.displays.is_empty() {
            (th.status_ok_tint, th.status_ok)
        } else {
            (th.surface_primary, th.text_secondary)
        };
        draw_pill(canvas, pill_r, p_fill, None, Some((&mut self.atlas, &count_label, p_fg)));
        if let Some(cid) = card1_id {
            self.push_clipped_a11y(A11yNode::new(cid, Role::Badge, "Display Count", count_label, pill_r), card1_vis);
        }

        // Diagram stage inside Card 1
        let stage_top = card1.y + 38;
        let stage_h = card1.h.saturating_sub(74).max(60);
        let stage = Rect::new(card1.x + 16, stage_top, card1.w.saturating_sub(32), stage_h);

        if self.snapshot.displays.is_empty() {
            let msg = if self.snapshot.displays_available {
                "No active display outputs reported"
            } else {
                "Compositor display snapshot unavailable"
            };
            let (mw, mh) = measure_text(FontFamily::Sans, 12, Weight::Regular, msg);
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                stage.x + ((stage.w as i32 - (mw.min(stage.w.saturating_sub(16)) as i32)) / 2),
                stage.y + ((stage.h as i32 - mh as i32) / 2),
                stage.w.saturating_sub(16),
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                msg,
            );
            if let Some(cid) = card1_id {
                self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Display Status", msg, stage), card1_vis);
            }
        } else {
            let displays = self.snapshot.displays.clone();
            let single = displays.len() == 1;
            let plot = if single { Rect::new(stage.x, stage.y, stage.w, stage.h.saturating_sub(16)) } else { stage };
            let tiles = layout_display_diagram(&displays, plot.inset(if single { 6 } else { 10 }));
            let stage_vis = stage.intersect(card1_vis);
            let diagram_id = card1_id
                .and_then(|cid| self.push_clipped_a11y(A11yNode::new(cid, Role::Panel, "Display Layout Diagram", "", stage), card1_vis));
            for (idx, (disp, tile)) in displays.iter().zip(tiles.iter()).enumerate() {
                if tile.is_empty() {
                    continue;
                }
                let rim = if single {
                    Color::rgb(30, 39, 57)
                } else if disp.primary {
                    th.accent_primary
                } else {
                    th.text_muted
                };
                if single {
                    let center = tile.x + tile.w as i32 / 2;
                    glass::gradient(canvas, Rect::new(center - 12, tile.bottom(), 24, 12), 0., th.text_muted, th.text_secondary);
                    fill_rounded_rect(canvas, Rect::new(center - 26, tile.bottom() + 10, 52, 4), 2., th.text_secondary);
                }
                let mut screen = canvas.with_clip(*tile);
                fill_rounded_rect(&mut screen, *tile, 8., rim);
                glass::silk(&mut screen, tile.inset(3), !single || self.dark_theme);
                let name = if disp.primary { format!("Display {} · Primary", idx + 1) } else { format!("Display {}", idx + 1) };
                let mode = disp.mode_label();
                if !single {
                    let width = tile.w.saturating_sub(10);
                    let title = if width >= 116 { name.clone() } else { format!("{}", idx + 1) };
                    let detail = tile.h >= 62 && width >= 105;
                    let y = tile.y + tile.h as i32 / 2 - if detail { 20 } else { 10 };
                    fill_rounded_rect(
                        &mut screen,
                        Rect::new(tile.x + 4, y - 2, tile.w.saturating_sub(8), if detail { 42 } else { 24 }),
                        8.,
                        Color::rgba(12, 18, 54, 150),
                    );
                    let ink = Color::rgb(255, 255, 255);
                    glass::centered(&mut screen, &mut self.atlas, Rect::new(tile.x + 5, y, width, 20), 12, Weight::SemiBold, ink, &title);
                    if detail {
                        glass::centered(
                            &mut screen,
                            &mut self.atlas,
                            Rect::new(tile.x + 5, y + 20, width, 18),
                            11,
                            Weight::Medium,
                            ink,
                            &mode,
                        );
                    }
                }

                if let Some(did) = diagram_id {
                    self.push_clipped_a11y(
                        A11yNode::new(did, Role::Label, name, mode, *tile).with_state(if disp.primary { STATE_SELECTED } else { 0 }),
                        stage_vis,
                    );
                }
            }
        }

        // Bottom display summary line inside Card 1
        let sum_y = stage.bottom() + 8;
        let sum_h = (card1.bottom() - sum_y - 6).max(12) as u32;
        let sum_rect = Rect::new(card1.x + 16, sum_y, card1.w.saturating_sub(32), sum_h);
        let summary = if let Some(p) = self.snapshot.displays.iter().find(|d| d.primary).or_else(|| self.snapshot.displays.first()) {
            format!("{}  ·  {}  ·  Origin ({}, {})", if p.primary { "Primary" } else { "Display" }, p.mode_label(), p.x, p.y)
        } else {
            String::from("Connect a display to see the available outputs")
        };
        glass::centered(canvas, &mut self.atlas, sum_rect, 12, Weight::Medium, th.text_secondary, &summary);
        if let Some(cid) = card1_id {
            self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Primary Display Summary", summary, sum_rect), card1_vis);
        }

        // Card 2: Appearance (Live Light / Dark toggle + mode buttons)
        let card2 = Rect::new(view.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_vis = card2.intersect(view);
        let card2_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Appearance", "", card2), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "Appearance",
        );
        let theme_enabled = self.snapshot.theme_control_available;
        let row_rect = Rect::new(card2.right() - 158, card2.y + 4, 146, 36);
        self.theme_row_rect = row_rect.intersect(view);
        self.theme_toggle.on = self.dark_theme;
        let toggle_rect = Rect::new(row_rect.right() - 46, row_rect.y + 6, 42, 24);
        let label_rect = Rect::new(row_rect.x, row_rect.y, row_rect.w - 50, row_rect.h);
        let theme_sub = if theme_enabled { "Dark mode" } else { "Control revoked" };
        glass::centered(
            canvas,
            &mut self.atlas,
            label_rect,
            if theme_enabled { 13 } else { 11 },
            Weight::Medium,
            if theme_enabled { th.text_secondary } else { th.status_warn },
            theme_sub,
        );
        if let Some(cid) = card2_id {
            self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Theme Description", theme_sub, label_rect), card2_vis);
        }

        let tog_focused = self.focused_control == Some(ControlTarget::ThemeToggle);
        draw_toggle(canvas, toggle_rect, &self.theme_toggle, theme_enabled, tog_focused, th);
        let mut tog_state = (if self.dark_theme { STATE_CHECKED } else { 0 }) | (if tog_focused { STATE_FOCUSED } else { 0 });
        if !theme_enabled {
            tog_state |= STATE_DISABLED;
        }
        if let Some(cid) = card2_id
            && let Some(tog_nid) = self.push_clipped_a11y(
                A11yNode::new(cid, Role::Toggle, "Dark Theme", if self.dark_theme { "On" } else { "Off" }, toggle_rect)
                    .with_state(tog_state)
                    .with_actions(if theme_enabled { ACTION_ACTIVATE | ACTION_FOCUS } else { 0 }),
                card2_vis,
            )
        {
            self.a11y_targets.push((tog_nid, ControlTarget::ThemeToggle));
        }
        if theme_enabled {
            self.focus_order.push(ControlTarget::ThemeToggle);
        }

        // Two explicit theme mode buttons below toggle row (using the shared action style)
        let btn_y = row_rect.bottom() + 5;
        let btn_h = 62u32;
        let half_w = (card2.w.saturating_sub(44)) / 2;
        let light_rect = Rect::new(card2.x + 16, btn_y, half_w, btn_h);
        let dark_rect = Rect::new(light_rect.right() + 12, btn_y, card2.w.saturating_sub(32 + half_w + 12), btn_h);

        self.theme_light_rect = light_rect.intersect(view);
        self.theme_dark_rect = dark_rect.intersect(view);

        let light_focused = self.focused_control == Some(ControlTarget::ThemeLight);
        let dark_focused = self.focused_control == Some(ControlTarget::ThemeDark);
        for (r, dark, label, state, focused) in [
            (light_rect, false, "Light", &self.theme_light_btn, light_focused),
            (dark_rect, true, "Dark", &self.theme_dark_btn, dark_focused),
        ] {
            let selected = self.dark_theme == dark;
            let ink = if !theme_enabled {
                th.disabled_text
            } else if selected {
                th.accent_primary
            } else {
                th.text_primary
            };
            fill_rounded_rect(canvas, r, 11., if state.pressed || state.hovered || selected { th.accent_tint } else { th.surface_primary });
            if selected {
                stroke_rounded_rect(canvas, r, 11., 1., ink);
            }
            if focused {
                draw_focus_ring(canvas, r, th);
            }
            let compact = r.w < 181;
            let preview = Rect::new(
                r.x + 10,
                r.y + 10,
                if compact {
                    44
                } else if r.w < 220 {
                    52
                } else {
                    72
                },
                42,
            );
            glass::silk(canvas, preview, dark);
            let window = Rect::new(preview.x + 8, preview.y + 7, preview.w - 16, 28);
            let paper = if dark { Color::rgb(26, 31, 44) } else { Color::rgb(254, 254, 255) };
            fill_rounded_rect(canvas, window, 4., paper.with_alpha(240));
            let line = if dark { Color::rgba(216, 228, 255, 52) } else { Color::rgba(42, 61, 90, 52) };
            for dy in [8, 14, 20] {
                fill_rounded_rect(canvas, Rect::new(window.x + 5, window.y + dy, window.w - 10, 2), 1., line);
            }
            let x = preview.right() + if compact { 6 } else { 10 };
            let width = (r.right() - x - 20).max(0) as u32;
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                x,
                r.y + if compact { 21 } else { 11 },
                width,
                FontFamily::Sans,
                14,
                Weight::SemiBold,
                ink,
                label,
            );
            if !compact {
                draw_text_truncated(
                    canvas,
                    &mut self.atlas,
                    x,
                    r.y + 32,
                    width,
                    FontFamily::Sans,
                    12,
                    Weight::Regular,
                    th.text_secondary,
                    if dark { "After sunset" } else { "Daylight" },
                );
            }
            if selected {
                draw_icon(canvas, Icon::Check, Rect::new(r.right() - if compact { 20 } else { 24 }, r.y + 23, 16, 16), ink);
            }
        }

        if let Some(cid) = card2_id {
            for (r, label, selected, focused, target) in [
                (light_rect, "Light appearance", !self.dark_theme, light_focused, ControlTarget::ThemeLight),
                (dark_rect, "Dark appearance", self.dark_theme, dark_focused, ControlTarget::ThemeDark),
            ] {
                let mut st = (if selected { STATE_SELECTED } else { 0 }) | (if focused { STATE_FOCUSED } else { 0 });
                if !theme_enabled {
                    st |= STATE_DISABLED;
                }
                if let Some(nid) = self.push_clipped_a11y(
                    A11yNode::new(cid, Role::Button, label, if selected { "Selected" } else { "" }, r)
                        .with_state(st)
                        .with_actions(if theme_enabled { ACTION_ACTIVATE | ACTION_FOCUS } else { 0 }),
                    card2_vis,
                ) {
                    self.a11y_targets.push((nid, target));
                }
            }
        }
        if theme_enabled {
            self.focus_order.push(ControlTarget::ThemeLight);
            self.focus_order.push(ControlTarget::ThemeDark);
        }
    }

    /// Tab 2: **Audio** — Real draggable `SliderState`, `ButtonState` Mute / `-` / `+`, live mixer telemetry,
    /// and ALL hardware audio outputs inside the scrollable viewport.
    fn render_audio_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, view: Rect, scroll_y: i32, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = view.w.saturating_sub((pad * 2) as u32);
        let card1_h: u32 = 126;

        let audio_avail = self.snapshot.audio.available;
        let ctrl_avail = audio_avail && self.snapshot.audio.control_available;
        let vol = self.snapshot.audio.master_volume_pct.min(100);
        let muted = self.snapshot.audio.muted;
        self.volume_slider.set_value(vol);
        self.volume_slider.set_enabled(ctrl_avail);

        // Card 1: Master Volume & Telemetry
        let card1 = Rect::new(view.x + pad, view.y + 12 - scroll_y, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_vis = card1.intersect(view);
        let card1_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Master Audio", "", card1), view);

        let title_r = Rect::new(card1.x + 16, card1.y + 10, 128, 20);
        draw_text(canvas, &mut self.atlas, title_r.x, title_r.y + 2, FontFamily::Sans, 15, Weight::SemiBold, th.text_primary, "Volume");

        // Mute toggle button (top-right of Card 1) using the shared action style
        let mute_w: u32 = 76;
        let mute_h: u32 = 24;
        let mute_rect = Rect::new(card1.right() - 16 - (mute_w as i32), card1.y + 8, mute_w, mute_h);
        self.mute_rect = mute_rect.intersect(view);
        let mute_focused = self.focused_control == Some(ControlTarget::MuteToggle);
        let mute_style = if muted { ButtonStyle::Danger } else { ButtonStyle::Secondary };
        glass::action(
            canvas,
            &mut self.atlas,
            mute_rect,
            if muted { "Muted" } else { "Mute" },
            None,
            mute_style,
            &self.mute_btn,
            ctrl_avail,
            mute_focused,
            th,
        );
        let mut mute_state = if muted { STATE_CHECKED } else { 0 };
        if mute_focused {
            mute_state |= STATE_FOCUSED;
        }
        if !ctrl_avail {
            mute_state |= STATE_DISABLED;
        }
        if let Some(cid) = card1_id
            && let Some(mute_nid) = self.push_clipped_a11y(
                A11yNode::new(cid, Role::Toggle, "Mute Audio", if muted { "Muted" } else { "Unmuted" }, mute_rect)
                    .with_state(mute_state)
                    .with_actions(if ctrl_avail { ACTION_ACTIVATE | ACTION_FOCUS } else { 0 }),
                card1_vis,
            )
        {
            self.a11y_targets.push((mute_nid, ControlTarget::MuteToggle));
        }
        if ctrl_avail {
            self.focus_order.push(ControlTarget::MuteToggle);
        }

        // Percentage readout to left of Mute button
        let pct_str = if !audio_avail {
            String::from("Unavailable")
        } else if muted {
            format!("{vol}% (Muted)")
        } else {
            format!("{vol}%")
        };
        let (pw, _) = measure_text(FontFamily::Mono, 13, Weight::SemiBold, &pct_str);
        let pct_max_w = (mute_rect.x - 10 - (title_r.right() + 6)).max(24) as u32;
        let pct_x = (mute_rect.x - 10 - (pw.min(pct_max_w) as i32)).max(title_r.right() + 6);
        draw_text_truncated(
            canvas,
            &mut self.atlas,
            pct_x,
            card1.y + 11,
            pct_max_w,
            FontFamily::Mono,
            13,
            Weight::SemiBold,
            if muted || !audio_avail { th.text_secondary } else { th.text_primary },
            &pct_str,
        );

        // Volume `-` [real SliderState] `+` row
        let row_y = card1.y + 44;
        let btn_s: u32 = 28;
        let dec_rect = Rect::new(card1.x + 16, row_y, btn_s, btn_s);
        let inc_rect = Rect::new(card1.right() - 16 - (btn_s as i32), row_y, btn_s, btn_s);
        let slider_rect = Rect::new(dec_rect.right() + 10, row_y, (inc_rect.x - dec_rect.right() - 20).max(64) as u32, btn_s);
        self.vol_dec_rect = dec_rect.intersect(view);
        self.vol_inc_rect = inc_rect.intersect(view);
        self.slider_track_rect = slider_rect;

        let dec_focused = self.focused_control == Some(ControlTarget::VolumeDec);
        glass::action(canvas, &mut self.atlas, dec_rect, "-", None, ButtonStyle::Secondary, &self.vol_dec_btn, ctrl_avail, dec_focused, th);
        if let Some(cid) = card1_id {
            let mut st = if dec_focused { STATE_FOCUSED } else { 0 };
            if !ctrl_avail {
                st |= STATE_DISABLED;
            }
            if let Some(nid) = self.push_clipped_a11y(
                A11yNode::new(cid, Role::Button, "Decrease Volume", "", dec_rect).with_state(st).with_actions(if ctrl_avail {
                    ACTION_ACTIVATE | ACTION_FOCUS
                } else {
                    0
                }),
                card1_vis,
            ) {
                self.a11y_targets.push((nid, ControlTarget::VolumeDec));
            }
        }
        if ctrl_avail {
            self.focus_order.push(ControlTarget::VolumeDec);
        }

        // Real draggable silica-ui Slider
        let slider_focused = self.focused_control == Some(ControlTarget::VolumeSlider);
        glass::volume_slider(canvas, slider_rect, &self.volume_slider, th, ctrl_avail, slider_focused);

        let mut slider_state = if slider_focused { STATE_FOCUSED } else { 0 };
        if !ctrl_avail {
            slider_state |= STATE_DISABLED;
        }
        if let Some(cid) = card1_id
            && let Some(slider_nid) = self.push_clipped_a11y(
                A11yNode::new(cid, Role::Slider, "Master Volume", pct_str, slider_rect)
                    .with_state(slider_state)
                    .with_actions(if ctrl_avail { ACTION_FOCUS | ACTION_INCREMENT | ACTION_DECREMENT | ACTION_ACTIVATE } else { 0 }),
                card1_vis,
            )
        {
            self.a11y_targets.push((slider_nid, ControlTarget::VolumeSlider));
        }
        if ctrl_avail {
            self.focus_order.push(ControlTarget::VolumeSlider);
        }

        let inc_focused = self.focused_control == Some(ControlTarget::VolumeInc);
        glass::action(canvas, &mut self.atlas, inc_rect, "+", None, ButtonStyle::Secondary, &self.vol_inc_btn, ctrl_avail, inc_focused, th);
        if let Some(cid) = card1_id {
            let mut st = if inc_focused { STATE_FOCUSED } else { 0 };
            if !ctrl_avail {
                st |= STATE_DISABLED;
            }
            if let Some(nid) = self.push_clipped_a11y(
                A11yNode::new(cid, Role::Button, "Increase Volume", "", inc_rect).with_state(st).with_actions(if ctrl_avail {
                    ACTION_ACTIVATE | ACTION_FOCUS
                } else {
                    0
                }),
                card1_vis,
            ) {
                self.a11y_targets.push((nid, ControlTarget::VolumeInc));
            }
        }
        if ctrl_avail {
            self.focus_order.push(ControlTarget::VolumeInc);
        }

        // Live mixer telemetry footer inside Card 1
        let tel_y = row_y + (btn_s as i32) + 14;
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
            FontFamily::Sans,
            12,
            Weight::Regular,
            tel_col,
            &tel_text,
        );
        if let Some(cid) = card1_id {
            self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Audio Telemetry", tel_text, tel_rect), card1_vis);
        }

        // Card 2: Hardware Audio Outputs (renders ALL outputs, scrollable!)
        let rows_needed = if !audio_avail || self.snapshot.audio.outputs.is_empty() {
            44u32
        } else {
            let n = self.snapshot.audio.outputs.len() as u32;
            n * 38 + n.saturating_sub(1) * 6 + 6
        };
        let min_card2_h = (44 + rows_needed).max(96);
        let card2_h = min_card2_h;

        let card2 = Rect::new(view.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_vis = card2.intersect(view);
        let card2_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Output Devices", "", card2), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "Sound output",
        );
        let out_count = if audio_avail { format!("{} devices", self.snapshot.audio.outputs.len()) } else { String::from("Unavailable") };
        let (ocw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, &out_count);
        let oc_r = Rect::new(card2.right() - 16 - ((ocw + 16) as i32), card2.y + 10, ocw + 16, 20);
        draw_pill(canvas, oc_r, th.surface_primary, Some(th.divider_hairline), Some((&mut self.atlas, &out_count, th.text_secondary)));

        let list_rect = Rect::new(card2.x + 16, card2.y + 38, card2.w.saturating_sub(32), card2.h.saturating_sub(46).max(20));
        let list_vis = list_rect.intersect(card2_vis);
        if !audio_avail || self.snapshot.audio.outputs.is_empty() {
            let msg =
                if audio_avail { "No hardware audio outputs reported by audiod" } else { "Audio mixer capability unavailable or revoked" };
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                list_rect.x,
                list_rect.y + 10,
                list_rect.w,
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                msg,
            );
            if let Some(cid) = card2_id {
                self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Output Devices Status", msg, list_rect), card2_vis);
            }
        } else {
            let list_id =
                card2_id.and_then(|cid| self.push_clipped_a11y(A11yNode::new(cid, Role::List, "Audio Outputs", "", list_rect), card2_vis));
            let row_h: u32 = 38;
            let row_gap: i32 = 6;
            let outputs: Vec<AudioOutputItem> = self.snapshot.audio.outputs.clone();
            let mut ry = list_rect.y;
            for out in &outputs {
                let rr = Rect::new(list_rect.x, ry, list_rect.w, row_h);
                let target = ControlTarget::AudioOutput(out.id);
                let focused = self.focused_control == Some(target);
                let hovered = ctrl_avail && self.hovered_output_id == Some(out.id);
                let pressed = ctrl_avail && self.pressed_output_id == Some(out.id) && hovered;

                if ry > list_rect.y {
                    canvas.blend_rect(Rect::new(rr.x + 36, rr.y - 3, rr.w.saturating_sub(36), 1), th.divider_hairline);
                }
                if pressed || hovered {
                    fill_rounded_rect(canvas, rr, 10., if pressed { th.accent_tint } else { th.surface_primary });
                }

                draw_icon(
                    canvas,
                    Icon::Volume,
                    Rect::new(rr.x + 10, rr.y + 10, 18, 18),
                    if !ctrl_avail {
                        th.disabled_text
                    } else if out.active {
                        th.accent_primary
                    } else {
                        th.text_secondary
                    },
                );

                let right_reserve = if out.active { 28 } else { 14 };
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
                    if ctrl_avail { th.text_primary } else { th.disabled_text },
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
                    draw_svg_icon(
                        canvas,
                        SvgIcon::Check,
                        Rect::new(rr.right() - 22, rr.y + 9, 20, 20),
                        if ctrl_avail { th.accent_primary } else { th.disabled_text },
                    );
                }
                if focused && ctrl_avail {
                    draw_focus_ring(canvas, rr, th);
                }

                let mut state = if out.active { STATE_SELECTED } else { 0 };
                if focused {
                    state |= STATE_FOCUSED;
                }
                if !ctrl_avail {
                    state |= STATE_DISABLED;
                }
                if let Some(lid) = list_id
                    && let Some(nid) = self.push_clipped_a11y(
                        A11yNode::new(lid, Role::Button, out.name.clone(), if out.active { "Active" } else { "Available" }, rr)
                            .with_state(state)
                            .with_actions(if ctrl_avail { ACTION_ACTIVATE | ACTION_FOCUS } else { 0 }),
                        list_vis,
                    )
                {
                    self.a11y_targets.push((nid, target));
                }
                let hit_r = rr.intersect(view);
                if !hit_r.is_empty() {
                    self.audio_output_rects.push((out.id, hit_r));
                }
                if ctrl_avail {
                    self.focus_order.push(target);
                }
                ry += (row_h as i32) + row_gap;
            }
        }
    }

    /// Tab 3: **Input** — ALL live `Class::Input` & `Class::Usb` devices + keyboard shortcuts reference card.
    fn render_input_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, view: Rect, scroll_y: i32, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = view.w.saturating_sub((pad * 2) as u32);
        let card2_h: u32 = 152;
        let rows_needed = if !self.snapshot.devices_available || self.snapshot.input_devices.is_empty() {
            40u32
        } else {
            let n = self.snapshot.input_devices.len() as u32;
            n * 30 + n.saturating_sub(1) * 4 + 6
        };
        let min_card1_h = (44 + rows_needed).max(92);
        let card1_h = min_card1_h;

        // Card 1: Connected Input & USB Devices
        let card1 = Rect::new(view.x + pad, view.y + 12 - scroll_y, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_vis = card1.intersect(view);
        let card1_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Connected Input Devices", "", card1), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card1.x + 16,
            card1.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "Input & USB devices",
        );
        let badge = if !self.snapshot.devices_available {
            String::from("Unavailable")
        } else {
            format!("{} active", self.snapshot.input_devices.len())
        };
        let (bw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, &badge);
        let pill_r = Rect::new(card1.right() - 16 - ((bw + 16) as i32), card1.y + 10, bw + 16, 20);
        let (p_fill, p_fg) = if self.snapshot.devices_available && !self.snapshot.input_devices.is_empty() {
            (th.status_ok_tint, th.status_ok)
        } else {
            (th.surface_primary, th.text_secondary)
        };
        draw_pill(canvas, pill_r, p_fill, None, Some((&mut self.atlas, &badge, p_fg)));

        let list_rect = Rect::new(card1.x + 16, card1.y + 38, card1.w.saturating_sub(32), card1.h.saturating_sub(46).max(20));
        let list_vis = list_rect.intersect(card1_vis);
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
                list_rect.y + 10,
                list_rect.w,
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                msg,
            );
            if let Some(cid) = card1_id {
                self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Input Devices Status", msg, list_rect), card1_vis);
            }
        } else {
            let list_id = card1_id
                .and_then(|cid| self.push_clipped_a11y(A11yNode::new(cid, Role::List, "Input Devices List", "", list_rect), card1_vis));
            let row_h: u32 = 30;
            let row_gap: i32 = 4;
            let mut ry = list_rect.y;
            let devices = self.snapshot.input_devices.clone();
            for dev in &devices {
                let rr = Rect::new(list_rect.x, ry, list_rect.w, row_h);

                if ry > list_rect.y {
                    canvas.blend_rect(Rect::new(rr.x + 62, rr.y - 2, rr.w.saturating_sub(62), 1), th.divider_hairline);
                }
                let kind_r = Rect::new(rr.x, rr.y + 5, 52, 20);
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

                if let Some(lid) = list_id {
                    self.push_clipped_a11y(
                        A11yNode::new(lid, Role::Row, dev.driver.clone(), format!("{} · {}", dev.kind.badge_label(), id_str), rr),
                        list_vis,
                    );
                }
                ry += (row_h as i32) + row_gap;
            }
        }

        // Card 2: Keyboard Shortcuts Reference
        let card2 = Rect::new(view.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_vis = card2.intersect(view);
        let card2_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Keyboard Shortcuts", "", card2), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "Keyboard shortcuts",
        );

        const SHORTCUTS: [(&str, &str); 4] = [
            ("Super", "Open Command Prism"),
            ("Super + Arrows", "Tile, maximize or restore"),
            ("Super + S", "Show Capability Shield"),
            ("Super + L", "Lock screen"),
        ];
        let mut sy = card2.y + 34;
        let row_h: u32 = 24;
        for (keys, desc) in SHORTCUTS {
            let rr = Rect::new(card2.x + 16, sy, card2.w.saturating_sub(32), row_h);
            let cap_w: u32 = 124.min(rr.w / 2);
            let cap_r = Rect::new(rr.x, rr.y + 1, cap_w, 22);
            fill_rounded_rect(canvas, cap_r, 7.0, th.surface_primary);
            stroke_rounded_rect(canvas, cap_r, 7.0, 1.0, th.divider_hairline);
            let (kw, kh) = measure_text(FontFamily::Mono, 11, Weight::Medium, keys);
            draw_text_truncated(
                canvas,
                &mut self.atlas,
                cap_r.x + ((cap_r.w as i32 - (kw.min(cap_r.w.saturating_sub(8)) as i32)) / 2),
                cap_r.y + ((cap_r.h as i32 - kh as i32) / 2),
                cap_r.w.saturating_sub(8),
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
                cap_r.right() + 12,
                rr.y + ((rr.h as i32 - dh as i32) / 2),
                rr.w.saturating_sub(cap_w + 16),
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                desc,
            );
            if let Some(cid) = card2_id {
                self.push_clipped_a11y(A11yNode::new(cid, Role::Row, keys, desc, rr), card2_vis);
            }
            sy += (row_h as i32) + 4;
        }
    }

    /// Tab 4: **Network** — Live `Class::Network` adapter + `net.Tcp::inspect()` snapshot (honest driver + MTU).
    fn render_network_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, view: Rect, scroll_y: i32, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = view.w.saturating_sub((pad * 2) as u32);
        let card1_h: u32 = 168;
        let card2_h: u32 = 156;

        // Card 1: Interface & Addressing
        let card1 = Rect::new(view.x + pad, view.y + 12 - scroll_y, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_vis = card1.intersect(view);
        let card1_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Network Interface", "", card1), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card1.x + 16,
            card1.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "Network interface",
        );

        let (link_badge, p_fill, p_fg) = if !self.snapshot.network.available {
            (String::from("Unavailable"), th.surface_primary, th.status_warn)
        } else if self.snapshot.network.link_up() {
            match self.snapshot.network.primary_driver() {
                Some(drv) => (format!("Up · {drv}"), th.status_ok_tint, th.status_ok),
                None => (String::from("Link Up"), th.status_ok_tint, th.status_ok),
            }
        } else {
            (String::from("Link Down"), th.surface_primary, th.text_secondary)
        };
        let (lw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, &link_badge);
        let pill_w = (lw + 16).min(card1.w.saturating_sub(150).max(60));
        let pill_r = Rect::new(card1.right() - 16 - (pill_w as i32), card1.y + 10, pill_w, 20);
        draw_pill(canvas, pill_r, p_fill, None, Some((&mut self.atlas, &link_badge, p_fg)));
        if let Some(cid) = card1_id {
            self.push_clipped_a11y(A11yNode::new(cid, Role::Badge, "Link Status", link_badge, pill_r), card1_vis);
        }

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

        let mtu = if self.snapshot.network.mtu > 0 { self.snapshot.network.mtu } else { DEFAULT_ETH_MTU };
        let link_detail = if !self.snapshot.network.available {
            String::from("TCP observe revoked")
        } else if self.snapshot.network.link_up() {
            format!("Link Up · MTU {mtu} B")
        } else {
            format!("Link Down · MTU {mtu} B")
        };

        let rows = [
            ("Adapter", adapter_str.as_str(), FontFamily::Mono),
            ("IPv4 Address", ip_str.as_str(), FontFamily::Mono),
            ("Gateway", gw_str.as_str(), FontFamily::Mono),
            ("Link & MTU", link_detail.as_str(), FontFamily::Sans),
        ];
        let mut ry = card1.y + 38;
        let row_h: u32 = 26;
        for (idx, (k, v, fam)) in rows.iter().enumerate() {
            let rr = Rect::new(card1.x + 16, ry, card1.w.saturating_sub(32), row_h);
            detail_row(canvas, &mut self.atlas, th, rr, idx, (*k, *v), (*fam, th.text_secondary));
            if let Some(cid) = card1_id {
                self.push_clipped_a11y(A11yNode::new(cid, Role::Row, *k, *v, rr), card1_vis);
            }
            ry += (row_h as i32) + 4;
        }

        // Card 2: TCP Stack Counters (`net.Tcp::inspect()`)
        let card2 = Rect::new(view.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_vis = card2.intersect(view);
        let card2_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "TCP Stack Telemetry", "", card2), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "TCP activity",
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
            if let Some(cid) = card2_id {
                self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "TCP Telemetry Status", msg, grid), card2_vis);
            }
        } else {
            let metrics = [
                ("Active connections", format!("{}", self.snapshot.network.active_conns), th.text_primary),
                ("Listeners", format!("{}", self.snapshot.network.listeners), th.text_primary),
                ("TIME_WAIT", format!("{}", self.snapshot.network.time_wait_conns), th.text_secondary),
                (
                    "Dropped packets",
                    format!("{}", self.snapshot.network.rx_dropped),
                    if self.snapshot.network.rx_dropped > 0 { th.status_warn } else { th.status_ok },
                ),
            ];
            for (i, (label, val, val_col)) in metrics.iter().enumerate() {
                let step = grid.h / 4;
                let tr = Rect::new(grid.x, grid.y + i as i32 * step as i32, grid.w, step.saturating_sub(4));
                detail_row(canvas, &mut self.atlas, th, tr, i, (label, val), (FontFamily::Sans, *val_col));
                if let Some(cid) = card2_id {
                    self.push_clipped_a11y(A11yNode::new(cid, Role::Label, *label, val.clone(), tr), card2_vis);
                }
            }
        }
    }

    /// Tab 5: **System** — Live A/B slot status, TPM2 Verified badge, running service count, honest OS summary.
    fn render_system_tab(&mut self, canvas: &mut Canvas<'_>, th: &Theme, view: Rect, scroll_y: i32, body_id: u32) {
        let pad = 16i32;
        let gap = 12i32;
        let card_w = view.w.saturating_sub((pad * 2) as u32);
        let card1_h: u32 = 152;
        let avail_card2_h = view.h.saturating_sub(24 + card1_h + (gap as u32));
        let card2_h: u32 = avail_card2_h.clamp(164, 212);

        // Card 1: A/B System Slots (`silica.system.Slots::status`)
        let card1 = Rect::new(view.x + pad, view.y + 12 - scroll_y, card_w, card1_h);
        draw_card_frame(canvas, card1, th);
        let card1_vis = card1.intersect(view);
        let card1_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "System Slots", "", card1), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card1.x + 16,
            card1.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "System slots",
        );

        let (slot_badge, s_fill, s_fg) = match &self.snapshot.system.slots {
            SlotsState::Installed { trial: true, tries, .. } => (format!("Trial ({tries} left)"), th.surface_primary, th.status_warn),
            SlotsState::Installed { trial: false, .. } => (String::from("Installed"), th.status_ok_tint, th.status_ok),
            SlotsState::Live => (String::from("Live Image"), th.surface_primary, th.text_secondary),
            SlotsState::Unavailable => (String::from("Unavailable"), th.surface_primary, th.status_warn),
        };
        let (sbw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, &slot_badge);
        let sp_r = Rect::new(card1.right() - 16 - ((sbw + 16) as i32), card1.y + 10, sbw + 16, 20);
        draw_pill(canvas, sp_r, s_fill, None, Some((&mut self.atlas, &slot_badge, s_fg)));
        if let Some(cid) = card1_id {
            self.push_clipped_a11y(A11yNode::new(cid, Role::Badge, "Slots Mode", slot_badge, sp_r), card1_vis);
        }

        let slots_area = Rect::new(card1.x + 16, card1.y + 38, card1.w.saturating_sub(32), card1.h.saturating_sub(48).max(32));
        match &self.snapshot.system.slots {
            SlotsState::Installed { running, active, trial, tries, slots } => {
                let tile_w = (slots_area.w.saturating_sub(12)) / 2;
                let tile_h = slots_area.h;
                let slots_clone = slots.clone();
                let (running, active, trial, tries) = (*running, *active, *trial, *tries);
                for idx in 0..2usize {
                    let tx = slots_area.x + (idx as i32) * ((tile_w as i32) + 12);
                    let tr = Rect::new(tx, slots_area.y, tile_w, tile_h);
                    let is_running = (running as usize) == idx;
                    let is_active = (active as usize) == idx;
                    let slot_name = if idx == 0 { "Slot A" } else { "Slot B" };

                    fill_rounded_rect(canvas, tr, 12., if is_running { th.accent_tint } else { th.surface_primary });
                    if is_running {
                        draw_icon(canvas, Icon::Check, Rect::new(tr.right() - 32, tr.y + 12, 18, 18), th.accent_primary);
                    }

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

                    let state_lbl = if is_running && trial {
                        format!("Running · Trial ({tries})")
                    } else if is_running {
                        String::from("Running")
                    } else if is_active {
                        String::from("Next Boot")
                    } else {
                        String::from("Standby")
                    };
                    let state_col = if is_running && trial {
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

                    let detail = match slots_clone.get(idx) {
                        Some(se) if se.system => format!("Epoch {}  ·  {} / {} MiB", se.epoch, se.bytes >> 20, se.size >> 20),
                        Some(se) => format!("Empty slot  ·  {} MiB", se.size >> 20),
                        None => String::from("No slot metadata"),
                    };
                    for (line, part) in detail.split("  ·  ").enumerate() {
                        draw_text_truncated(
                            canvas,
                            &mut self.atlas,
                            tr.x + 12,
                            tr.y + 52 + line as i32 * 18,
                            tr.w.saturating_sub(24),
                            FontFamily::Sans,
                            12,
                            Weight::Regular,
                            th.text_secondary,
                            part,
                        );
                    }

                    if let Some(cid) = card1_id {
                        self.push_clipped_a11y(
                            A11yNode::new(cid, Role::Panel, slot_name, format!("{state_lbl} ({detail})"), tr).with_state(if is_running {
                                STATE_SELECTED
                            } else {
                                0
                            }),
                            card1_vis,
                        );
                    }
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
                if let Some(cid) = card1_id {
                    self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Slots Status", msg, slots_area), card1_vis);
                }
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
                if let Some(cid) = card1_id {
                    self.push_clipped_a11y(A11yNode::new(cid, Role::Label, "Slots Status", msg, slots_area), card1_vis);
                }
            }
        }

        // Card 2: Hardware Trust (TPM2), Running Services, OS Version
        let card2 = Rect::new(view.x + pad, card1.bottom() + gap, card_w, card2_h);
        draw_card_frame(canvas, card2, th);
        let card2_vis = card2.intersect(view);
        let card2_id = self.push_clipped_a11y(A11yNode::new(body_id, Role::Panel, "Platform and Services", "", card2), view);

        draw_text(
            canvas,
            &mut self.atlas,
            card2.x + 16,
            card2.y + 10,
            FontFamily::Sans,
            15,
            Weight::SemiBold,
            th.text_primary,
            "Platform & security",
        );

        let tpm_label = if self.snapshot.system.tpm_verified { "TPM2 Verified" } else { "Unverified" };
        let (tw, _) = measure_text(FontFamily::Sans, 12, Weight::Medium, tpm_label);
        let tpm_r = Rect::new(card2.right() - 16 - ((tw + 16) as i32), card2.y + 10, tw + 16, 20);
        let (t_fill, t_fg) =
            if self.snapshot.system.tpm_verified { (th.status_ok_tint, th.status_ok) } else { (th.surface_primary, th.text_secondary) };
        draw_pill(canvas, tpm_r, t_fill, None, Some((&mut self.atlas, tpm_label, t_fg)));
        if let Some(cid) = card2_id {
            self.push_clipped_a11y(A11yNode::new(cid, Role::Badge, "TPM2 Status", tpm_label, tpm_r), card2_vis);
        }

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
            (_, false) => String::from("Measured Boot not verified"),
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
        let mut sy = card2.y + 38;
        let row_h = (card2.h - 46) / 4 - 4;
        for (idx, (k, v)) in sys_rows.iter().enumerate() {
            let rr = Rect::new(card2.x + 16, sy, card2.w.saturating_sub(32), row_h);
            detail_row(canvas, &mut self.atlas, th, rr, idx, (*k, *v), (FontFamily::Sans, th.text_secondary));
            if let Some(cid) = card2_id {
                self.push_clipped_a11y(A11yNode::new(cid, Role::Row, *k, *v, rr), card2_vis);
            }
            sy += (row_h as i32) + 4;
        }
    }
}

/// Put a short label and a trailing value on a single baseline. Preserve a gap
/// even for a long driver name or a narrow, tiled window.
fn detail_row(
    c: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    r: Rect,
    index: usize,
    (label, value): (&str, &str),
    (family, ink): (FontFamily, Color),
) {
    if index > 0 {
        c.blend_rect(Rect::new(r.x, r.y - 2, r.w, 1), th.divider_hairline);
    }
    let (lw, lh) = atlas.measure_text(FontFamily::Sans, 13, Weight::Medium, label);
    let (vw, vh) = atlas.measure_text(family, 13, Weight::Regular, value);
    let left = lw.min(r.w / 2);
    let right = vw.min(r.w.saturating_sub(left + 10));
    draw_text_truncated(
        c,
        atlas,
        r.x,
        r.y + (r.h as i32 - lh as i32) / 2,
        left,
        FontFamily::Sans,
        13,
        Weight::Medium,
        th.text_primary,
        label,
    );
    draw_text_truncated(
        c,
        atlas,
        r.right() - right as i32,
        r.y + (r.h as i32 - vh as i32) / 2,
        right,
        family,
        13,
        Weight::Regular,
        ink,
        value,
    );
}

fn category_icon(c: &mut Canvas<'_>, tab: SettingsTab, r: Rect) {
    let (top, bottom) = match tab {
        SettingsTab::Displays => (Color::rgb(78, 200, 255), Color::rgb(0, 101, 242)),
        SettingsTab::Audio => (Color::rgb(255, 113, 111), Color::rgb(226, 32, 72)),
        SettingsTab::Input => (Color::rgb(176, 131, 255), Color::rgb(106, 65, 212)),
        SettingsTab::Network => (Color::rgb(40, 213, 195), Color::rgb(0, 146, 159)),
        SettingsTab::Appearance | SettingsTab::Language | SettingsTab::DateTime => (Color::rgb(100, 178, 255), Color::rgb(52, 84, 220)),
        SettingsTab::Notifications | SettingsTab::Privacy => (Color::rgb(255, 114, 101), Color::rgb(229, 47, 81)),
        SettingsTab::Dock | SettingsTab::Updates | SettingsTab::Users => (Color::rgb(153, 115, 253), Color::rgb(97, 64, 206)),
        _ => (Color::rgb(141, 157, 182), Color::rgb(81, 92, 115)),
    };
    glass::gradient(c, r, 6., top, bottom);
    let white = Color::rgb(255, 255, 255);
    stroke_rounded_rect(c, r, 6., 1., white.with_alpha(50));
    match tab {
        SettingsTab::Displays => {
            stroke_rounded_rect(c, Rect::new(r.x + 4, r.y + 5, 16, 12), 2., 1.6, white);
            fill_rounded_rect(c, Rect::new(r.x + 8, r.y + 18, 8, 2), 1., white);
        }
        SettingsTab::Input => {
            stroke_rounded_rect(c, Rect::new(r.x + 3, r.y + 6, 18, 13), 2., 1.4, white);
            for dy in [9, 12] {
                for dx in [6, 9, 12, 15] {
                    c.fill_rect(Rect::new(r.x + dx, r.y + dy, 2, 1), white);
                }
            }
            c.fill_rect(Rect::new(r.x + 8, r.y + 15, 8, 1), white);
        }
        SettingsTab::Network => draw_svg_icon(c, SvgIcon::Network, r.inset(2), white),
        SettingsTab::Audio => draw_svg_icon(c, SvgIcon::Volume, r.inset(2), white),
        _ => draw_svg_icon(c, pages::symbol(tab), r.inset(2), white),
    }
}

fn draw_card_frame(canvas: &mut Canvas<'_>, rect: Rect, th: &Theme) {
    fill_rounded_rect(canvas, Rect::new(rect.x, rect.y + 1, rect.w, rect.h), 16., th.shadow_ambient.with_alpha(15));
    fill_rounded_rect(canvas, rect, 16., th.surface_elevated);
}

/// Draw a `2 px` `focus_ring` keyboard focus outline around `rect`.
fn draw_focus_ring(canvas: &mut Canvas<'_>, rect: Rect, th: &Theme) {
    let ring = rect.inset(-2).intersect(canvas.bounds());
    if !ring.is_empty() {
        stroke_rounded_rect(canvas, ring, 8.0, 2.0, th.focus_ring);
    }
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
                mtu: 1500,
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
                os_version: alloc::format!("Silica OS ({})", silica_rt::ARCH),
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
    fn all_categories_render_cleanly_in_both_themes_with_zero_a11y_overlap() {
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
                assert_eq!(
                    tree.nodes().iter().filter(|n| n.role == Role::Tab).count(),
                    SettingsTab::ALL.len(),
                    "{tab:?} must publish every category"
                );
                assert!(
                    !tree.nodes().iter().any(|n| n.role == Role::Button && n.name == "Refresh"),
                    "{tab:?} must not expose a manual Refresh button (Settings updates via live watches)"
                );
                assert!(tree.nodes().iter().any(|n| n.role == Role::Button && n.name == "Minimize Window"));

                if tab == SettingsTab::Displays {
                    let tog = tree.nodes().iter().find(|n| n.role == Role::Toggle && n.name == "Dark Theme").expect("theme toggle");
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
                if tab == SettingsTab::Network {
                    // Honest adapter + MTU, never guessed "2.5G"
                    assert!(tree.nodes().iter().all(|n| !n.value.contains("2.5G")));
                    assert!(tree.nodes().iter().any(|n| n.name == "Link & MTU" && n.value.contains("MTU 1500")));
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

        // 1. Toggle Dark via A11y Activate -> SetTheme(true)
        let theme_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Toggle && n.name == "Dark Theme").unwrap().id;
        let out = app.perform_a11y(theme_id, A11yAction::Activate).unwrap();
        assert_eq!(out.action, Some(SettingsAction::SetTheme(true)));
        assert!(app.dark_theme());

        // Toggle back via Light button -> SetTheme(false)
        app.render(&mut buf);
        let light_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Button && n.name == "Light appearance").unwrap().id;
        let out = app.perform_a11y(light_id, A11yAction::Activate).unwrap();
        assert_eq!(out.action, Some(SettingsAction::SetTheme(false)));
        assert!(!app.dark_theme());

        // 2. Switch to Audio tab via Ctrl+Tab
        let out = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert!(out.needs_redraw);
        assert_eq!(app.active_tab(), SettingsTab::Audio);
        app.render(&mut buf);

        // 3. Volume +/- clamping (0..=100) via A11y Increment/Decrement & keyboard Left/Right when Slider is focused
        let slider_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Slider).unwrap().id;
        assert_eq!(app.perform_a11y(slider_id, A11yAction::Increment).unwrap().action, Some(SettingsAction::SetVolume(70, false)));
        assert_eq!(app.perform_a11y(slider_id, A11yAction::Decrement).unwrap().action, Some(SettingsAction::SetVolume(65, false)));

        // Clamp upper bound at 100
        for _ in 0..10 {
            let _ = app.handle_event(UiEvent::Key { usage: 0x4F, pressed: true, repeat: false, mods: 0, ch: 0 });
        }
        let upper = app.handle_event(UiEvent::Key { usage: 0x4F, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert_eq!(upper.action, Some(SettingsAction::SetVolume(100, false)));

        // Clamp lower bound at 0
        for _ in 0..25 {
            let _ = app.handle_event(UiEvent::Key { usage: 0x50, pressed: true, repeat: false, mods: 0, ch: 0 });
        }
        let lower = app.handle_event(UiEvent::Key { usage: 0x50, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert_eq!(lower.action, Some(SettingsAction::SetVolume(0, false)));

        // Home/End on focused slider
        assert_eq!(
            app.handle_event(UiEvent::Key { usage: wkey::END, pressed: true, repeat: false, mods: 0, ch: 0 }).action,
            Some(SettingsAction::SetVolume(100, false))
        );
        assert_eq!(
            app.handle_event(UiEvent::Key { usage: wkey::HOME, pressed: true, repeat: false, mods: 0, ch: 0 }).action,
            Some(SettingsAction::SetVolume(0, false))
        );

        // 4. Mute toggle + Left/Right MUST NOT hijack volume when Mute is focused!
        app.render(&mut buf);
        let mute_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Toggle && n.name == "Mute Audio").unwrap().id;
        assert_eq!(app.perform_a11y(mute_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SetVolume(0, true)));
        assert!(app.snapshot().audio.muted);
        let hijack_check = app.handle_event(UiEvent::Key { usage: wkey::RIGHT, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert_eq!(hijack_check.action, None, "Right arrow while Mute is focused must not hijack volume");
        assert_eq!(app.perform_a11y(mute_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SetVolume(0, false)));
        assert!(!app.snapshot().audio.muted);

        // 5. Audio output selection -> SelectOutput(2)
        app.render(&mut buf);
        let out2_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Button && n.name == "virtio-sound").unwrap().id;
        assert_eq!(app.perform_a11y(out2_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SelectOutput(2)));
        assert!(app.snapshot().audio.outputs.iter().find(|o| o.id == 2).unwrap().active);

        // 6. No manual Refresh button — Settings updates live via event watches.
        app.render(&mut buf);
        assert!(
            !app.a11y_tree().nodes().iter().any(|n| n.role == Role::Button && n.name == "Refresh"),
            "Settings must not show a manual Refresh button"
        );
    }

    #[test]
    fn slider_drag_outside_rect_updates_continuously_and_rollback_restores_state() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut app = SettingsApp::new(false, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        app.update_snapshot(rich_snapshot());
        app.set_tab(SettingsTab::Audio);
        app.render(&mut buf);

        let slider_r = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Slider).unwrap().bounds;
        let track_left = slider_r.x + SliderState::TRACK_INSET;
        let track_right = slider_r.right() - SliderState::TRACK_INSET;
        let mid_x = (track_left + track_right) / 2;

        // Press at exact left track edge -> 0%, cursor becomes Grabbing
        let down = app.handle_event(UiEvent::PointerButton { button: 1, pressed: true, x: track_left, y: slider_r.y + 10, mods: 0 });
        assert_eq!(down.action, Some(SettingsAction::SetVolume(0, false)));
        assert_eq!(app.desired_cursor(), Cursor::Grabbing);

        // Drag WAY outside the slider rect vertically & past right edge -> smoothly clamps to 100%
        let drag_far_right = app.handle_event(UiEvent::PointerMove { x: track_right + 200, y: slider_r.y + 250, mods: 0 });
        assert_eq!(drag_far_right.action, Some(SettingsAction::SetVolume(100, false)));
        assert_eq!(app.snapshot().audio.master_volume_pct, 100);

        // PointerLeave preserves active drag capture
        let _ = app.handle_event(UiEvent::PointerLeave);
        assert!(app.volume_slider().dragging);

        // Drag to midpoint outside vertically -> 50%
        let drag_mid = app.handle_event(UiEvent::PointerMove { x: mid_x, y: -40, mods: 0 });
        assert_eq!(drag_mid.action, Some(SettingsAction::SetVolume(50, false)));

        // Release commits 50%
        let up = app.handle_event(UiEvent::PointerButton { button: 1, pressed: false, x: mid_x, y: -40, mods: 0 });
        assert_eq!(up.action, Some(SettingsAction::SetVolume(50, false)));
        assert!(!app.volume_slider().dragging);

        // Simulate IPC failure -> rollback restores confirmed 65%
        app.rollback_volume(Some(String::from("Audio volume update failed")));
        assert_eq!(app.snapshot().audio.master_volume_pct, 65);
        assert_eq!(app.volume_slider().value, 65);
        assert!(!app.snapshot().audio.muted);

        // Simulate output selection failure -> rollback restores output #1
        let out2_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Button && n.name == "virtio-sound").unwrap().id;
        assert_eq!(app.perform_a11y(out2_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SelectOutput(2)));
        assert!(app.snapshot().audio.outputs.iter().find(|o| o.id == 2).unwrap().active);
        app.rollback_output(Some(String::from("Audio output switch failed")));
        assert!(app.snapshot().audio.outputs.iter().find(|o| o.id == 1).unwrap().active);
        assert!(!app.snapshot().audio.outputs.iter().find(|o| o.id == 2).unwrap().active);

        // Simulate theme update failure -> rollback restores Light (false)
        app.set_tab(SettingsTab::Displays);
        app.render(&mut buf);
        let theme_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Toggle && n.name == "Dark Theme").unwrap().id;
        assert_eq!(app.perform_a11y(theme_id, A11yAction::Activate).unwrap().action, Some(SettingsAction::SetTheme(true)));
        assert!(app.dark_theme());
        app.rollback_theme(Some(String::from("Session theme control revoked")));
        assert!(!app.dark_theme());
    }

    #[test]
    fn category_targets_follow_the_sidebar_across_resize() {
        let mut app = SettingsApp::new(false, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        let mut snap = rich_snapshot();
        snap.system.session_user = String::from("long-account-name-for-the-sidebar");
        app.update_snapshot(snap);
        for (w, h, sidebar) in [(560, 300, true), (559, 300, false), (559, 480, false), (560, 342, true), (1024, 720, true)] {
            app.resize(w, h);
            let mut buf = vec![0u32; (w * h) as usize];
            for tab in SettingsTab::ALL {
                app.set_tab(tab);
                app.render(&mut buf);
                verify_full_a11y_tree(&app);
                assert_eq!(app.header_hits.tabs.len(), SettingsTab::ALL.len());
                let mut tabs = app.a11y_tree().nodes().iter().filter(|n| n.role == Role::Tab);
                for (i, category) in SettingsTab::SIDEBAR.into_iter().enumerate() {
                    assert_eq!(app.focus_order[i], ControlTarget::Tab(category));
                    assert_eq!(tabs.next().unwrap().name, category.label());
                }
                let r = app.header_hits.tabs[tab.index()];
                if sidebar {
                    assert!(r.right() <= app.body_rect.x);
                } else {
                    assert!(r.bottom() <= app.body_rect.y);
                }
                assert_eq!(app.tab_at(r.x + 1, r.y + 1), Some(tab));
                let selected = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Tab && n.state_flags & STATE_SELECTED != 0).unwrap();
                assert_eq!(selected.bounds, r);
                assert_eq!(selected.name, tab.label());
            }
        }
    }

    #[test]
    fn narrow_360x300_resize_has_zero_overlap_and_scrolls_all_devices() {
        let (w, h) = (360u32, 300u32);
        let mut buf = vec![0u32; (w * h) as usize];
        let mut snap = rich_snapshot();
        // Add 6 audio outputs & 6 input devices (past old hardcoded 4-row cap!)
        for id in 3..=6 {
            snap.audio.outputs.push(AudioOutputItem {
                id,
                name: format!("USB Audio DAC #{id}"),
                sample_rate_hz: 96_000,
                channels: 2,
                active: false,
            });
            snap.input_devices.push(DeviceItem { id: 0x0020 + id, kind: DeviceKind::Usb, driver: format!("usb-dev-{id}") });
        }

        let mut app = SettingsApp::new(false, w, h);
        app.update_snapshot(snap);

        for tab in SettingsTab::ALL {
            app.set_tab(tab);
            app.render(&mut buf);
            verify_full_a11y_tree(&app);
            if !app.active_scrollbar().is_visible() {
                assert!(tab.index() >= 5);
                continue;
            }

            // Scroll down via wheel and verify zero overlap & clipped A11y at bottom too
            for _ in 0..10 {
                let _ = app.handle_event(UiEvent::PointerWheel { dx: 0, dy: -2, dx_120: 0, dy_120: -240, mods: 0 });
            }
            assert!(app.active_scrollbar().offset > 0, "{tab:?} must scroll down on wheel");
            app.render(&mut buf);
            verify_full_a11y_tree(&app);

            if tab == SettingsTab::Audio {
                assert!(
                    app.a11y_tree().nodes().iter().any(|n| n.name == "USB Audio DAC #6"),
                    "scrolling Audio tab must reveal 6th output device"
                );
            }
            if tab == SettingsTab::Input {
                assert!(app.a11y_tree().nodes().iter().any(|n| n.name == "usb-dev-6"), "scrolling Input tab must reveal 6th input device");
            }
        }
    }

    #[test]
    fn graceful_degradation_when_optional_backends_unavailable_or_revoked() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut app = SettingsApp::new(true, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        for tab in SettingsTab::ALL {
            app.set_tab(tab);
            app.render(&mut buf);
            verify_full_a11y_tree(&app);
        }

        // Disabled audio controls refuse A11y activation cleanly with A11yError::Disabled and NEVER show hover glow.
        app.set_tab(SettingsTab::Audio);
        app.render(&mut buf);
        let slider_r = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Slider).unwrap().bounds;
        let _ = app.handle_event(UiEvent::PointerMove { x: slider_r.x + 20, y: slider_r.y + 10, mods: 0 });
        assert!(!app.volume_slider().hovered, "disabled slider must never show hover");
        assert_eq!(app.desired_cursor(), Cursor::Default);

        let slider_id = app.a11y_tree().nodes().iter().find(|n| n.role == Role::Slider).unwrap().id;
        assert_eq!(app.perform_a11y(slider_id, A11yAction::Increment), Err(A11yError::Disabled));
        let out = app.handle_event(UiEvent::Key { usage: 0x4F, pressed: true, repeat: false, mods: 0, ch: 0 });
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
    fn deterministic_frame_hashes_across_all_categories() {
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
    fn tab_option_parsing_and_keyboard_traversal() {
        assert_eq!(SettingsTab::from_name("displays"), Some(SettingsTab::Displays));
        assert_eq!(SettingsTab::from_name("Audio"), Some(SettingsTab::Audio));
        assert_eq!(SettingsTab::from_name("INPUT"), Some(SettingsTab::Input));
        assert_eq!(SettingsTab::from_name("network"), Some(SettingsTab::Network));
        assert_eq!(SettingsTab::from_name("system"), Some(SettingsTab::System));
        assert_eq!(SettingsTab::from_name("unknown"), None);

        for (w, h) in [(360u32, 300u32), (520, 400), (640, 480), (1024, 720)] {
            let mut buf = vec![0u32; (w * h) as usize];
            let mut app = SettingsApp::new(false, w, h);
            app.update_snapshot(rich_snapshot());

            app.set_tab(SettingsTab::Appearance);
            for expected in SettingsTab::SIDEBAR.into_iter().cycle().skip(1).take(SettingsTab::ALL.len()) {
                let out = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
                assert!(out.needs_redraw);
                assert_eq!(app.active_tab(), expected);
                app.render(&mut buf);
                verify_full_a11y_tree(&app);
            }
            let out = app.handle_event(UiEvent::Key { usage: 0x2B, pressed: true, repeat: false, mods: MOD_CTRL | MOD_SHIFT, ch: 0 });
            assert!(out.needs_redraw);
            assert_eq!(app.active_tab(), SettingsTab::System);
        }
    }
}
