use alloc::{string::String, vec, vec::Vec};
use silica_idl_rt::Array;
use silica_protocols::session::manager::Preferences;
/// Owned mirror of `silica.session.Manager::Preferences` for round-trip updates
/// (preserving all fields the shell itself does not edit).
#[derive(Clone, Debug)]
pub struct OwnedPrefs {
    pub dark_theme: bool,
    pub accent: u8,
    pub wallpaper: String,
    pub dock_pins: Vec<String>,
    pub dock_size: u32,
    pub dock_magnify: bool,
    pub dock_autohide: bool,
    pub scale_pct: u32,
    pub timezone: String,
    pub locale: String,
    pub keyboard_layout: String,
    pub key_repeat_delay_ms: u32,
    pub key_repeat_rate_hz: u32,
    pub pointer_speed: u32,
    pub natural_scroll: bool,
    pub reduce_transparency: bool,
    pub reduce_motion: bool,
    pub increase_contrast: bool,
    pub text_scale_pct: u32,
    pub dnd: bool,
}

impl OwnedPrefs {
    pub fn from_wire(p: &Preferences<'_>) -> Self {
        Self {
            dark_theme: p.dark_theme,
            accent: p.accent,
            wallpaper: String::from(p.wallpaper),
            dock_pins: p.dock_pins.iter().map(String::from).collect(),
            dock_size: p.dock_size,
            dock_magnify: p.dock_magnify,
            dock_autohide: p.dock_autohide,
            scale_pct: p.scale_pct,
            timezone: String::from(p.timezone),
            locale: String::from(p.locale),
            keyboard_layout: String::from(p.keyboard_layout),
            key_repeat_delay_ms: p.key_repeat_delay_ms,
            key_repeat_rate_hz: p.key_repeat_rate_hz,
            pointer_speed: p.pointer_speed,
            natural_scroll: p.natural_scroll,
            reduce_transparency: p.reduce_transparency,
            reduce_motion: p.reduce_motion,
            increase_contrast: p.increase_contrast,
            text_scale_pct: p.text_scale_pct,
            dnd: p.dnd,
        }
    }
}

impl Default for OwnedPrefs {
    fn default() -> Self {
        Self {
            dark_theme: false,
            accent: 0,
            wallpaper: String::new(),
            dock_pins: vec![String::from("files"), String::from("settings"), String::from("terminal"), String::from("browser")],
            dock_size: 48,
            dock_magnify: false,
            dock_autohide: false,
            scale_pct: 100,
            timezone: String::from("UTC"),
            locale: String::from("en-US"),
            keyboard_layout: String::from("us"),
            key_repeat_delay_ms: 400,
            key_repeat_rate_hz: 25,
            pointer_speed: 100,
            natural_scroll: false,
            reduce_transparency: false,
            reduce_motion: false,
            increase_contrast: false,
            text_scale_pct: 100,
            dnd: false,
        }
    }
}

impl OwnedPrefs {
    pub fn with_wire<R>(&self, send: impl FnOnce(Preferences<'_>) -> R) -> R {
        let pin_refs: Vec<&str> = self.dock_pins.iter().map(String::as_str).collect();
        let wire = Preferences {
            dark_theme: self.dark_theme,
            accent: self.accent,
            wallpaper: self.wallpaper.as_str(),
            dock_pins: Array::new(&pin_refs),
            dock_size: self.dock_size,
            dock_magnify: self.dock_magnify,
            dock_autohide: self.dock_autohide,
            scale_pct: self.scale_pct,
            timezone: self.timezone.as_str(),
            locale: self.locale.as_str(),
            keyboard_layout: self.keyboard_layout.as_str(),
            key_repeat_delay_ms: self.key_repeat_delay_ms,
            key_repeat_rate_hz: self.key_repeat_rate_hz,
            pointer_speed: self.pointer_speed,
            natural_scroll: self.natural_scroll,
            reduce_transparency: self.reduce_transparency,
            reduce_motion: self.reduce_motion,
            increase_contrast: self.increase_contrast,
            text_scale_pct: self.text_scale_pct,
            dnd: self.dnd,
        };

        send(wire)
    }
}
