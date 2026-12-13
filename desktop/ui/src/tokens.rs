//! Complete Silica Glass design token system: Light/Dark semantic color palettes,
//! selectable WCAG-AA accent colors, spacing metrics, type ramp, radii, layered
//! elevation shadows, motion curves, and optical material parameters.
//!
//! Both Light and Dark themes bind to the exact same [`Theme`] struct so switching
//! themes or accents requires zero layout recalculation and satisfies WCAG AA contrast
//! requirements (`>= 4.5:1` for text and `>= 3.0:1` for UI controls and accents).

use crate::font::{FontFamily, Weight};
use crate::math::pow_f64;

/// An sRGB color with straight (non-premultiplied) alpha.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    /// Fully opaque sRGB color.
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Straight-alpha sRGB color.
    #[inline]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Return this color with alpha replaced by `a`.
    #[inline]
    pub const fn with_alpha(self, a: u8) -> Self {
        Self { r: self.r, g: self.g, b: self.b, a }
    }

    /// Pack into Silica's native `BGRA8888` little-endian `u32` framebuffer pixel format
    /// (`0xAARRGGBB` as a `u32`, i.e. `[B, G, R, A]` bytes in memory).
    #[inline]
    pub const fn to_bgra_u32(self) -> u32 {
        ((self.a as u32) << 24) | ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Unpack a native `BGRA8888` little-endian `u32` pixel.
    #[inline]
    pub const fn from_bgra_u32(px: u32) -> Self {
        Self { b: (px & 0xFF) as u8, g: ((px >> 8) & 0xFF) as u8, r: ((px >> 16) & 0xFF) as u8, a: ((px >> 24) & 0xFF) as u8 }
    }

    /// WCAG 2.1 relative luminance in `[0.0, 1.0]` (IEC 61966-2-1 sRGB transfer).
    pub fn relative_luminance(self) -> f32 {
        let lin = |c: u8| -> f64 {
            let s = (c as f64) / 255.0;
            if s <= 0.04045 { s / 12.92 } else { pow_f64((s + 0.055) / 1.055, 2.4) }
        };
        let l = 0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.7220e-1 * lin(self.b);
        l as f32
    }

    /// WCAG 2.1 contrast ratio in `[1.0, 21.0]` between `fg` and `bg`.
    ///
    /// If `fg` is semi-transparent, it is composited over `bg` first.
    pub fn contrast_ratio(fg: Color, bg: Color) -> f32 {
        let eff_fg = if fg.a < 255 { Self::composite_over(fg, bg) } else { fg };
        let l1 = eff_fg.relative_luminance();
        let l2 = bg.relative_luminance();
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Porter-Duff source-over composite of straight-alpha `fg` over opaque/translucent `bg`
    /// in true linear sRGB light space.
    pub fn composite_over(fg: Color, bg: Color) -> Color {
        if fg.a == 255 {
            return fg;
        }
        if fg.a == 0 {
            return bg;
        }
        let px = crate::gamma::blend_pixel_linear(bg.to_bgra_u32(), fg, 255);
        let mut out = Color::from_bgra_u32(px);
        let out_a = fg.a as u32 + ((bg.a as u32) * (255 - fg.a as u32) + 127) / 255;
        out.a = out_a.min(255) as u8;
        out
    }
}

/// The two canonical visual appearance modes of Silica OS: Light and Dark.
///
/// Variant names remain wire-compatible until Compositor v5 renames the IDL `Theme` enum;
/// prefer [`ThemeKind::LIGHT`], [`ThemeKind::DARK`], and [`ThemeKind::label`] in UI code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ThemeKind {
    DaylightQuartz,
    DarkPrism,
}

impl ThemeKind {
    /// User-facing Light appearance alias.
    pub const LIGHT: Self = Self::DaylightQuartz;
    /// User-facing Dark appearance alias.
    pub const DARK: Self = Self::DarkPrism;

    /// Toggle between Light and Dark.
    #[inline]
    pub const fn toggled(self) -> Self {
        match self {
            Self::DaylightQuartz => Self::DarkPrism,
            Self::DarkPrism => Self::DaylightQuartz,
        }
    }

    /// Whether this theme is dark.
    #[inline]
    pub const fn is_dark(self) -> bool {
        matches!(self, Self::DarkPrism)
    }

    /// Plain-language user-facing name (`"Light"` or `"Dark"`).
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DaylightQuartz => "Light",
            Self::DarkPrism => "Dark",
        }
    }
}

/// Selectable system accent colors, each calibrated for WCAG AA contrast in both Light and Dark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum AccentColor {
    #[default]
    SilicaTeal = 0,
    Cobalt = 1,
    Indigo = 2,
    Violet = 3,
    Rose = 4,
    Amber = 5,
    Emerald = 6,
    Graphite = 7,
}

impl AccentColor {
    /// All selectable accent colors in display order.
    pub const ALL: [Self; 8] =
        [Self::SilicaTeal, Self::Cobalt, Self::Indigo, Self::Violet, Self::Rose, Self::Amber, Self::Emerald, Self::Graphite];

    /// Decode an accent color from its wire/preference discriminant (falls back to `SilicaTeal`).
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Cobalt,
            2 => Self::Indigo,
            3 => Self::Violet,
            4 => Self::Rose,
            5 => Self::Amber,
            6 => Self::Emerald,
            7 => Self::Graphite,
            _ => Self::SilicaTeal,
        }
    }

    /// Plain-language display name.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SilicaTeal => "Teal",
            Self::Cobalt => "Blue",
            Self::Indigo => "Indigo",
            Self::Violet => "Purple",
            Self::Rose => "Rose",
            Self::Amber => "Amber",
            Self::Emerald => "Green",
            Self::Graphite => "Graphite",
        }
    }
}

/// Derived accent token bundle for a `(ThemeKind, AccentColor)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccentPalette {
    pub primary: Color,
    pub hover: Color,
    pub pressed: Color,
    pub tint: Color,
    pub selection_bg: Color,
    pub focus_ring: Color,
    pub text_on_accent: Color,
    pub scrollbar_active: Color,
}

/// Resolve the WCAG-AA calibrated [`AccentPalette`] for `(kind, accent)`.
pub const fn accent_palette(kind: ThemeKind, accent: AccentColor) -> AccentPalette {
    match (kind, accent) {
        // Light palettes (text_on_accent = pure white, >= 4.5:1; accent vs light surface >= 3.0:1)
        (ThemeKind::DaylightQuartz, AccentColor::SilicaTeal) => AccentPalette {
            primary: Color::rgb(0x2C, 0x72, 0x98),
            hover: Color::rgb(0x22, 0x5E, 0x80),
            pressed: Color::rgb(0x1A, 0x4C, 0x69),
            tint: Color::rgba(44, 114, 152, 31),
            selection_bg: Color::rgba(44, 114, 152, 72),
            focus_ring: Color::rgb(0x1E, 0x62, 0x88),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(34, 94, 128, 224),
        },
        (ThemeKind::DaylightQuartz, AccentColor::Cobalt) => AccentPalette {
            primary: Color::rgb(0x1A, 0x64, 0xB8),
            hover: Color::rgb(0x14, 0x52, 0x99),
            pressed: Color::rgb(0x0F, 0x42, 0x7D),
            tint: Color::rgba(26, 100, 184, 31),
            selection_bg: Color::rgba(26, 100, 184, 68),
            focus_ring: Color::rgb(0x14, 0x52, 0x99),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(20, 82, 153, 224),
        },
        (ThemeKind::DaylightQuartz, AccentColor::Indigo) => AccentPalette {
            primary: Color::rgb(0x44, 0x48, 0xB8),
            hover: Color::rgb(0x37, 0x3B, 0x9C),
            pressed: Color::rgb(0x2B, 0x2E, 0x80),
            tint: Color::rgba(68, 72, 184, 31),
            selection_bg: Color::rgba(68, 72, 184, 68),
            focus_ring: Color::rgb(0x37, 0x3B, 0x9C),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(55, 59, 156, 224),
        },
        (ThemeKind::DaylightQuartz, AccentColor::Violet) => AccentPalette {
            primary: Color::rgb(0x75, 0x3C, 0xA8),
            hover: Color::rgb(0x61, 0x30, 0x8E),
            pressed: Color::rgb(0x4E, 0x24, 0x75),
            tint: Color::rgba(117, 60, 168, 31),
            selection_bg: Color::rgba(117, 60, 168, 68),
            focus_ring: Color::rgb(0x61, 0x30, 0x8E),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(97, 48, 142, 224),
        },
        (ThemeKind::DaylightQuartz, AccentColor::Rose) => AccentPalette {
            primary: Color::rgb(0xB8, 0x2E, 0x58),
            hover: Color::rgb(0x9B, 0x24, 0x49),
            pressed: Color::rgb(0x7E, 0x1C, 0x3A),
            tint: Color::rgba(184, 46, 88, 31),
            selection_bg: Color::rgba(184, 46, 88, 68),
            focus_ring: Color::rgb(0x9B, 0x24, 0x49),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(155, 36, 73, 224),
        },
        (ThemeKind::DaylightQuartz, AccentColor::Amber) => AccentPalette {
            primary: Color::rgb(0x9C, 0x53, 0x08),
            hover: Color::rgb(0x82, 0x44, 0x05),
            pressed: Color::rgb(0x69, 0x36, 0x03),
            tint: Color::rgba(156, 83, 8, 31),
            selection_bg: Color::rgba(156, 83, 8, 68),
            focus_ring: Color::rgb(0x82, 0x44, 0x05),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(130, 68, 5, 224),
        },
        (ThemeKind::DaylightQuartz, AccentColor::Emerald) => AccentPalette {
            primary: Color::rgb(0x18, 0x75, 0x4A),
            hover: Color::rgb(0x12, 0x60, 0x3C),
            pressed: Color::rgb(0x0D, 0x4C, 0x2F),
            tint: Color::rgba(24, 117, 74, 31),
            selection_bg: Color::rgba(24, 117, 74, 68),
            focus_ring: Color::rgb(0x12, 0x60, 0x3C),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(18, 96, 60, 224),
        },
        (ThemeKind::DaylightQuartz, AccentColor::Graphite) => AccentPalette {
            primary: Color::rgb(0x4A, 0x55, 0x62),
            hover: Color::rgb(0x3B, 0x45, 0x50),
            pressed: Color::rgb(0x2E, 0x37, 0x40),
            tint: Color::rgba(74, 85, 98, 31),
            selection_bg: Color::rgba(74, 85, 98, 68),
            focus_ring: Color::rgb(0x3B, 0x45, 0x50),
            text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF),
            scrollbar_active: Color::rgba(59, 69, 80, 224),
        },
        // Dark palettes (text_on_accent = deep abyss ink #0B151D, >= 4.5:1; accent vs dark surface >= 3.0:1)
        (ThemeKind::DarkPrism, AccentColor::SilicaTeal) => AccentPalette {
            primary: Color::rgb(0x5E, 0xC4, 0xE4),
            hover: Color::rgb(0x78, 0xD2, 0xEE),
            pressed: Color::rgb(0x46, 0xAE, 0xCE),
            tint: Color::rgba(94, 196, 228, 41),
            selection_bg: Color::rgba(94, 196, 228, 76),
            focus_ring: Color::rgb(0x72, 0xD0, 0xEE),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(94, 196, 228, 210),
        },
        (ThemeKind::DarkPrism, AccentColor::Cobalt) => AccentPalette {
            primary: Color::rgb(0x6B, 0xB0, 0xF5),
            hover: Color::rgb(0x87, 0xC2, 0xFA),
            pressed: Color::rgb(0x52, 0x9A, 0xE0),
            tint: Color::rgba(107, 176, 245, 41),
            selection_bg: Color::rgba(107, 176, 245, 76),
            focus_ring: Color::rgb(0x82, 0xBE, 0xFA),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(107, 176, 245, 210),
        },
        (ThemeKind::DarkPrism, AccentColor::Indigo) => AccentPalette {
            primary: Color::rgb(0x8E, 0x96, 0xFA),
            hover: Color::rgb(0xA7, 0xAD, 0xFC),
            pressed: Color::rgb(0x75, 0x7E, 0xE8),
            tint: Color::rgba(142, 150, 250, 41),
            selection_bg: Color::rgba(142, 150, 250, 76),
            focus_ring: Color::rgb(0xA0, 0xA7, 0xFC),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(142, 150, 250, 210),
        },
        (ThemeKind::DarkPrism, AccentColor::Violet) => AccentPalette {
            primary: Color::rgb(0xC0, 0x8E, 0xF2),
            hover: Color::rgb(0xD1, 0xA8, 0xF7),
            pressed: Color::rgb(0xAC, 0x74, 0xE4),
            tint: Color::rgba(192, 142, 242, 41),
            selection_bg: Color::rgba(192, 142, 242, 76),
            focus_ring: Color::rgb(0xCC, 0xA1, 0xF6),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(192, 142, 242, 210),
        },
        (ThemeKind::DarkPrism, AccentColor::Rose) => AccentPalette {
            primary: Color::rgb(0xF2, 0x7B, 0x9B),
            hover: Color::rgb(0xF7, 0x96, 0xB0),
            pressed: Color::rgb(0xE4, 0x62, 0x85),
            tint: Color::rgba(242, 123, 155, 41),
            selection_bg: Color::rgba(242, 123, 155, 76),
            focus_ring: Color::rgb(0xF5, 0x8D, 0xA9),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(242, 123, 155, 210),
        },
        (ThemeKind::DarkPrism, AccentColor::Amber) => AccentPalette {
            primary: Color::rgb(0xF0, 0xA8, 0x4C),
            hover: Color::rgb(0xF5, 0xBA, 0x6E),
            pressed: Color::rgb(0xDF, 0x94, 0x36),
            tint: Color::rgba(240, 168, 76, 41),
            selection_bg: Color::rgba(240, 168, 76, 62),
            focus_ring: Color::rgb(0xF4, 0xB5, 0x63),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(240, 168, 76, 210),
        },
        (ThemeKind::DarkPrism, AccentColor::Emerald) => AccentPalette {
            primary: Color::rgb(0x54, 0xD9, 0x9A),
            hover: Color::rgb(0x72, 0xE3, 0xAD),
            pressed: Color::rgb(0x3D, 0xC4, 0x85),
            tint: Color::rgba(84, 217, 154, 41),
            selection_bg: Color::rgba(84, 217, 154, 62),
            focus_ring: Color::rgb(0x6A, 0xE0, 0xA8),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(84, 217, 154, 210),
        },
        (ThemeKind::DarkPrism, AccentColor::Graphite) => AccentPalette {
            primary: Color::rgb(0xA4, 0xB4, 0xC4),
            hover: Color::rgb(0xB8, 0xC6, 0xD4),
            pressed: Color::rgb(0x8F, 0xA0, 0xB2),
            tint: Color::rgba(164, 180, 196, 41),
            selection_bg: Color::rgba(164, 180, 196, 76),
            focus_ring: Color::rgb(0xB2, 0xC1, 0xD0),
            text_on_accent: Color::rgb(0x0B, 0x15, 0x1D),
            scrollbar_active: Color::rgba(164, 180, 196, 210),
        },
    }
}

/// Spacing and layout metrics in logical pixels.
pub struct Metrics;

impl Metrics {
    pub const SPACE_1: u32 = 4;
    pub const SPACE_2: u32 = 8;
    pub const SPACE_3: u32 = 12;
    pub const SPACE_4: u32 = 16;
    pub const SPACE_5: u32 = 20;
    pub const SPACE_6: u32 = 24;
    pub const SPACE_8: u32 = 32;

    /// Minimum standard UI font size (logical pixels).
    pub const MIN_UI_FONT_PX: u16 = 13;

    /// Standard control heights (logical pixels).
    pub const CONTROL_H_SM: u32 = 24;
    pub const CONTROL_H_MD: u32 = 30;
    pub const CONTROL_H_LG: u32 = 36;

    /// Standard structural dimensions (logical pixels).
    pub const SIDEBAR_W: u32 = 220;
    pub const TITLEBAR_H: u32 = 38;
    pub const FOCUS_RING_W: f32 = 2.0;
}

/// Corner radii in logical pixels (concentric Silica Glass hierarchy).
pub struct Radii;

impl Radii {
    /// Buttons, inputs, toggles, list selection pills.
    pub const CONTROL: u32 = 8;
    /// Grouped cards, settings sections, thumbnails.
    pub const CARD: u32 = 12;
    /// Top-level application windows.
    pub const WINDOW: u32 = 16;
    /// Floating panels, popovers, Command Prism, Dock.
    pub const PANEL: u32 = 22;
    /// Full capsule (clamped to `min(w, h) / 2` when drawn).
    pub const CAPSULE: u32 = 9999;
}

/// A typographic token pairing family, size (logical px), weight, and line height (logical px).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeStyle {
    pub family: FontFamily,
    pub size_px: u16,
    pub weight: Weight,
    pub line_height: u32,
}

/// Canonical Silica Glass typographic ramp (logical pixels).
pub struct TypeRamp;

impl TypeRamp {
    /// Fine metadata / badges (11 px).
    pub const CAPTION: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 11, weight: Weight::Regular, line_height: 14 };
    /// Secondary captions & timestamps (12 px).
    pub const FOOTNOTE: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 12, weight: Weight::Regular, line_height: 16 };
    /// Standard UI body & controls (13 px — minimum standard UI size).
    pub const BODY: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 13, weight: Weight::Regular, line_height: 18 };
    /// Emphasized body & button labels (13 px Medium).
    pub const BODY_MEDIUM: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 13, weight: Weight::Medium, line_height: 18 };
    /// Callout / emphasized labels (15 px).
    pub const CALLOUT: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 15, weight: Weight::Regular, line_height: 20 };
    /// Section / card title (17 px SemiBold).
    pub const TITLE_3: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 17, weight: Weight::SemiBold, line_height: 22 };
    /// Sheet / view header (20 px SemiBold).
    pub const TITLE_2: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 20, weight: Weight::SemiBold, line_height: 26 };
    /// Page title (26 px Bold).
    pub const TITLE: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 26, weight: Weight::Bold, line_height: 32 };
    /// Hero / lock-screen display title (34 px Bold).
    pub const LARGE: TypeStyle = TypeStyle { family: FontFamily::Sans, size_px: 34, weight: Weight::Bold, line_height: 40 };
    /// Monospace code / terminal body (13 px Mono).
    pub const MONO: TypeStyle = TypeStyle { family: FontFamily::Mono, size_px: 13, weight: Weight::Regular, line_height: 18 };

    /// Ordered ramp entries with human names (for documentation, Settings preview, and goldens).
    pub const ALL: [(&'static str, TypeStyle); 9] = [
        ("Large Title (34)", Self::LARGE),
        ("Title (26)", Self::TITLE),
        ("Title 2 (20)", Self::TITLE_2),
        ("Title 3 (17)", Self::TITLE_3),
        ("Callout (15)", Self::CALLOUT),
        ("Body (13)", Self::BODY),
        ("Footnote (12)", Self::FOOTNOTE),
        ("Caption (11)", Self::CAPTION),
        ("Mono (13)", Self::MONO),
    ];
}

/// Layered elevation shadow specification (ambient diffuse + tighter directional key shadow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElevationSpec {
    /// Soft wide ambient shadow spread (logical px).
    pub ambient_spread: u32,
    /// Ambient shadow vertical offset (logical px).
    pub ambient_offset_y: i32,
    /// Ambient shadow peak alpha (`0..=255`).
    pub ambient_alpha: u8,
    /// Tighter contact/key shadow spread (logical px).
    pub key_spread: u32,
    /// Key shadow vertical offset (logical px).
    pub key_offset_y: i32,
    /// Key shadow peak alpha (`0..=255`).
    pub key_alpha: u8,
}

/// Semantic elevation levels for cards, windows, popovers, and floating panels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Elevation {
    /// Flat (no shadow).
    Level0,
    /// Raised control / card / tooltip.
    Level1,
    /// Unfocused window / inline popover.
    Level2,
    /// Focused window / Dock / Command Prism / modal sheet.
    Level3,
}

impl Elevation {
    /// Resolve elevation shadow parameters calibrated for Light vs Dark surfaces.
    pub const fn spec(self, dark: bool) -> ElevationSpec {
        match (self, dark) {
            (Self::Level0, _) => {
                ElevationSpec { ambient_spread: 0, ambient_offset_y: 0, ambient_alpha: 0, key_spread: 0, key_offset_y: 0, key_alpha: 0 }
            }
            (Self::Level1, false) => {
                ElevationSpec { ambient_spread: 8, ambient_offset_y: 2, ambient_alpha: 24, key_spread: 3, key_offset_y: 1, key_alpha: 18 }
            }
            (Self::Level1, true) => {
                ElevationSpec { ambient_spread: 8, ambient_offset_y: 2, ambient_alpha: 64, key_spread: 3, key_offset_y: 1, key_alpha: 48 }
            }
            (Self::Level2, false) => {
                ElevationSpec { ambient_spread: 18, ambient_offset_y: 6, ambient_alpha: 38, key_spread: 6, key_offset_y: 2, key_alpha: 24 }
            }
            (Self::Level2, true) => {
                ElevationSpec { ambient_spread: 18, ambient_offset_y: 6, ambient_alpha: 105, key_spread: 6, key_offset_y: 2, key_alpha: 72 }
            }
            (Self::Level3, false) => ElevationSpec {
                ambient_spread: 28,
                ambient_offset_y: 12,
                ambient_alpha: 54,
                key_spread: 10,
                key_offset_y: 4,
                key_alpha: 32,
            },
            (Self::Level3, true) => ElevationSpec {
                ambient_spread: 28,
                ambient_offset_y: 12,
                ambient_alpha: 145,
                key_spread: 10,
                key_offset_y: 4,
                key_alpha: 96,
            },
        }
    }
}

/// Damped harmonic spring parameters (`stiffness`, `damping`, `mass`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpringParams {
    pub stiffness: f32,
    pub damping: f32,
    pub mass: f32,
}

/// 1D spring animation state integrated with fixed-timestep semi-implicit Euler.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SpringState {
    pub value: f32,
    pub velocity: f32,
    pub target: f32,
}

impl SpringState {
    /// Start at rest on `initial`.
    pub const fn at(initial: f32) -> Self {
        Self { value: initial, velocity: 0.0, target: initial }
    }

    /// Advance the spring by `dt_secs` (clamped to `<= 0.05 s` for numerical stability).
    /// Returns `true` when the spring has settled within `epsilon` of `target`.
    pub fn step(&mut self, params: SpringParams, dt_secs: f32, epsilon: f32) -> bool {
        let dt = dt_secs.clamp(0.0, 0.05);
        let mass = params.mass.max(0.01);
        let disp = self.value - self.target;
        let force = -params.stiffness * disp - params.damping * self.velocity;
        let accel = force / mass;
        self.velocity += accel * dt;
        self.value += self.velocity * dt;
        if (self.value - self.target).abs() <= epsilon && self.velocity.abs() <= epsilon * 2.0 {
            self.value = self.target;
            self.velocity = 0.0;
            true
        } else {
            false
        }
    }
}

/// Canonical Silica Glass motion durations and spring curve.
pub struct Motion;

impl Motion {
    /// Immediate transition (used when Reduce Motion is enabled).
    pub const INSTANT_MS: u32 = 0;
    /// Micro-interactions (hover, press, focus ring).
    pub const FAST_MS: u32 = 120;
    /// Standard transitions (popover open, tab switch, sheet).
    pub const NORMAL_MS: u32 = 220;
    /// Spatial transitions (window minimize, Dock autohide).
    pub const SLOW_MS: u32 = 320;
    /// Canonical critically-damped interactive spring (snappy, zero overshoot).
    pub const SPRING: SpringParams = SpringParams { stiffness: 320.0, damping: 34.0, mass: 1.0 };
}

/// Optical glass material roles shared between toolkit views and compositor material service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MaterialKind {
    WindowSidebar,
    Toolbar,
    Panel,
    Popover,
    Dock,
    Hud,
}

/// Physical & optical parameters of a glass material role.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MaterialSpec {
    /// Logical backdrop blur radius (pixels).
    pub blur_radius: u32,
    /// Backdrop saturation multiplier (`1.0` = neutral, `1.25` = vibrant glass).
    pub saturation: f32,
    /// Surface tint opacity (`0..=255`).
    pub tint_alpha: u8,
    /// Edge refraction band width along rounded perimeter (logical pixels).
    pub refraction_band_px: u32,
    /// Inner top specular rim opacity (`0..=255`).
    pub rim_alpha: u8,
    /// Default corner radius (logical pixels).
    pub corner_radius: u32,
    /// Default elevation shadow.
    pub elevation: Elevation,
}

/// Resolve the optical [`MaterialSpec`] for `(kind, theme_kind)`.
pub const fn material_spec(kind: MaterialKind, theme_kind: ThemeKind) -> MaterialSpec {
    let dark = theme_kind.is_dark();
    match kind {
        MaterialKind::WindowSidebar => MaterialSpec {
            blur_radius: 14,
            saturation: 1.18,
            tint_alpha: if dark { 196 } else { 208 },
            refraction_band_px: 2,
            rim_alpha: if dark { 52 } else { 180 },
            corner_radius: Radii::WINDOW,
            elevation: Elevation::Level0,
        },
        MaterialKind::Toolbar => MaterialSpec {
            blur_radius: 12,
            saturation: 1.15,
            tint_alpha: if dark { 192 } else { 204 },
            refraction_band_px: 2,
            rim_alpha: if dark { 64 } else { 210 },
            corner_radius: Radii::WINDOW,
            elevation: Elevation::Level0,
        },
        MaterialKind::Panel => MaterialSpec {
            blur_radius: 16,
            saturation: 1.24,
            tint_alpha: if dark { 182 } else { 196 },
            refraction_band_px: 3,
            rim_alpha: if dark { 76 } else { 228 },
            corner_radius: Radii::PANEL,
            elevation: Elevation::Level3,
        },
        MaterialKind::Popover => MaterialSpec {
            blur_radius: 14,
            saturation: 1.22,
            tint_alpha: if dark { 188 } else { 202 },
            refraction_band_px: 3,
            rim_alpha: if dark { 72 } else { 224 },
            corner_radius: Radii::CARD,
            elevation: Elevation::Level2,
        },
        MaterialKind::Dock => MaterialSpec {
            blur_radius: 18,
            saturation: 1.28,
            tint_alpha: if dark { 168 } else { 184 },
            refraction_band_px: 4,
            rim_alpha: if dark { 88 } else { 236 },
            corner_radius: Radii::PANEL,
            elevation: Elevation::Level3,
        },
        MaterialKind::Hud => MaterialSpec {
            blur_radius: 16,
            saturation: 1.20,
            tint_alpha: if dark { 176 } else { 192 },
            refraction_band_px: 3,
            rim_alpha: if dark { 80 } else { 230 },
            corner_radius: Radii::PANEL,
            elevation: Elevation::Level3,
        },
    }
}

/// Complete semantic design token palette for Silica OS chrome and apps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub kind: ThemeKind,
    /// Wallpaper base gradient top.
    pub canvas_bg_top: Color,
    /// Wallpaper caustic mid-tone.
    pub canvas_bg_mid: Color,
    /// Subtle aurora / quartz highlight.
    pub canvas_bg_accent: Color,
    /// Optical glass fill for Dock, Command Prism, Popovers, Window headers.
    pub glass_fill: Color,
    /// 1 px luminous top specular prism edge.
    pub glass_rim_top: Color,
    /// 1 px outer window/dock hairline border.
    pub glass_border: Color,
    /// High-contrast opaque reading pane (Files list, Settings content).
    pub surface_primary: Color,
    /// Cards, Display diagrams, inactive pills.
    pub surface_elevated: Color,
    /// High-contrast ink terminal reading pane (dark in both themes).
    pub surface_terminal: Color,
    /// 1 px row dividers and dock vertical separator.
    pub divider_hairline: Color,
    /// Headings, active tabs, filenames, clock.
    pub text_primary: Color,
    /// Inactive tabs, dates, sizes, subtitles.
    pub text_secondary: Color,
    /// Table column headers, keycap hints.
    pub text_muted: Color,
    /// Active tab underline, focused window/display border, dock indicator, focus ring.
    pub accent_primary: Color,
    /// High-contrast foreground text/icon rendered over `accent_primary` / `accent_hover` / `accent_pressed`.
    pub text_on_accent: Color,
    /// Hovered accent fill for primary controls.
    pub accent_hover: Color,
    /// Pressed/active accent fill for primary controls.
    pub accent_pressed: Color,
    /// Selected display fill, Command Prism active row wash.
    pub accent_tint: Color,
    /// Text selection background highlight inside inputs and documents.
    pub selection_bg: Color,
    /// High-contrast keyboard focus ring outline.
    pub focus_ring: Color,
    /// Disabled control label and icon color.
    pub disabled_text: Color,
    /// Disabled control background surface.
    pub disabled_fill: Color,
    /// Unfilled slider track rail.
    pub slider_track: Color,
    /// Scrollbar thumb idle fill.
    pub scrollbar_thumb: Color,
    /// Scrollbar thumb hovered fill.
    pub scrollbar_thumb_hover: Color,
    /// Scrollbar thumb actively dragged fill.
    pub scrollbar_thumb_active: Color,
    /// Positive / active / verified status.
    pub status_ok: Color,
    /// Status pill translucent background.
    pub status_ok_tint: Color,
    /// Warning / degraded status.
    pub status_warn: Color,
    /// Destructive action / error status.
    pub status_danger: Color,
    /// Soft elevation shadow tint.
    pub shadow_ambient: Color,
}

impl Theme {
    /// Construct a [`Theme`] for `kind` with the selected WCAG-AA [`AccentColor`].
    pub const fn with_accent(kind: ThemeKind, accent: AccentColor) -> Self {
        let mut base = match kind {
            ThemeKind::DaylightQuartz => DAYLIGHT_QUARTZ,
            ThemeKind::DarkPrism => DARK_PRISM,
        };
        let p = accent_palette(kind, accent);
        base.accent_primary = p.primary;
        base.accent_hover = p.hover;
        base.accent_pressed = p.pressed;
        base.accent_tint = p.tint;
        base.selection_bg = p.selection_bg;
        base.focus_ring = p.focus_ring;
        base.text_on_accent = p.text_on_accent;
        base.scrollbar_thumb_active = p.scrollbar_active;
        base
    }
}

/// **Light** theme — warm architectural ceramic & translucent quartz.
///
/// Every text and status token meets WCAG AA (`>= 4.5:1`) against `surface_primary`,
/// `surface_elevated`, and blended `glass_fill` over `canvas_bg_mid`.
pub const DAYLIGHT_QUARTZ: Theme = Theme {
    kind: ThemeKind::DaylightQuartz,
    canvas_bg_top: Color::rgb(0xEB, 0xE7, 0xE0),
    canvas_bg_mid: Color::rgb(0xE3, 0xDF, 0xD6),
    canvas_bg_accent: Color::rgb(0xF4, 0xF1, 0xEB),
    glass_fill: Color::rgba(250, 249, 246, 199),    // 0.78
    glass_rim_top: Color::rgba(255, 255, 255, 230), // 0.90
    glass_border: Color::rgba(28, 32, 36, 31),      // 0.12
    surface_primary: Color::rgb(0xFC, 0xFB, 0xF9),
    surface_elevated: Color::rgb(0xF4, 0xF2, 0xEE),
    surface_terminal: Color::rgb(0x1E, 0x20, 0x22),
    divider_hairline: Color::rgba(28, 32, 36, 23), // 0.09
    text_primary: Color::rgb(0x17, 0x1A, 0x1D),
    text_secondary: Color::rgb(0x55, 0x5C, 0x64),
    text_muted: Color::rgb(0x63, 0x6B, 0x74), // WCAG AA >= 4.5:1 on surface_elevated & glass
    accent_primary: Color::rgb(0x2C, 0x72, 0x98),
    text_on_accent: Color::rgb(0xFF, 0xFF, 0xFF), // WCAG AA >= 5.1:1 on accent_primary/hover/pressed
    accent_hover: Color::rgb(0x22, 0x5E, 0x80),
    accent_pressed: Color::rgb(0x1A, 0x4C, 0x69),
    accent_tint: Color::rgba(44, 114, 152, 31),  // 0.12
    selection_bg: Color::rgba(44, 114, 152, 72), // 0.28; text_primary >= 9:1 over composite
    focus_ring: Color::rgb(0x1E, 0x62, 0x88),
    disabled_text: Color::rgb(0x63, 0x6A, 0x73), // WCAG AA >= 4.5:1 on disabled_fill
    disabled_fill: Color::rgb(0xEE, 0xEC, 0xE7),
    slider_track: Color::rgba(28, 32, 36, 52),
    scrollbar_thumb: Color::rgba(28, 32, 36, 84),
    scrollbar_thumb_hover: Color::rgba(28, 32, 36, 134),
    scrollbar_thumb_active: Color::rgba(34, 94, 128, 224),
    status_ok: Color::rgb(0x1C, 0x78, 0x4D),      // WCAG AA >= 4.5:1 on surface_primary & ok_tint
    status_ok_tint: Color::rgba(28, 120, 77, 33), // 0.13
    status_warn: Color::rgb(0x9E, 0x58, 0x10),    // WCAG AA >= 4.5:1 on surface_primary
    status_danger: Color::rgb(0xC4, 0x3D, 0x3D),
    shadow_ambient: Color::rgba(20, 24, 28, 36), // 0.14
};

/// **Dark** theme — deep abyssal slate & crystalline glass.
pub const DARK_PRISM: Theme = Theme {
    kind: ThemeKind::DarkPrism,
    canvas_bg_top: Color::rgb(0x0B, 0x17, 0x22),
    canvas_bg_mid: Color::rgb(0x12, 0x2D, 0x3C),
    canvas_bg_accent: Color::rgb(0x23, 0x5A, 0x68),
    glass_fill: Color::rgba(18, 30, 41, 184),      // 0.72
    glass_rim_top: Color::rgba(190, 232, 245, 71), // 0.28
    glass_border: Color::rgba(180, 215, 230, 41),  // 0.16
    surface_primary: Color::rgb(0x11, 0x1B, 0x24),
    surface_elevated: Color::rgb(0x18, 0x25, 0x32),
    surface_terminal: Color::rgb(0x0E, 0x16, 0x1E),
    divider_hairline: Color::rgba(210, 230, 240, 26), // 0.10
    text_primary: Color::rgb(0xEB, 0xF2, 0xF6),
    text_secondary: Color::rgb(0x9F, 0xB2, 0xC0),
    text_muted: Color::rgb(0x7F, 0x95, 0xA6), // WCAG AA >= 4.5:1 on surface_elevated & glass
    accent_primary: Color::rgb(0x5E, 0xC4, 0xE4),
    text_on_accent: Color::rgb(0x0B, 0x15, 0x1D), // WCAG AA >= 7.8:1 on accent_primary/hover/pressed
    accent_hover: Color::rgb(0x78, 0xD2, 0xEE),
    accent_pressed: Color::rgb(0x46, 0xAE, 0xCE),
    accent_tint: Color::rgba(94, 196, 228, 41),  // 0.16
    selection_bg: Color::rgba(94, 196, 228, 76), // 0.30; text_primary >= 7:1 over composite
    focus_ring: Color::rgb(0x72, 0xD0, 0xEE),
    disabled_text: Color::rgb(0x7C, 0x92, 0xA3), // WCAG AA >= 4.5:1 on disabled_fill
    disabled_fill: Color::rgb(0x15, 0x21, 0x2C),
    slider_track: Color::rgba(210, 230, 240, 56),
    scrollbar_thumb: Color::rgba(210, 230, 240, 88),
    scrollbar_thumb_hover: Color::rgba(210, 230, 240, 140),
    scrollbar_thumb_active: Color::rgba(94, 196, 228, 210),
    status_ok: Color::rgb(0x56, 0xDF, 0xA0),
    status_ok_tint: Color::rgba(76, 212, 149, 24), // subtle emerald tint preserving >= 4.5:1 WCAG AA in linear blend
    status_warn: Color::rgb(0xE6, 0xA1, 0x4A),
    status_danger: Color::rgb(0xEE, 0x6A, 0x6A),
    shadow_ambient: Color::rgba(0, 4, 10, 115), // 0.45
};

/// Canonical Light theme alias.
pub const LIGHT: Theme = DAYLIGHT_QUARTZ;
/// Canonical Dark theme alias.
pub const DARK: Theme = DARK_PRISM;

/// Return the static semantic [`Theme`] for `kind` with the default Silica Teal accent.
#[inline]
pub const fn theme(kind: ThemeKind) -> &'static Theme {
    match kind {
        ThemeKind::DaylightQuartz => &DAYLIGHT_QUARTZ,
        ThemeKind::DarkPrism => &DARK_PRISM,
    }
}
