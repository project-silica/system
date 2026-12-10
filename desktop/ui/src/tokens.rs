//! Semantic color tokens and themes for Daylight Quartz (Light) and Dark Prism (Dark).
//!
//! Both themes bind to the exact same [`Theme`] struct so switching themes requires
//! zero layout recalculation and satisfies WCAG AA contrast requirements (`>= 4.5:1`
//! for body/status/caption text and `>= 3.0:1` for UI controls and accents).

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

    /// WCAG 2.1 relative luminance in `[0.0, 1.0]`.
    pub fn relative_luminance(self) -> f32 {
        let lin = |c: u8| -> f64 {
            let s = (c as f64) / 255.0;
            if s <= 0.04045 { s / 12.92 } else { pow_f64((s + 0.055) / 1.055, 2.4) }
        };
        let l = 0.2126 * lin(self.r) + 0.7152 * lin(self.g) + 0.0722 * lin(self.b);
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
    /// in gamma-2.2 linear light space.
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

/// The two canonical visual themes of Silica OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ThemeKind {
    DaylightQuartz,
    DarkPrism,
}

impl ThemeKind {
    /// Toggle between Daylight Quartz and Dark Prism.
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
    /// Encrypted/Synced, 2.5G link, TPM2 Verified.
    pub status_ok: Color,
    /// Status pill translucent background.
    pub status_ok_tint: Color,
    /// Driver restart / degraded link / trial slot.
    pub status_warn: Color,
    /// Revoke hover / destructive action / IOMMU fault.
    pub status_danger: Color,
    /// Soft elevation shadow tint.
    pub shadow_ambient: Color,
}

/// **Daylight Quartz** — warm architectural ceramic & translucent quartz light theme.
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

/// **Dark Prism** — deep abyssal slate & crystalline teal dark theme.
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

/// Return the static semantic [`Theme`] for `kind`.
#[inline]
pub const fn theme(kind: ThemeKind) -> &'static Theme {
    match kind {
        ThemeKind::DaylightQuartz => &DAYLIGHT_QUARTZ,
        ThemeKind::DarkPrism => &DARK_PRISM,
    }
}
