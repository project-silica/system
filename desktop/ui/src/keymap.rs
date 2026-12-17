//! Typed international keyboard layout tables (`#![no_std]`, zero `unsafe`).
//!
//! Translates USB HID Usage Page 7 codes with `Shift`, `AltGr` (Right Alt), and
//! `CapsLock` modifiers across US QWERTY, UK ISO, German QWERTZ, French AZERTY,
//! Spanish QWERTY, Japanese JIS, and Arabic 101 layouts.

use crate::keys::*;

/// Supported international keyboard layouts selectable from Settings and propagated
/// to the compositor via `Compositor::set_keyboard_layout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum KeymapId {
    #[default]
    Us,
    Uk,
    De,
    Fr,
    Es,
    Jp,
    Ar,
}

impl KeymapId {
    pub const ALL: [Self; 7] = [Self::Us, Self::Uk, Self::De, Self::Fr, Self::Es, Self::Jp, Self::Ar];

    /// The layout with wire value `index` (its place in [`Self::ALL`]; US when unknown).
    pub const fn from_index(index: u8) -> Self {
        if (index as usize) < Self::ALL.len() { Self::ALL[index as usize] } else { Self::Us }
    }

    /// Place in [`Self::ALL`], the value published in `SurfaceState::keymap`.
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// Parse a canonical layout identifier (falls back to `KeymapId::Us`).
    pub fn from_id(id: &str) -> Self {
        match id {
            "uk" | "gb" => Self::Uk,
            "de" => Self::De,
            "fr" => Self::Fr,
            "es" => Self::Es,
            "jp" | "ja" => Self::Jp,
            "ar" => Self::Ar,
            _ => Self::Us,
        }
    }

    /// Canonical wire/preference identifier.
    #[inline]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Us => "us",
            Self::Uk => "uk",
            Self::De => "de",
            Self::Fr => "fr",
            Self::Es => "es",
            Self::Jp => "jp",
            Self::Ar => "ar",
        }
    }

    /// Plain-language user-facing layout label.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Us => "English (US)",
            Self::Uk => "English (UK)",
            Self::De => "German (QWERTZ)",
            Self::Fr => "French (AZERTY)",
            Self::Es => "Spanish",
            Self::Jp => "Japanese (JIS)",
            Self::Ar => "Arabic",
        }
    }

    /// Translate USB HID Page 7 `usage` with `shift`, `altgr`, and `caps_lock` into a Unicode scalar.
    pub const fn translate(self, usage: u16, shift: bool, altgr: bool, caps_lock: bool) -> Option<char> {
        // Space and keypad digits/operators are layout-independent.
        match usage {
            KEY_SPACE => return Some(' '),
            0x54 => return Some('/'),
            0x55 => return Some('*'),
            0x56 => return Some('-'),
            0x57 => return Some('+'),
            0x59..=0x61 => return Some((b'1' + (usage as u8 - 0x59)) as char),
            0x62 => return Some('0'),
            0x63 => return Some('.'),
            _ => {}
        }

        let eff_letter_shift = shift ^ caps_lock;
        match self {
            Self::Us => translate_us(usage, shift, eff_letter_shift),
            Self::Uk => translate_uk(usage, shift, altgr, eff_letter_shift),
            Self::De => translate_de(usage, shift, altgr, eff_letter_shift),
            Self::Fr => translate_fr(usage, shift, altgr, eff_letter_shift),
            Self::Es => translate_es(usage, shift, altgr, eff_letter_shift),
            Self::Jp => translate_jp(usage, shift, eff_letter_shift),
            Self::Ar => translate_ar(usage, shift),
        }
    }
}

#[inline]
const fn us_letter(usage: u16, upper: bool) -> Option<char> {
    if usage >= KEY_A && usage <= KEY_Z {
        let base = b'a' + (usage - KEY_A) as u8;
        Some((if upper { base - 32 } else { base }) as char)
    } else {
        None
    }
}

const fn translate_us(usage: u16, shift: bool, upper: bool) -> Option<char> {
    if let Some(ch) = us_letter(usage, upper) {
        return Some(ch);
    }
    hid_usage_to_ascii(usage, shift)
}

const fn translate_uk(usage: u16, shift: bool, altgr: bool, upper: bool) -> Option<char> {
    if altgr && usage == KEY_4 {
        return Some('€');
    }
    match usage {
        KEY_2 => Some(if shift { '"' } else { '2' }),
        KEY_3 => Some(if shift { '£' } else { '3' }),
        KEY_APOSTROPHE => Some(if shift { '@' } else { '\'' }),
        KEY_BACKSLASH => Some(if shift { '~' } else { '#' }),
        KEY_GRAVE => Some(if shift { '¬' } else { '`' }),
        0x64 => Some(if shift { '|' } else { '\\' }), // ISO Non-US backslash
        _ => translate_us(usage, shift, upper),
    }
}

const fn translate_de(usage: u16, shift: bool, altgr: bool, upper: bool) -> Option<char> {
    if altgr {
        return match usage {
            KEY_Q => Some('@'),
            KEY_E => Some('€'),
            KEY_7 => Some('{'),
            KEY_8 => Some('['),
            KEY_9 => Some(']'),
            KEY_0 => Some('}'),
            KEY_MINUS => Some('\\'),
            KEY_RBRACKET => Some('~'),
            0x64 => Some('|'),
            _ => None,
        };
    }
    match usage {
        KEY_Y => Some(if upper { 'Z' } else { 'z' }),
        KEY_Z => Some(if upper { 'Y' } else { 'y' }),
        KEY_2 => Some(if shift { '"' } else { '2' }),
        KEY_3 => Some(if shift { '§' } else { '3' }),
        KEY_6 => Some(if shift { '&' } else { '6' }),
        KEY_7 => Some(if shift { '/' } else { '7' }),
        KEY_8 => Some(if shift { '(' } else { '8' }),
        KEY_9 => Some(if shift { ')' } else { '9' }),
        KEY_0 => Some(if shift { '=' } else { '0' }),
        KEY_MINUS => Some(if shift { '?' } else { 'ß' }),
        KEY_EQUAL => Some(if shift { '`' } else { '´' }),
        KEY_LBRACKET => Some(if upper { 'Ü' } else { 'ü' }),
        KEY_RBRACKET => Some(if shift { '*' } else { '+' }),
        KEY_SEMICOLON => Some(if upper { 'Ö' } else { 'ö' }),
        KEY_APOSTROPHE => Some(if upper { 'Ä' } else { 'ä' }),
        KEY_BACKSLASH => Some(if shift { '\'' } else { '#' }),
        KEY_GRAVE => Some(if shift { '°' } else { '^' }),
        KEY_COMMA => Some(if shift { ';' } else { ',' }),
        KEY_PERIOD => Some(if shift { ':' } else { '.' }),
        KEY_SLASH => Some(if shift { '_' } else { '-' }),
        0x64 => Some(if shift { '>' } else { '<' }),
        _ => translate_us(usage, shift, upper),
    }
}

const fn translate_fr(usage: u16, shift: bool, altgr: bool, upper: bool) -> Option<char> {
    if altgr {
        return match usage {
            KEY_E => Some('€'),
            KEY_2 => Some('~'),
            KEY_3 => Some('#'),
            KEY_4 => Some('{'),
            KEY_5 => Some('['),
            KEY_6 => Some('|'),
            KEY_7 => Some('`'),
            KEY_8 => Some('\\'),
            KEY_9 => Some('^'),
            KEY_0 => Some('@'),
            KEY_MINUS => Some(']'),
            KEY_EQUAL => Some('}'),
            _ => None,
        };
    }
    match usage {
        KEY_Q => Some(if upper { 'A' } else { 'a' }),
        KEY_W => Some(if upper { 'Z' } else { 'z' }),
        KEY_A => Some(if upper { 'Q' } else { 'q' }),
        KEY_Z => Some(if upper { 'W' } else { 'w' }),
        KEY_SEMICOLON => Some(if upper { 'M' } else { 'm' }),
        KEY_M => Some(if shift { '?' } else { ',' }),
        KEY_1 => Some(if shift { '1' } else { '&' }),
        KEY_2 => Some(if shift { '2' } else { 'é' }),
        KEY_3 => Some(if shift { '3' } else { '"' }),
        KEY_4 => Some(if shift { '4' } else { '\'' }),
        KEY_5 => Some(if shift { '5' } else { '(' }),
        KEY_6 => Some(if shift { '6' } else { '-' }),
        KEY_7 => Some(if shift { '7' } else { 'è' }),
        KEY_8 => Some(if shift { '8' } else { '_' }),
        KEY_9 => Some(if shift { '9' } else { 'ç' }),
        KEY_0 => Some(if shift { '0' } else { 'à' }),
        KEY_MINUS => Some(if shift { '°' } else { ')' }),
        KEY_EQUAL => Some(if shift { '+' } else { '=' }),
        KEY_LBRACKET => Some(if shift { '¨' } else { '^' }),
        KEY_RBRACKET => Some(if shift { '£' } else { '$' }),
        KEY_APOSTROPHE => Some(if shift { '%' } else { 'ù' }),
        KEY_BACKSLASH => Some(if shift { 'µ' } else { '*' }),
        KEY_GRAVE => Some('²'),
        KEY_COMMA => Some(if shift { '.' } else { ';' }),
        KEY_PERIOD => Some(if shift { '/' } else { ':' }),
        KEY_SLASH => Some(if shift { '§' } else { '!' }),
        0x64 => Some(if shift { '>' } else { '<' }),
        _ => translate_us(usage, shift, upper),
    }
}

const fn translate_es(usage: u16, shift: bool, altgr: bool, upper: bool) -> Option<char> {
    if altgr {
        return match usage {
            KEY_E => Some('€'),
            KEY_1 => Some('|'),
            KEY_2 => Some('@'),
            KEY_3 => Some('#'),
            KEY_4 => Some('~'),
            KEY_LBRACKET => Some('['),
            KEY_RBRACKET => Some(']'),
            KEY_APOSTROPHE => Some('{'),
            KEY_BACKSLASH => Some('}'),
            KEY_GRAVE => Some('\\'),
            _ => None,
        };
    }
    match usage {
        KEY_2 => Some(if shift { '"' } else { '2' }),
        KEY_3 => Some(if shift { '·' } else { '3' }),
        KEY_6 => Some(if shift { '&' } else { '6' }),
        KEY_7 => Some(if shift { '/' } else { '7' }),
        KEY_8 => Some(if shift { '(' } else { '8' }),
        KEY_9 => Some(if shift { ')' } else { '9' }),
        KEY_0 => Some(if shift { '=' } else { '0' }),
        KEY_MINUS => Some(if shift { '?' } else { '\'' }),
        KEY_EQUAL => Some(if shift { '¿' } else { '¡' }),
        KEY_SEMICOLON => Some(if upper { 'Ñ' } else { 'ñ' }),
        KEY_LBRACKET => Some(if shift { '^' } else { '`' }),
        KEY_RBRACKET => Some(if shift { '*' } else { '+' }),
        KEY_APOSTROPHE => Some(if shift { '¨' } else { '´' }),
        KEY_BACKSLASH => Some(if upper { 'Ç' } else { 'ç' }),
        KEY_GRAVE => Some(if shift { 'ª' } else { 'º' }),
        KEY_COMMA => Some(if shift { ';' } else { ',' }),
        KEY_PERIOD => Some(if shift { ':' } else { '.' }),
        KEY_SLASH => Some(if shift { '_' } else { '-' }),
        0x64 => Some(if shift { '>' } else { '<' }),
        _ => translate_us(usage, shift, upper),
    }
}

const fn translate_jp(usage: u16, shift: bool, upper: bool) -> Option<char> {
    match usage {
        KEY_2 => Some(if shift { '"' } else { '2' }),
        KEY_6 => Some(if shift { '&' } else { '6' }),
        KEY_7 => Some(if shift { '\'' } else { '7' }),
        KEY_8 => Some(if shift { '(' } else { '8' }),
        KEY_9 => Some(if shift { ')' } else { '9' }),
        KEY_0 => {
            if shift {
                None
            } else {
                Some('0')
            }
        }
        KEY_MINUS => Some(if shift { '=' } else { '-' }),
        KEY_EQUAL => Some(if shift { '~' } else { '^' }),
        KEY_LBRACKET => Some(if shift { '`' } else { '@' }),
        KEY_RBRACKET => Some(if shift { '{' } else { '[' }),
        KEY_SEMICOLON => Some(if shift { '+' } else { ';' }),
        KEY_APOSTROPHE => Some(if shift { '*' } else { ':' }),
        KEY_BACKSLASH => Some(if shift { '}' } else { ']' }),
        0x89 => Some(if shift { '|' } else { '¥' }),
        _ => translate_us(usage, shift, upper),
    }
}

const fn translate_ar(usage: u16, shift: bool) -> Option<char> {
    match usage {
        KEY_Q => Some(if shift { '\u{064E}' } else { 'ض' }),
        KEY_W => Some(if shift { '\u{064B}' } else { 'ص' }),
        KEY_E => Some(if shift { '\u{064F}' } else { 'ث' }),
        KEY_R => Some(if shift { '\u{064C}' } else { 'ق' }),
        KEY_T => Some(if shift { 'ل' } else { 'ف' }),
        KEY_Y => Some(if shift { 'إ' } else { 'غ' }),
        KEY_U => Some(if shift { '`' } else { 'ع' }),
        KEY_I => Some(if shift { '÷' } else { 'ه' }),
        KEY_O => Some(if shift { '×' } else { 'خ' }),
        KEY_P => Some(if shift { '؛' } else { 'ح' }),
        KEY_LBRACKET => Some(if shift { '<' } else { 'ج' }),
        KEY_RBRACKET => Some(if shift { '>' } else { 'د' }),
        KEY_A => Some(if shift { '\u{0650}' } else { 'ش' }),
        KEY_S => Some(if shift { '\u{064D}' } else { 'س' }),
        KEY_D => Some(if shift { ']' } else { 'ي' }),
        KEY_F => Some(if shift { '[' } else { 'ب' }),
        KEY_G => Some(if shift { 'أ' } else { 'ل' }),
        KEY_H => Some(if shift { 'أ' } else { 'ا' }),
        KEY_J => Some(if shift { 'ـ' } else { 'ت' }),
        KEY_K => Some(if shift { '،' } else { 'ن' }),
        KEY_L => Some(if shift { '/' } else { 'م' }),
        KEY_SEMICOLON => Some(if shift { ':' } else { 'ك' }),
        KEY_APOSTROPHE => Some(if shift { '"' } else { 'ط' }),
        KEY_Z => Some(if shift { '~' } else { 'ئ' }),
        KEY_X => Some(if shift { '\u{0652}' } else { 'ء' }),
        KEY_C => Some(if shift { '}' } else { 'ؤ' }),
        KEY_V => Some(if shift { '{' } else { 'ر' }),
        KEY_B => Some(if shift { 'آ' } else { 'ل' }),
        KEY_N => Some(if shift { 'آ' } else { 'ى' }),
        KEY_M => Some(if shift { '\'' } else { 'ة' }),
        KEY_COMMA => Some(if shift { ',' } else { 'و' }),
        KEY_PERIOD => Some(if shift { '.' } else { 'ز' }),
        KEY_SLASH => Some(if shift { '؟' } else { 'ظ' }),
        KEY_GRAVE => Some(if shift { 'ّ' } else { 'ذ' }),
        _ => hid_usage_to_ascii(usage, shift),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn international_keymaps_translate_expected_characters() {
        assert_eq!(KeymapId::Us.translate(KEY_Y, false, false, false), Some('y'));
        assert_eq!(KeymapId::Us.translate(KEY_A, false, false, true), Some('A'));
        assert_eq!(KeymapId::Uk.translate(KEY_3, true, false, false), Some('£'));
        assert_eq!(KeymapId::De.translate(KEY_Y, false, false, false), Some('z'));
        assert_eq!(KeymapId::De.translate(KEY_Z, true, false, false), Some('Y'));
        assert_eq!(KeymapId::De.translate(KEY_E, false, true, false), Some('€'));
        assert_eq!(KeymapId::De.translate(KEY_LBRACKET, false, false, false), Some('ü'));
        assert_eq!(KeymapId::Fr.translate(KEY_Q, false, false, false), Some('a'));
        assert_eq!(KeymapId::Fr.translate(KEY_2, false, false, false), Some('é'));
        assert_eq!(KeymapId::Es.translate(KEY_SEMICOLON, false, false, false), Some('ñ'));
        assert_eq!(KeymapId::Es.translate(KEY_EQUAL, true, false, false), Some('¿'));
        assert_eq!(KeymapId::Jp.translate(KEY_LBRACKET, false, false, false), Some('@'));
        assert_eq!(KeymapId::Ar.translate(KEY_S, false, false, false), Some('س'));
        assert_eq!(KeymapId::Ar.translate(KEY_SLASH, true, false, false), Some('؟'));
    }
}
