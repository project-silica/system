//! Shared USB HID Usage Page 7 (Keyboard/Keypad) key codes and US-ASCII translation.
//!
//! Single authoritative key table shared by `silica_ui::kit`, `silica_sdk`, desktop apps,
//! and `sessiond` (replaces duplicated per-app `KEY_*` constants and `hid_usage_to_ascii`).

use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER};

pub const KEY_A: u16 = 0x04;
pub const KEY_B: u16 = 0x05;
pub const KEY_C: u16 = 0x06;
pub const KEY_D: u16 = 0x07;
pub const KEY_E: u16 = 0x08;
pub const KEY_F: u16 = 0x09;
pub const KEY_G: u16 = 0x0A;
pub const KEY_H: u16 = 0x0B;
pub const KEY_I: u16 = 0x0C;
pub const KEY_J: u16 = 0x0D;
pub const KEY_K: u16 = 0x0E;
pub const KEY_L: u16 = 0x0F;
pub const KEY_M: u16 = 0x10;
pub const KEY_N: u16 = 0x11;
pub const KEY_O: u16 = 0x12;
pub const KEY_P: u16 = 0x13;
pub const KEY_Q: u16 = 0x14;
pub const KEY_R: u16 = 0x15;
pub const KEY_S: u16 = 0x16;
pub const KEY_T: u16 = 0x17;
pub const KEY_U: u16 = 0x18;
pub const KEY_V: u16 = 0x19;
pub const KEY_W: u16 = 0x1A;
pub const KEY_X: u16 = 0x1B;
pub const KEY_Y: u16 = 0x1C;
pub const KEY_Z: u16 = 0x1D;

pub const KEY_1: u16 = 0x1E;
pub const KEY_2: u16 = 0x1F;
pub const KEY_3: u16 = 0x20;
pub const KEY_4: u16 = 0x21;
pub const KEY_5: u16 = 0x22;
pub const KEY_6: u16 = 0x23;
pub const KEY_7: u16 = 0x24;
pub const KEY_8: u16 = 0x25;
pub const KEY_9: u16 = 0x26;
pub const KEY_0: u16 = 0x27;

pub const KEY_ENTER: u16 = 0x28;
pub const KEY_ESC: u16 = 0x29;
pub const KEY_BACKSPACE: u16 = 0x2A;
pub const KEY_TAB: u16 = 0x2B;
pub const KEY_SPACE: u16 = 0x2C;
pub const KEY_MINUS: u16 = 0x2D;
pub const KEY_EQUAL: u16 = 0x2E;
pub const KEY_LBRACKET: u16 = 0x2F;
pub const KEY_RBRACKET: u16 = 0x30;
pub const KEY_BACKSLASH: u16 = 0x31;
pub const KEY_SEMICOLON: u16 = 0x33;
pub const KEY_APOSTROPHE: u16 = 0x34;
pub const KEY_GRAVE: u16 = 0x35;
pub const KEY_COMMA: u16 = 0x36;
pub const KEY_PERIOD: u16 = 0x37;
pub const KEY_SLASH: u16 = 0x38;
pub const KEY_CAPS_LOCK: u16 = 0x39;

pub const KEY_F1: u16 = 0x3A;
pub const KEY_F2: u16 = 0x3B;
pub const KEY_F3: u16 = 0x3C;
pub const KEY_F4: u16 = 0x3D;
pub const KEY_F5: u16 = 0x3E;
pub const KEY_F6: u16 = 0x3F;
pub const KEY_F7: u16 = 0x40;
pub const KEY_F8: u16 = 0x41;
pub const KEY_F9: u16 = 0x42;
pub const KEY_F10: u16 = 0x43;
pub const KEY_F11: u16 = 0x44;
pub const KEY_F12: u16 = 0x45;

pub const KEY_INSERT: u16 = 0x49;
pub const KEY_HOME: u16 = 0x4A;
pub const KEY_PAGE_UP: u16 = 0x4B;
pub const KEY_DELETE: u16 = 0x4C;
pub const KEY_END: u16 = 0x4D;
pub const KEY_PAGE_DOWN: u16 = 0x4E;
pub const KEY_RIGHT: u16 = 0x4F;
pub const KEY_LEFT: u16 = 0x50;
pub const KEY_DOWN: u16 = 0x51;
pub const KEY_UP: u16 = 0x52;
pub const KEY_KP_ENTER: u16 = 0x58;

pub const KEY_LCTRL: u16 = 0xE0;
pub const KEY_LSHIFT: u16 = 0xE1;
pub const KEY_LALT: u16 = 0xE2;
pub const KEY_LSUPER: u16 = 0xE3;
pub const KEY_RCTRL: u16 = 0xE4;
pub const KEY_RSHIFT: u16 = 0xE5;
pub const KEY_RALT: u16 = 0xE6;
pub const KEY_RSUPER: u16 = 0xE7;

/// Whether `mods` has `Shift` held.
#[inline]
pub const fn has_shift(mods: u8) -> bool {
    (mods & MOD_SHIFT) != 0
}

/// Whether `mods` has `Ctrl` held.
#[inline]
pub const fn has_ctrl(mods: u8) -> bool {
    (mods & MOD_CTRL) != 0
}

/// Whether `mods` has `Alt` held.
#[inline]
pub const fn has_alt(mods: u8) -> bool {
    (mods & MOD_ALT) != 0
}

/// Whether `mods` has `Super` held.
#[inline]
pub const fn has_super(mods: u8) -> bool {
    (mods & MOD_SUPER) != 0
}

/// Whether `usage` is a modifier key (`Ctrl`, `Shift`, `Alt`, `Super`, `CapsLock`).
#[inline]
pub const fn is_modifier(usage: u16) -> bool {
    matches!(usage, KEY_LCTRL | KEY_RCTRL | KEY_LSHIFT | KEY_RSHIFT | KEY_LALT | KEY_RALT | KEY_LSUPER | KEY_RSUPER | KEY_CAPS_LOCK)
}

/// Translate a USB HID Page 7 key `usage` with `shift` into printable US-ASCII.
pub const fn hid_usage_to_ascii(usage: u16, shift: bool) -> Option<char> {
    match usage {
        KEY_A..=KEY_Z => {
            let base = b'a' + (usage - KEY_A) as u8;
            Some((if shift { base - 32 } else { base }) as char)
        }
        KEY_1..=KEY_0 => {
            const DIGITS: &[u8; 10] = b"1234567890";
            const SHIFTED: &[u8; 10] = b"!@#$%^&*()";
            let i = (usage - KEY_1) as usize;
            Some((if shift { SHIFTED[i] } else { DIGITS[i] }) as char)
        }
        KEY_SPACE => Some(' '),
        KEY_MINUS => Some(if shift { '_' } else { '-' }),
        KEY_EQUAL => Some(if shift { '+' } else { '=' }),
        KEY_LBRACKET => Some(if shift { '{' } else { '[' }),
        KEY_RBRACKET => Some(if shift { '}' } else { ']' }),
        KEY_BACKSLASH => Some(if shift { '|' } else { '\\' }),
        KEY_SEMICOLON => Some(if shift { ':' } else { ';' }),
        KEY_APOSTROPHE => Some(if shift { '"' } else { '\'' }),
        KEY_GRAVE => Some(if shift { '~' } else { '`' }),
        KEY_COMMA => Some(if shift { '<' } else { ',' }),
        KEY_PERIOD => Some(if shift { '>' } else { '.' }),
        KEY_SLASH => Some(if shift { '?' } else { '/' }),
        // Keypad operators & digits
        0x54 => Some('/'),
        0x55 => Some('*'),
        0x56 => Some('-'),
        0x57 => Some('+'),
        0x59..=0x61 => Some((b'1' + (usage as u8 - 0x59)) as char),
        0x62 => Some('0'),
        0x63 => Some('.'),
        _ => None,
    }
}
