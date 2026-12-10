//! Fixed 16-byte tagged UI event records transferred over a `silica.ui.Surface`
//! client-lent `silica_rt::ring` (`attach_events`).
//!
//! Zero allocations, zero `unsafe`, little-endian wire encoding.

/// Byte size of one encoded UI event record.
pub const RECORD_SIZE: usize = 16;

/// Event kind discriminants (byte 0).
pub const KIND_KEY: u8 = 1;
pub const KIND_POINTER_MOVE: u8 = 2;
pub const KIND_POINTER_BUTTON: u8 = 3;
pub const KIND_POINTER_WHEEL: u8 = 4;
pub const KIND_CONFIGURE: u8 = 5;
pub const KIND_FOCUS: u8 = 6;
pub const KIND_THEME: u8 = 7;
pub const KIND_CLOSE: u8 = 8;
pub const KIND_POINTER_LEAVE: u8 = 9;

/// Modifier bitmask in `flags` (byte 1) for key/pointer events.
pub const MOD_SHIFT: u8 = 1 << 0;
pub const MOD_CTRL: u8 = 1 << 1;
pub const MOD_ALT: u8 = 1 << 2;
pub const MOD_SUPER: u8 = 1 << 3;
/// Key/button state bit in `flags` (byte 1): 1 = pressed, 0 = released.
pub const FLAG_PRESSED: u8 = 1 << 4;

/// Decoded UI event delivered from compositor to a surface client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiEvent {
    /// Keyboard key press or release with USB HID usage `usage`, modifiers, and Unicode scalar (0 if non-printable).
    Key { usage: u16, pressed: bool, mods: u8, ch: u32 },
    /// Surface-local pointer movement to `(x, y)`.
    PointerMove { x: i32, y: i32, mods: u8 },
    /// Pointer button (`1` left, `2` right, `3` middle) press/release at surface-local `(x, y)`.
    PointerButton { button: u16, pressed: bool, x: i32, y: i32, mods: u8 },
    /// Pointer scroll wheel deltas `(dx, dy)` in logical steps.
    PointerWheel { dx: i32, dy: i32, mods: u8 },
    /// Surface resize / configure notification (`width`, `height`, `flags`: bit 0 focused, bit 1 dark_theme, bits 2..4 tile).
    Configure { width: u32, height: u32, flags: u32 },
    /// Focus change (`true` = focused, `false` = unfocused).
    Focus { focused: bool },
    /// Live visual theme change (`false` = Daylight Quartz, `true` = Dark Prism).
    Theme { dark: bool },
    /// Compositor or chrome requested window close.
    Close,
    /// Pointer left the surface (clear hover highlights unless dragging).
    PointerLeave,
}

impl UiEvent {
    /// Encode this event into a fixed 16-byte little-endian record.
    pub const fn encode(self) -> [u8; RECORD_SIZE] {
        let mut out = [0u8; RECORD_SIZE];
        let (kind, flags, code, a, b, extra): (u8, u8, u16, i32, i32, u32) = match self {
            UiEvent::Key { usage, pressed, mods, ch } => {
                (KIND_KEY, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 }, usage, 0, 0, ch)
            }
            UiEvent::PointerMove { x, y, mods } => (KIND_POINTER_MOVE, mods & 0x0F, 0, x, y, 0),
            UiEvent::PointerButton { button, pressed, x, y, mods } => {
                (KIND_POINTER_BUTTON, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 }, button, x, y, 0)
            }
            UiEvent::PointerWheel { dx, dy, mods } => (KIND_POINTER_WHEEL, mods & 0x0F, 0, dx, dy, 0),
            UiEvent::Configure { width, height, flags } => (KIND_CONFIGURE, 0, 0, width as i32, height as i32, flags),
            UiEvent::Focus { focused } => (KIND_FOCUS, if focused { 1 } else { 0 }, 0, 0, 0, 0),
            UiEvent::Theme { dark } => (KIND_THEME, if dark { 1 } else { 0 }, 0, 0, 0, 0),
            UiEvent::Close => (KIND_CLOSE, 0, 0, 0, 0, 0),
            UiEvent::PointerLeave => (KIND_POINTER_LEAVE, 0, 0, 0, 0, 0),
        };
        out[0] = kind;
        out[1] = flags;
        let c = code.to_le_bytes();
        out[2] = c[0];
        out[3] = c[1];
        let ab = a.to_le_bytes();
        out[4] = ab[0];
        out[5] = ab[1];
        out[6] = ab[2];
        out[7] = ab[3];
        let bb = b.to_le_bytes();
        out[8] = bb[0];
        out[9] = bb[1];
        out[10] = bb[2];
        out[11] = bb[3];
        let eb = extra.to_le_bytes();
        out[12] = eb[0];
        out[13] = eb[1];
        out[14] = eb[2];
        out[15] = eb[3];
        out
    }

    /// Decode a 16-byte record; returns `None` for unknown event kinds.
    pub const fn decode(raw: &[u8; RECORD_SIZE]) -> Option<Self> {
        let kind = raw[0];
        let flags = raw[1];
        let code = u16::from_le_bytes([raw[2], raw[3]]);
        let a = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let b = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let extra = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        match kind {
            KIND_KEY => Some(UiEvent::Key { usage: code, pressed: (flags & FLAG_PRESSED) != 0, mods: flags & 0x0F, ch: extra }),
            KIND_POINTER_MOVE => Some(UiEvent::PointerMove { x: a, y: b, mods: flags & 0x0F }),
            KIND_POINTER_BUTTON => {
                Some(UiEvent::PointerButton { button: code, pressed: (flags & FLAG_PRESSED) != 0, x: a, y: b, mods: flags & 0x0F })
            }
            KIND_POINTER_WHEEL => Some(UiEvent::PointerWheel { dx: a, dy: b, mods: flags & 0x0F }),
            KIND_CONFIGURE => Some(UiEvent::Configure { width: a as u32, height: b as u32, flags: extra }),
            KIND_FOCUS => Some(UiEvent::Focus { focused: flags != 0 }),
            KIND_THEME => Some(UiEvent::Theme { dark: flags != 0 }),
            KIND_CLOSE => Some(UiEvent::Close),
            KIND_POINTER_LEAVE => Some(UiEvent::PointerLeave),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_ui_events() {
        let cases = [
            UiEvent::Key { usage: 0x04, pressed: true, mods: MOD_CTRL | MOD_SHIFT, ch: 'A' as u32 },
            UiEvent::PointerMove { x: -12, y: 420, mods: MOD_ALT },
            UiEvent::PointerButton { button: 1, pressed: true, x: 100, y: 200, mods: MOD_SUPER },
            UiEvent::PointerWheel { dx: 0, dy: -3, mods: 0 },
            UiEvent::Configure { width: 1280, height: 800, flags: 0b11 },
            UiEvent::Focus { focused: true },
            UiEvent::Theme { dark: true },
            UiEvent::Close,
            UiEvent::PointerLeave,
        ];
        for ev in cases {
            let enc = ev.encode();
            assert_eq!(UiEvent::decode(&enc), Some(ev));
        }
        assert_eq!(UiEvent::decode(&[0u8; RECORD_SIZE]), None);
        assert_eq!(UiEvent::decode(&[99u8; RECORD_SIZE]), None);
    }
}
