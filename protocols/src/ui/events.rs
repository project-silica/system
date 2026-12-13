//! Fixed 16-byte tagged UI event records transferred over a `silica.ui.Surface`
//! client-lent `silica_shm::ring` (`attach_events`).
//!
//! Zero allocations, zero `unsafe`, little-endian wire encoding.
//!
//! Format version 3, the only one `silica.ui.Surface` v5 speaks: key
//! `repeat` (`FLAG_REPEAT`), UTF-8 `Text` chunks, high-resolution `1/120`
//! wheel deltas (`FLAG_WHEEL_HI_RES`), and one `Configure` record for all
//! window state — size, focus, theme, tile, `scale_pct` — under one serial,
//! which the client names in `present` to say what its frame was drawn for.
//! Kinds 6 and 7 (the separate focus and theme records of formats 1 and 2)
//! are retired: [`UiEvent::decode`] refuses them.

/// Byte size of one encoded UI event record.
pub const RECORD_SIZE: usize = 16;

/// The ring record format negotiated in `Surface::attach_events`.
pub const EVENT_RING_VERSION: u32 = 3;

/// Event kind discriminants (byte 0). Kinds 6 and 7 are retired.
pub const KIND_KEY: u8 = 1;
pub const KIND_POINTER_MOVE: u8 = 2;
pub const KIND_POINTER_BUTTON: u8 = 3;
pub const KIND_POINTER_WHEEL: u8 = 4;
pub const KIND_CONFIGURE: u8 = 5;
pub const KIND_CLOSE: u8 = 8;
pub const KIND_POINTER_LEAVE: u8 = 9;
pub const KIND_TEXT: u8 = 10;

/// Standard pointer button indices matching `silica_input::BTN_*`.
pub const BTN_LEFT: u16 = 1;
pub const BTN_RIGHT: u16 = 2;
pub const BTN_MIDDLE: u16 = 3;
pub const BTN_BACK: u16 = 4;
pub const BTN_FORWARD: u16 = 5;

/// Modifier bitmask in `flags` (byte 1) for key/pointer events.
pub const MOD_SHIFT: u8 = 1 << 0;
pub const MOD_CTRL: u8 = 1 << 1;
pub const MOD_ALT: u8 = 1 << 2;
pub const MOD_SUPER: u8 = 1 << 3;
/// Key/button state bit in `flags` (byte 1): 1 = pressed, 0 = released.
pub const FLAG_PRESSED: u8 = 1 << 4;
/// Key repeat bit in `flags` (byte 1): 1 = compositor-generated key repeat.
pub const FLAG_REPEAT: u8 = 1 << 5;
/// High-resolution wheel flag in `flags` (byte 1): bytes 12..16 carry `(dx_120, dy_120)` as `i16`.
pub const FLAG_WHEEL_HI_RES: u8 = 1 << 4;

/// `Configure` flags bit: the window has keyboard focus.
pub const CONFIGURE_FOCUSED: u32 = 1 << 0;
/// `Configure` flags bit: the desktop uses the dark appearance.
pub const CONFIGURE_DARK: u32 = 1 << 1;
/// `Configure` flags shift of the 3-bit `silica.ui.Surface.Tile` value.
pub const CONFIGURE_TILE_SHIFT: u32 = 2;
/// `Configure` flags mask of the bits format 3 defines.
const CONFIGURE_FLAGS_MASK: u32 = 0x1F;

/// Maximum UTF-8 payload bytes in a single [`UiEvent::Text`] record.
pub const MAX_TEXT_CHUNK: usize = 14;

/// Decoded UI event delivered from compositor to a surface client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiEvent {
    /// Keyboard key press or release with USB HID usage `usage`, modifiers,
    /// compositor-generated `repeat` flag, and Unicode scalar (0 if non-printable).
    Key { usage: u16, pressed: bool, repeat: bool, mods: u8, ch: u32 },
    /// Surface-local pointer movement to `(x, y)`.
    PointerMove { x: i32, y: i32, mods: u8 },
    /// Pointer button (`1` left, `2` right, `3` middle, `4` back, `5` forward) press/release at `(x, y)`.
    PointerButton { button: u16, pressed: bool, x: i32, y: i32, mods: u8 },
    /// Pointer scroll wheel deltas `(dx, dy)` in logical steps plus high-res `1/120` detent units.
    PointerWheel { dx: i32, dy: i32, dx_120: i16, dy_120: i16, mods: u8 },
    /// The window's whole state under one `serial`: size, `flags`
    /// ([`CONFIGURE_FOCUSED`], [`CONFIGURE_DARK`], tile at
    /// [`CONFIGURE_TILE_SHIFT`]) and `scale_pct`. A client applies it, draws,
    /// and names `serial` in `present`.
    Configure { width: u32, height: u32, flags: u32, serial: u32, scale_pct: u16 },
    /// Compositor or chrome requested window close.
    Close,
    /// Pointer left the surface (clear hover highlights unless dragging).
    PointerLeave,
    /// Composed / IME UTF-8 text commit (`1..=14` valid UTF-8 bytes).
    Text { len: u8, bytes: [u8; MAX_TEXT_CHUNK] },
}

/// Pack `Configure` flags from window state.
#[inline]
pub const fn configure_flags(focused: bool, dark: bool, tile: u32) -> u32 {
    (if focused { CONFIGURE_FOCUSED } else { 0 }) | (if dark { CONFIGURE_DARK } else { 0 }) | ((tile & 0x7) << CONFIGURE_TILE_SHIFT)
}

/// The tile value carried in `Configure` flags.
#[inline]
pub const fn configure_tile(flags: u32) -> u32 {
    (flags >> CONFIGURE_TILE_SHIFT) & 0x7
}

impl UiEvent {
    /// Build a [`UiEvent::Text`] record from a non-empty UTF-8 slice up to 14 bytes.
    pub fn text(s: &str) -> Option<Self> {
        let raw = s.as_bytes();
        if raw.is_empty() || raw.len() > MAX_TEXT_CHUNK {
            return None;
        }
        let mut bytes = [0u8; MAX_TEXT_CHUNK];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self::Text { len: raw.len() as u8, bytes })
    }

    /// Borrow the valid UTF-8 text of a [`UiEvent::Text`] record.
    pub fn text_str(&self) -> Option<&str> {
        let Self::Text { len, bytes } = self else { return None };
        let n = *len as usize;
        if n == 0 || n > MAX_TEXT_CHUNK {
            return None;
        }
        core::str::from_utf8(&bytes[..n]).ok()
    }

    /// Return high-resolution `1/120` detent scroll deltas for a [`UiEvent::PointerWheel`].
    pub const fn wheel_120(dx: i32, dy: i32, dx_120: i16, dy_120: i16) -> (i32, i32) {
        if dx_120 != 0 || dy_120 != 0 { (dx_120 as i32, dy_120 as i32) } else { (dx.saturating_mul(120), dy.saturating_mul(120)) }
    }

    /// Encode this event into a fixed 16-byte little-endian record.
    /// A `Text` record with an invalid length encodes as an all-zero record,
    /// which every decoder refuses.
    pub const fn encode(self) -> [u8; RECORD_SIZE] {
        let mut out = [0u8; RECORD_SIZE];
        if let UiEvent::Text { len, bytes } = self {
            if len == 0 || (len as usize) > MAX_TEXT_CHUNK {
                return out;
            }
            out[0] = KIND_TEXT;
            out[1] = len;
            let mut i = 0;
            while i < MAX_TEXT_CHUNK {
                out[2 + i] = bytes[i];
                i += 1;
            }
            return out;
        }
        let (kind, flags, code, a, b, extra): (u8, u8, u16, i32, i32, u32) = match self {
            UiEvent::Key { usage, pressed, repeat, mods, ch } => {
                let rep_bit = if repeat { FLAG_REPEAT } else { 0 };
                (KIND_KEY, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 } | rep_bit, usage, 0, 0, ch)
            }
            UiEvent::PointerMove { x, y, mods } => (KIND_POINTER_MOVE, mods & 0x0F, 0, x, y, 0),
            UiEvent::PointerButton { button, pressed, x, y, mods } => {
                (KIND_POINTER_BUTTON, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 }, button, x, y, 0)
            }
            UiEvent::PointerWheel { dx, dy, dx_120, dy_120, mods } => {
                if dx_120 != 0 || dy_120 != 0 {
                    let packed = (dx_120 as u16 as u32) | ((dy_120 as u16 as u32) << 16);
                    (KIND_POINTER_WHEEL, (mods & 0x0F) | FLAG_WHEEL_HI_RES, 0, dx, dy, packed)
                } else {
                    (KIND_POINTER_WHEEL, mods & 0x0F, 0, dx, dy, 0)
                }
            }
            UiEvent::Configure { width, height, flags, serial, scale_pct } => {
                (KIND_CONFIGURE, (flags & CONFIGURE_FLAGS_MASK) as u8, scale_pct, width as i32, height as i32, serial)
            }
            UiEvent::Close => (KIND_CLOSE, 0, 0, 0, 0, 0),
            UiEvent::PointerLeave => (KIND_POINTER_LEAVE, 0, 0, 0, 0, 0),
            UiEvent::Text { .. } => return out,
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

    /// Decode a 16-byte format 3 record; `None` for unknown or retired kinds,
    /// a `Configure` with serial `0`, undefined flag bits or no scale, and
    /// invalid UTF-8 `Text`.
    pub fn decode(raw: &[u8; RECORD_SIZE]) -> Option<Self> {
        let kind = raw[0];
        let flags = raw[1];
        let code = u16::from_le_bytes([raw[2], raw[3]]);
        let a = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let b = i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let extra = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        match kind {
            KIND_KEY => Some(UiEvent::Key {
                usage: code,
                pressed: (flags & FLAG_PRESSED) != 0,
                repeat: (flags & FLAG_REPEAT) != 0,
                mods: flags & 0x0F,
                ch: extra,
            }),
            KIND_POINTER_MOVE => Some(UiEvent::PointerMove { x: a, y: b, mods: flags & 0x0F }),
            KIND_POINTER_BUTTON => {
                Some(UiEvent::PointerButton { button: code, pressed: (flags & FLAG_PRESSED) != 0, x: a, y: b, mods: flags & 0x0F })
            }
            KIND_POINTER_WHEEL => {
                let (dx_120, dy_120) = if (flags & FLAG_WHEEL_HI_RES) != 0 {
                    ((extra & 0xFFFF) as u16 as i16, ((extra >> 16) & 0xFFFF) as u16 as i16)
                } else {
                    (0, 0)
                };
                Some(UiEvent::PointerWheel { dx: a, dy: b, dx_120, dy_120, mods: flags & 0x0F })
            }
            KIND_CONFIGURE => {
                let flags = u32::from(flags);
                if extra == 0 || code == 0 || (flags & !CONFIGURE_FLAGS_MASK) != 0 {
                    return None;
                }
                Some(UiEvent::Configure { width: a as u32, height: b as u32, flags, serial: extra, scale_pct: code })
            }
            KIND_CLOSE => Some(UiEvent::Close),
            KIND_POINTER_LEAVE => Some(UiEvent::PointerLeave),
            KIND_TEXT => {
                let len = flags as usize;
                if len == 0 || len > MAX_TEXT_CHUNK {
                    return None;
                }
                let mut bytes = [0u8; MAX_TEXT_CHUNK];
                bytes.copy_from_slice(&raw[2..16]);
                if core::str::from_utf8(&bytes[..len]).is_err() {
                    return None;
                }
                Some(UiEvent::Text { len: flags, bytes })
            }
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
            UiEvent::Key { usage: 0x04, pressed: true, repeat: false, mods: MOD_CTRL | MOD_SHIFT, ch: 'A' as u32 },
            UiEvent::Key { usage: 0x2A, pressed: true, repeat: true, mods: 0, ch: 0 },
            UiEvent::PointerMove { x: -12, y: 420, mods: MOD_ALT },
            UiEvent::PointerButton { button: BTN_BACK, pressed: true, x: 100, y: 200, mods: MOD_SUPER },
            UiEvent::PointerButton { button: BTN_FORWARD, pressed: false, x: 100, y: 200, mods: 0 },
            UiEvent::PointerWheel { dx: 0, dy: -3, dx_120: 15, dy_120: -360, mods: 0 },
            UiEvent::Configure { width: 1280, height: 800, flags: configure_flags(true, true, 5), serial: 42, scale_pct: 150 },
            UiEvent::Close,
            UiEvent::PointerLeave,
            UiEvent::text("éñü").unwrap(),
        ];
        for ev in cases {
            let enc = ev.encode();
            assert_eq!(UiEvent::decode(&enc), Some(ev));
        }
        assert_eq!(configure_tile(configure_flags(false, true, 5)), 5);
        assert_eq!(UiEvent::text("éñü").unwrap().text_str(), Some("éñü"));
        assert_eq!(UiEvent::decode(&[0u8; RECORD_SIZE]), None);
        assert_eq!(UiEvent::decode(&[99u8; RECORD_SIZE]), None);
    }

    #[test]
    fn retired_and_hostile_records_are_refused() {
        // The separate focus (6) and theme (7) records of formats 1 and 2.
        for kind in [6u8, 7] {
            let mut rec = [0u8; RECORD_SIZE];
            rec[0] = kind;
            rec[1] = 1;
            assert_eq!(UiEvent::decode(&rec), None);
        }
        // A Configure without a serial, without a scale, or with undefined flags.
        let good = UiEvent::Configure { width: 640, height: 480, flags: 1, serial: 7, scale_pct: 100 }.encode();
        let mut no_serial = good;
        no_serial[12..16].fill(0);
        assert_eq!(UiEvent::decode(&no_serial), None);
        let mut no_scale = good;
        no_scale[2..4].fill(0);
        assert_eq!(UiEvent::decode(&no_scale), None);
        let mut bad_flags = good;
        bad_flags[1] = 0x80;
        assert_eq!(UiEvent::decode(&bad_flags), None);

        // Hostile Text records: zero length, length > 14, invalid UTF-8 bytes must all decode to None.
        let mut bad_zero = [0u8; RECORD_SIZE];
        bad_zero[0] = KIND_TEXT;
        assert_eq!(UiEvent::decode(&bad_zero), None);

        let mut bad_over = [0u8; RECORD_SIZE];
        bad_over[0] = KIND_TEXT;
        bad_over[1] = 15;
        assert_eq!(UiEvent::decode(&bad_over), None);

        let mut bad_utf8 = [0u8; RECORD_SIZE];
        bad_utf8[0] = KIND_TEXT;
        bad_utf8[1] = 2;
        bad_utf8[2] = 0xFF;
        bad_utf8[3] = 0xFE;
        assert_eq!(UiEvent::decode(&bad_utf8), None);
    }
}
