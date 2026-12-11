//! Fixed 16-byte tagged UI event records transferred over a `silica.ui.Surface`
//! client-lent `silica_shm::ring` (`attach_events`).
//!
//! Zero allocations, zero `unsafe`, little-endian wire encoding.
//!
//! Format versions negotiated via `silica.ui.Surface::attach_events`:
//! - **v1**: `Key`, `PointerMove`, `PointerButton`, `PointerWheel` (detents),
//!   `Configure` (`width`, `height`, `flags`), `Focus`, `Theme`, `Close`, `PointerLeave`.
//! - **v2**: adds key `repeat` (`FLAG_REPEAT`), UTF-8 `Text` chunks (`KIND_TEXT`),
//!   high-resolution `1/120` detent wheel deltas (`FLAG_WHEEL_HI_RES`), and
//!   `Configure` `serial` + `scale_pct` (`FLAG_CONFIGURE_V2`).

/// Byte size of one encoded UI event record.
pub const RECORD_SIZE: usize = 16;

/// Legacy ring record format version (no repeat, Text, hi-res wheel, or Configure serial/scale).
pub const EVENT_RING_VERSION_V1: u32 = 1;
/// Current ring record format version negotiated in `Surface::attach_events`.
pub const EVENT_RING_VERSION: u32 = 2;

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
/// Key repeat bit in `flags` (byte 1, ring v2): 1 = compositor-generated key repeat.
pub const FLAG_REPEAT: u8 = 1 << 5;
/// High-resolution wheel flag in `flags` (byte 1, ring v2): bytes 12..16 carry `(dx_120, dy_120)` as `i16`.
pub const FLAG_WHEEL_HI_RES: u8 = 1 << 4;
/// Configure v2 marker bit in byte 1: byte 1 holds flags (bits 0..7), bytes 2..4 `scale_pct`, bytes 12..16 `serial`.
const FLAG_CONFIGURE_V2: u8 = 1 << 7;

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
    /// Surface resize / configure notification (`width`, `height`, `flags`: bit 0 focused,
    /// bit 1 dark_theme, bits 2..5 tile; `serial` and `scale_pct` carried in ring v2).
    Configure { width: u32, height: u32, flags: u32, serial: u32, scale_pct: u16 },
    /// Focus change (`true` = focused, `false` = unfocused).
    Focus { focused: bool },
    /// Live visual theme change (`false` = Daylight Quartz, `true` = Dark Prism).
    Theme { dark: bool },
    /// Compositor or chrome requested window close.
    Close,
    /// Pointer left the surface (clear hover highlights unless dragging).
    PointerLeave,
    /// Composed / IME UTF-8 text commit (`1..=14` valid UTF-8 bytes, ring v2).
    Text { len: u8, bytes: [u8; MAX_TEXT_CHUNK] },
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

    /// Encode this event into a fixed 16-byte little-endian record using the current format (v2).
    pub const fn encode(self) -> [u8; RECORD_SIZE] {
        match self.encode_for(EVENT_RING_VERSION) {
            Some(rec) => rec,
            None => [0u8; RECORD_SIZE],
        }
    }

    /// Encode this event for a negotiated `ring_version` (`1` or `2`).
    /// Returns `None` if this event has no representation in `ring_version` (e.g., `Text` in v1).
    pub const fn encode_for(self, ring_version: u32) -> Option<[u8; RECORD_SIZE]> {
        let mut out = [0u8; RECORD_SIZE];
        let v2 = ring_version >= EVENT_RING_VERSION;
        if let UiEvent::Text { len, bytes } = self {
            if !v2 || len == 0 || (len as usize) > MAX_TEXT_CHUNK {
                return None;
            }
            out[0] = KIND_TEXT;
            out[1] = len;
            let mut i = 0;
            while i < MAX_TEXT_CHUNK {
                out[2 + i] = bytes[i];
                i += 1;
            }
            return Some(out);
        }
        let (kind, flags, code, a, b, extra): (u8, u8, u16, i32, i32, u32) = match self {
            UiEvent::Key { usage, pressed, repeat, mods, ch } => {
                let rep_bit = if v2 && repeat { FLAG_REPEAT } else { 0 };
                (KIND_KEY, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 } | rep_bit, usage, 0, 0, ch)
            }
            UiEvent::PointerMove { x, y, mods } => (KIND_POINTER_MOVE, mods & 0x0F, 0, x, y, 0),
            UiEvent::PointerButton { button, pressed, x, y, mods } => {
                (KIND_POINTER_BUTTON, (mods & 0x0F) | if pressed { FLAG_PRESSED } else { 0 }, button, x, y, 0)
            }
            UiEvent::PointerWheel { dx, dy, dx_120, dy_120, mods } => {
                if v2 && (dx_120 != 0 || dy_120 != 0) {
                    let packed = (dx_120 as u16 as u32) | ((dy_120 as u16 as u32) << 16);
                    (KIND_POINTER_WHEEL, (mods & 0x0F) | FLAG_WHEEL_HI_RES, 0, dx, dy, packed)
                } else {
                    (KIND_POINTER_WHEEL, mods & 0x0F, 0, dx, dy, 0)
                }
            }
            UiEvent::Configure { width, height, flags, serial, scale_pct } => {
                if v2 {
                    let sc = if scale_pct == 0 { 100 } else { scale_pct };
                    (KIND_CONFIGURE, ((flags as u8) & 0x7F) | FLAG_CONFIGURE_V2, sc, width as i32, height as i32, serial)
                } else {
                    (KIND_CONFIGURE, 0, 0, width as i32, height as i32, flags)
                }
            }
            UiEvent::Focus { focused } => (KIND_FOCUS, if focused { 1 } else { 0 }, 0, 0, 0, 0),
            UiEvent::Theme { dark } => (KIND_THEME, if dark { 1 } else { 0 }, 0, 0, 0, 0),
            UiEvent::Close => (KIND_CLOSE, 0, 0, 0, 0, 0),
            UiEvent::PointerLeave => (KIND_POINTER_LEAVE, 0, 0, 0, 0, 0),
            UiEvent::Text { .. } => return None,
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
        Some(out)
    }

    /// Decode a 16-byte record (v1 or v2); returns `None` for unknown kinds or invalid UTF-8 `Text`.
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
                if (flags & FLAG_CONFIGURE_V2) != 0 {
                    let scale_pct = if code == 0 { 100 } else { code };
                    Some(UiEvent::Configure { width: a as u32, height: b as u32, flags: u32::from(flags & 0x7F), serial: extra, scale_pct })
                } else {
                    Some(UiEvent::Configure { width: a as u32, height: b as u32, flags: extra, serial: 0, scale_pct: 100 })
                }
            }
            KIND_FOCUS => Some(UiEvent::Focus { focused: flags != 0 }),
            KIND_THEME => Some(UiEvent::Theme { dark: flags != 0 }),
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
    fn roundtrip_all_ui_events_v2() {
        let cases = [
            UiEvent::Key { usage: 0x04, pressed: true, repeat: false, mods: MOD_CTRL | MOD_SHIFT, ch: 'A' as u32 },
            UiEvent::Key { usage: 0x2A, pressed: true, repeat: true, mods: 0, ch: 0 },
            UiEvent::PointerMove { x: -12, y: 420, mods: MOD_ALT },
            UiEvent::PointerButton { button: BTN_BACK, pressed: true, x: 100, y: 200, mods: MOD_SUPER },
            UiEvent::PointerButton { button: BTN_FORWARD, pressed: false, x: 100, y: 200, mods: 0 },
            UiEvent::PointerWheel { dx: 0, dy: -3, dx_120: 15, dy_120: -360, mods: 0 },
            UiEvent::Configure { width: 1280, height: 800, flags: 0b11, serial: 42, scale_pct: 150 },
            UiEvent::Focus { focused: true },
            UiEvent::Theme { dark: true },
            UiEvent::Close,
            UiEvent::PointerLeave,
            UiEvent::text("éñü").unwrap(),
        ];
        for ev in cases {
            let enc = ev.encode();
            assert_eq!(UiEvent::decode(&enc), Some(ev));
        }
        assert_eq!(UiEvent::text("éñü").unwrap().text_str(), Some("éñü"));
        assert_eq!(UiEvent::decode(&[0u8; RECORD_SIZE]), None);
        assert_eq!(UiEvent::decode(&[99u8; RECORD_SIZE]), None);
    }

    #[test]
    fn v1_compatibility_and_hostile_text_rejection() {
        let cfg = UiEvent::Configure { width: 1024, height: 768, flags: 0b1011, serial: 99, scale_pct: 200 };
        let v1_bytes = cfg.encode_for(EVENT_RING_VERSION_V1).unwrap();
        assert_eq!(
            UiEvent::decode(&v1_bytes),
            Some(UiEvent::Configure { width: 1024, height: 768, flags: 0b1011, serial: 0, scale_pct: 100 })
        );
        assert_eq!(UiEvent::text("é").unwrap().encode_for(EVENT_RING_VERSION_V1), None);

        // Hostile Text records: zero length, length > 14, invalid UTF-8 bytes must all decode to None.
        let mut bad_zero = [0u8; RECORD_SIZE];
        bad_zero[0] = KIND_TEXT;
        bad_zero[1] = 0;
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
