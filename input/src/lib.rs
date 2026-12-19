//! Shared input device class codec (`silica.input.Device` v3).
//!
//! Encodes and decodes the 8-byte tagged event records carried through a
//! `silica.input.Device` shared-memory ring (`RING_RECORDS = 256` in one
//! 4 KiB frame). Byte 7 is the record tag; tag `0` is identical to the v1/v2
//! keyboard record layout so existing keyboard-only clients decode unchanged.
#![no_std]
#![forbid(unsafe_code)]

pub use silica_protocols::input::device as protocol;

/// Number of 8-byte records in a standard 4 KiB `silica.input.Device` ring.
pub const RING_RECORDS: u32 = 256;
/// Number of 8-byte records in a v4 16 KiB high-rate `silica.input.Device` ring.
pub const RING_RECORDS_LARGE: u32 = 1024;

/// Record tag values in byte 7 of each 8-byte ring slot.
pub const TAG_KEY: u8 = 0;
pub const TAG_REL_MOTION: u8 = 1;
pub const TAG_ABS_MOTION: u8 = 2;
pub const TAG_BUTTON: u8 = 3;
pub const TAG_WHEEL: u8 = 4;
pub const TAG_TOUCH: u8 = 5;
pub const TAG_GESTURE: u8 = 6;
pub const TAG_GAMEPAD: u8 = 7;

/// Standard pointer button indices carried in [`Event::Button`].
pub const BTN_LEFT: u16 = 1;
pub const BTN_RIGHT: u16 = 2;
pub const BTN_MIDDLE: u16 = 3;
pub const BTN_BACK: u16 = 4;
pub const BTN_FORWARD: u16 = 5;

/// A single decoded input event from a `silica.input.Device` ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// USB HID keyboard usage (page 7: 0x04 = A, 0x28 = Enter, 0xE0..=0xE7 modifiers).
    Key { usage: u16, down: bool },
    /// Relative pointer motion in device counts.
    RelMotion { dx: i16, dy: i16 },
    /// Absolute pointer position normalized to `0..=32767` along each axis.
    AbsMotion { x: u16, y: u16 },
    /// Pointer button press or release (`BTN_LEFT`, `BTN_RIGHT`, ...).
    Button { code: u16, down: bool },
    /// Scroll wheel delta (`dy > 0` scrolls up, `dx > 0` scrolls right).
    Wheel { dx: i16, dy: i16 },
    /// Multi-touch contact event (`phase`: 0 down, 1 move, 2 up, 3 cancel) (v4).
    Touch { slot: u8, phase: u8, x: u16, y: u16 },
    /// Multi-finger trackpad gesture (`kind`: 1 pinch, 2 pan, 3 rotate) (v4).
    Gesture { kind: u8, fingers: u8, dx: i16, dy: i16 },
    /// Gamepad button or axis report (v4).
    Gamepad { code: u16, value: i16 },
}

impl Event {
    /// Encode this event into an 8-byte ring record.
    pub const fn encode(self) -> [u8; 8] {
        match self {
            Event::Key { usage, down } => {
                let [lo, hi] = usage.to_le_bytes();
                [lo, hi, down as u8, 0, 0, 0, 0, TAG_KEY]
            }
            Event::RelMotion { dx, dy } => {
                let [x0, x1] = dx.to_le_bytes();
                let [y0, y1] = dy.to_le_bytes();
                [x0, x1, y0, y1, 0, 0, 0, TAG_REL_MOTION]
            }
            Event::AbsMotion { x, y } => {
                let [x0, x1] = x.to_le_bytes();
                let [y0, y1] = y.to_le_bytes();
                [x0, x1, y0, y1, 0, 0, 0, TAG_ABS_MOTION]
            }
            Event::Button { code, down } => {
                let [lo, hi] = code.to_le_bytes();
                [lo, hi, down as u8, 0, 0, 0, 0, TAG_BUTTON]
            }
            Event::Wheel { dx, dy } => {
                let [x0, x1] = dx.to_le_bytes();
                let [y0, y1] = dy.to_le_bytes();
                [x0, x1, y0, y1, 0, 0, 0, TAG_WHEEL]
            }
            Event::Touch { slot, phase, x, y } => {
                let [x0, x1] = x.to_le_bytes();
                let [y0, y1] = y.to_le_bytes();
                [slot, phase, x0, x1, y0, y1, 0, TAG_TOUCH]
            }
            Event::Gesture { kind, fingers, dx, dy } => {
                let [x0, x1] = dx.to_le_bytes();
                let [y0, y1] = dy.to_le_bytes();
                [kind, fingers, x0, x1, y0, y1, 0, TAG_GESTURE]
            }
            Event::Gamepad { code, value } => {
                let [c0, c1] = code.to_le_bytes();
                let [v0, v1] = value.to_le_bytes();
                [c0, c1, v0, v1, 0, 0, 0, TAG_GAMEPAD]
            }
        }
    }

    /// Decode an 8-byte ring record totally (returns `None` for unknown tags).
    pub const fn decode(raw: [u8; 8]) -> Option<Event> {
        let a = u16::from_le_bytes([raw[0], raw[1]]);
        let b = u16::from_le_bytes([raw[2], raw[3]]);
        let c = u16::from_le_bytes([raw[4], raw[5]]);
        match raw[7] {
            TAG_KEY => Some(Event::Key { usage: a, down: raw[2] != 0 }),
            TAG_REL_MOTION => Some(Event::RelMotion { dx: a as i16, dy: b as i16 }),
            TAG_ABS_MOTION => Some(Event::AbsMotion { x: if a > 32767 { 32767 } else { a }, y: if b > 32767 { 32767 } else { b } }),
            TAG_BUTTON => Some(Event::Button { code: a, down: raw[2] != 0 }),
            TAG_WHEEL => Some(Event::Wheel { dx: a as i16, dy: b as i16 }),
            TAG_TOUCH => Some(Event::Touch {
                slot: raw[0],
                phase: raw[1],
                x: if b > 32767 { 32767 } else { b },
                y: if c > 32767 { 32767 } else { c },
            }),
            TAG_GESTURE => Some(Event::Gesture { kind: raw[0], fingers: raw[1], dx: b as i16, dy: c as i16 }),
            TAG_GAMEPAD => Some(Event::Gamepad { code: a, value: b as i16 }),
            _ => None,
        }
    }
}

/// Normalize a raw absolute coordinate in `[min, max]` into `0..=32767`.
pub fn normalize_abs(value: i32, min: i32, max: i32) -> u16 {
    if max <= min {
        return 0;
    }
    let clamped = value.clamp(min, max) as i64 - min as i64;
    let span = max as i64 - min as i64;
    ((clamped * 32767) / span).clamp(0, 32767) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_record_matches_v1_v2_wire_layout() {
        let raw = Event::Key { usage: 0x04, down: true }.encode();
        assert_eq!(raw, [0x04, 0x00, 1, 0, 0, 0, 0, 0]);
        assert_eq!(Event::decode(raw), Some(Event::Key { usage: 0x04, down: true }));
    }

    #[test]
    fn all_event_variants_round_trip_and_unknown_tag_returns_none() {
        let cases = [
            Event::Key { usage: 0x28, down: false },
            Event::RelMotion { dx: -12, dy: 340 },
            Event::AbsMotion { x: 16384, y: 32767 },
            Event::Button { code: BTN_RIGHT, down: true },
            Event::Wheel { dx: -1, dy: 3 },
            Event::Touch { slot: 2, phase: 1, x: 12000, y: 24000 },
            Event::Gesture { kind: 1, fingers: 2, dx: -40, dy: 80 },
            Event::Gamepad { code: 0x130, value: -16384 },
        ];
        for ev in cases {
            assert_eq!(Event::decode(ev.encode()), Some(ev));
        }
        assert_eq!(Event::decode([0, 0, 0, 0, 0, 0, 0, 0xFF]), None);
        // Out-of-range absolute coordinate clamps cleanly to 32767.
        assert_eq!(Event::decode([0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, TAG_ABS_MOTION]), Some(Event::AbsMotion { x: 32767, y: 32767 }));
    }

    #[test]
    fn normalize_abs_handles_bounds_and_degenerate_ranges() {
        assert_eq!(normalize_abs(0, 0, 32767), 0);
        assert_eq!(normalize_abs(32767, 0, 32767), 32767);
        assert_eq!(normalize_abs(500, 0, 1000), 16383);
        assert_eq!(normalize_abs(-10, 0, 1000), 0);
        assert_eq!(normalize_abs(5000, 0, 1000), 32767);
        assert_eq!(normalize_abs(10, 10, 10), 0);
    }
}
