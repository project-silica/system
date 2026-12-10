//! Linux evdev event translation and frame coalescing for `virtio-input`.
//!
//! Pure state machine: takes raw `(ev_type, code, value)` tuples from the
//! virtio event queue, coalesces per-frame relative motion, wheel deltas,
//! and normalized absolute coordinates across `EV_SYN` (`SYN_REPORT`)
//! boundaries, and emits [`silica_input::Event`] values.

use silica_input::{Event, normalize_abs};
use silica_protocols::input::device::Kind;

use crate::keys;

/// Virtio input config selectors (virtio 1.2, section 5.8.4).
pub const CFG_ID_NAME: u8 = 0x01;
pub const CFG_EV_BITS: u8 = 0x11;
pub const CFG_ABS_INFO: u8 = 0x12;

/// Linux evdev event types (`input-event-codes.h`).
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

/// `EV_SYN` codes.
pub const SYN_REPORT: u16 = 0x00;
pub const SYN_DROPPED: u16 = 0x03;

/// `EV_REL` axis codes.
pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;

/// `EV_ABS` axis codes.
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

/// Raw `[min, max]` range reported by `VIRTIO_INPUT_CFG_ABS_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxisRange {
    pub min: i32,
    pub max: i32,
}

impl AxisRange {
    /// Default QEMU virtio-tablet coordinate range when `ABS_INFO` is absent
    /// or degenerate.
    pub const DEFAULT: Self = Self { min: 0, max: 32_767 };

    /// Construct a validated range, falling back to [`Self::DEFAULT`] when
    /// `max <= min`.
    pub const fn new(min: i32, max: i32) -> Self {
        if max > min { Self { min, max } } else { Self::DEFAULT }
    }
}

/// Event capability summary probed from `VIRTIO_INPUT_CFG_EV_BITS`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// At least one keyboard keycode (`keys::usage(code).is_some()`) is advertised.
    pub has_keys: bool,
    /// At least one pointer button (`BTN_LEFT..=BTN_EXTRA`) is advertised.
    pub has_buttons: bool,
    /// Relative X or Y axis (`REL_X` / `REL_Y`) is advertised.
    pub has_rel_xy: bool,
    /// Any relative axis (including scroll wheel) is advertised.
    pub has_any_rel: bool,
    /// Absolute X or Y axis (`ABS_X` / `ABS_Y`) is advertised.
    pub has_abs_xy: bool,
}

/// Whether `bit` is set in a virtio `EV_BITS` bitmap.
pub fn bitmap_has(bitmap: &[u8], bit: u16) -> bool {
    let byte = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    bitmap.get(byte).is_some_and(|b| b & mask != 0)
}

/// Classify a virtio-input device into `silica.input.Device::Kind`.
///
/// Devices that advertise only keyboard keys (or expose no config bitmaps)
/// stay `Kind::Keyboard` so keyboard-only clients and tests behave unchanged.
/// Tablets that also expose `REL_WHEEL` classify as `Kind::Tablet`.
pub const fn classify(caps: Capabilities) -> Kind {
    let has_pointer = caps.has_abs_xy || caps.has_rel_xy || caps.has_buttons || caps.has_any_rel;
    if caps.has_keys && has_pointer {
        Kind::Composite
    } else if caps.has_abs_xy {
        Kind::Tablet
    } else if has_pointer {
        Kind::Pointer
    } else {
        Kind::Keyboard
    }
}

/// Stateful evdev-to-`silica_input::Event` translator and `EV_SYN` coalescer.
#[derive(Debug)]
pub struct Translator {
    abs_x_range: AxisRange,
    abs_y_range: AxisRange,
    rel_dx: i32,
    rel_dy: i32,
    rel_dirty: bool,
    wheel_dx: i32,
    wheel_dy: i32,
    wheel_dirty: bool,
    /// Last normalized absolute coordinates; preserved across single-axis updates.
    abs_x: u16,
    abs_y: u16,
    abs_dirty: bool,
}

impl Translator {
    pub const fn new(abs_x_range: AxisRange, abs_y_range: AxisRange) -> Self {
        Self {
            abs_x_range,
            abs_y_range,
            rel_dx: 0,
            rel_dy: 0,
            rel_dirty: false,
            wheel_dx: 0,
            wheel_dy: 0,
            wheel_dirty: false,
            abs_x: 0,
            abs_y: 0,
            abs_dirty: false,
        }
    }

    /// Feed one raw 8-byte virtio-input event, invoking `emit` for each
    /// resulting `silica_input::Event`.
    pub fn feed(&mut self, ev_type: u16, code: u16, value: u32, mut emit: impl FnMut(Event)) {
        match ev_type {
            EV_KEY => {
                // Drop key repeats (`value >= 2`) and invalid values.
                if value > 1 {
                    return;
                }
                let down = value == 1;
                if let Some(usage) = keys::usage(code) {
                    emit(Event::Key { usage, down });
                } else if let Some(btn) = keys::button(code) {
                    // Flush any accumulated pointer motion in this frame before
                    // delivering the button edge so clicks land at the new position.
                    self.flush_motion(&mut emit);
                    emit(Event::Button { code: btn, down });
                }
            }
            EV_REL => {
                let delta = value as i32;
                match code {
                    REL_X => {
                        self.rel_dx = self.rel_dx.saturating_add(delta);
                        self.rel_dirty = true;
                    }
                    REL_Y => {
                        self.rel_dy = self.rel_dy.saturating_add(delta);
                        self.rel_dirty = true;
                    }
                    REL_HWHEEL => {
                        self.wheel_dx = self.wheel_dx.saturating_add(delta);
                        self.wheel_dirty = true;
                    }
                    REL_WHEEL => {
                        self.wheel_dy = self.wheel_dy.saturating_add(delta);
                        self.wheel_dirty = true;
                    }
                    _ => {}
                }
            }
            EV_ABS => match code {
                ABS_X => {
                    self.abs_x = normalize_abs(value as i32, self.abs_x_range.min, self.abs_x_range.max);
                    self.abs_dirty = true;
                }
                ABS_Y => {
                    self.abs_y = normalize_abs(value as i32, self.abs_y_range.min, self.abs_y_range.max);
                    self.abs_dirty = true;
                }
                _ => {}
            },
            EV_SYN => match code {
                SYN_REPORT => {
                    self.flush_motion(&mut emit);
                    self.flush_wheel(&mut emit);
                }
                SYN_DROPPED => {
                    self.rel_dx = 0;
                    self.rel_dy = 0;
                    self.rel_dirty = false;
                    self.wheel_dx = 0;
                    self.wheel_dy = 0;
                    self.wheel_dirty = false;
                    self.abs_dirty = false;
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn flush_motion(&mut self, emit: &mut impl FnMut(Event)) {
        if self.rel_dirty {
            let dx = clamp_i16(self.rel_dx);
            let dy = clamp_i16(self.rel_dy);
            self.rel_dx = 0;
            self.rel_dy = 0;
            self.rel_dirty = false;
            if dx != 0 || dy != 0 {
                emit(Event::RelMotion { dx, dy });
            }
        }
        if self.abs_dirty {
            self.abs_dirty = false;
            emit(Event::AbsMotion { x: self.abs_x, y: self.abs_y });
        }
    }

    fn flush_wheel(&mut self, emit: &mut impl FnMut(Event)) {
        if self.wheel_dirty {
            let dx = clamp_i16(self.wheel_dx);
            let dy = clamp_i16(self.wheel_dy);
            self.wheel_dx = 0;
            self.wheel_dy = 0;
            self.wheel_dirty = false;
            if dx != 0 || dy != 0 {
                emit(Event::Wheel { dx, dy });
            }
        }
    }
}

const fn clamp_i16(v: i32) -> i16 {
    if v < i16::MIN as i32 {
        i16::MIN
    } else if v > i16::MAX as i32 {
        i16::MAX
    } else {
        v as i16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed-capacity `no_std` event sink for unit tests.
    struct Collector {
        events: [Event; 16],
        len: usize,
    }

    impl Collector {
        const fn new() -> Self {
            Self { events: [Event::Key { usage: 0, down: false }; 16], len: 0 }
        }

        fn push(&mut self, ev: Event) {
            assert!(self.len < self.events.len(), "collector overflow");
            self.events[self.len] = ev;
            self.len += 1;
        }

        fn slice(&self) -> &[Event] {
            &self.events[..self.len]
        }

        fn clear(&mut self) {
            self.len = 0;
        }
    }

    #[test]
    fn key_press_release_repeat_and_unknown_codes() {
        let mut tr = Translator::new(AxisRange::DEFAULT, AxisRange::DEFAULT);
        let mut out = Collector::new();

        // Press 'a' (30), repeat 'a' (dropped), release 'a'.
        tr.feed(EV_KEY, 30, 1, |e| out.push(e));
        tr.feed(EV_KEY, 30, 2, |e| out.push(e));
        tr.feed(EV_KEY, 30, 3, |e| out.push(e));
        tr.feed(EV_KEY, 30, u32::MAX, |e| out.push(e));
        tr.feed(EV_KEY, 30, 0, |e| out.push(e));

        // Modifiers, arrow, and function key.
        tr.feed(EV_KEY, 42, 1, |e| out.push(e)); // Left Shift
        tr.feed(EV_KEY, 103, 1, |e| out.push(e)); // Up Arrow
        tr.feed(EV_KEY, 88, 1, |e| out.push(e)); // F12

        // Unknown / out-of-range keycodes safely ignored.
        tr.feed(EV_KEY, 0, 1, |e| out.push(e));
        tr.feed(EV_KEY, 250, 1, |e| out.push(e));
        tr.feed(EV_KEY, u16::MAX, 1, |e| out.push(e));

        assert_eq!(
            out.slice(),
            &[
                Event::Key { usage: 0x04, down: true },
                Event::Key { usage: 0x04, down: false },
                Event::Key { usage: 0xE1, down: true },
                Event::Key { usage: 0x52, down: true },
                Event::Key { usage: 0x45, down: true },
            ]
        );
    }

    #[test]
    fn relative_pointer_and_wheel_coalesce_across_syn_report() {
        let mut tr = Translator::new(AxisRange::DEFAULT, AxisRange::DEFAULT);
        let mut out = Collector::new();

        // Multiple REL_X, REL_Y, REL_WHEEL, REL_HWHEEL before SYN_REPORT coalesce.
        tr.feed(EV_REL, REL_X, 10, |e| out.push(e));
        tr.feed(EV_REL, REL_X, (-3i32) as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_Y, (-5i32) as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_Y, (-7i32) as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_WHEEL, 2, |e| out.push(e));
        tr.feed(EV_REL, REL_HWHEEL, (-1i32) as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_WHEEL, 1, |e| out.push(e));
        // Nothing emitted before SYN_REPORT.
        assert!(out.slice().is_empty());

        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::RelMotion { dx: 7, dy: -12 }, Event::Wheel { dx: -1, dy: 3 }]);

        // Cancelling deltas emit nothing on SYN_REPORT.
        out.clear();
        tr.feed(EV_REL, REL_X, 5, |e| out.push(e));
        tr.feed(EV_REL, REL_X, (-5i32) as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_WHEEL, 2, |e| out.push(e));
        tr.feed(EV_REL, REL_WHEEL, (-2i32) as u32, |e| out.push(e));
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert!(out.slice().is_empty());

        // Extreme / saturating deltas clamp cleanly to i16::MIN..=i16::MAX.
        tr.feed(EV_REL, REL_X, i32::MAX as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_X, i32::MAX as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_Y, i32::MIN as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_Y, i32::MIN as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_WHEEL, i32::MAX as u32, |e| out.push(e));
        tr.feed(EV_REL, REL_HWHEEL, i32::MIN as u32, |e| out.push(e));
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::RelMotion { dx: i16::MAX, dy: i16::MIN }, Event::Wheel { dx: i16::MIN, dy: i16::MAX }]);

        // SYN_DROPPED discards in-flight relative and wheel deltas.
        out.clear();
        tr.feed(EV_REL, REL_X, 20, |e| out.push(e));
        tr.feed(EV_REL, REL_WHEEL, 4, |e| out.push(e));
        tr.feed(EV_SYN, SYN_DROPPED, 0, |e| out.push(e));
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert!(out.slice().is_empty());
    }

    #[test]
    fn absolute_tablet_normalization_single_axis_and_hostile_ranges() {
        // Custom range including negative min and clamping.
        let mut tr = Translator::new(AxisRange::new(0, 1000), AxisRange::new(-500, 500));
        let mut out = Collector::new();

        tr.feed(EV_ABS, ABS_X, 500, |e| out.push(e));
        tr.feed(EV_ABS, ABS_Y, 0, |e| out.push(e));
        assert!(out.slice().is_empty());
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::AbsMotion { x: 16383, y: 16383 }]);

        // Single-axis update preserves the unchanged axis.
        out.clear();
        tr.feed(EV_ABS, ABS_X, 1000, |e| out.push(e));
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::AbsMotion { x: 32767, y: 16383 }]);

        // Out-of-range raw coordinates clamp cleanly to 0..=32767.
        out.clear();
        tr.feed(EV_ABS, ABS_X, (-999i32) as u32, |e| out.push(e));
        tr.feed(EV_ABS, ABS_Y, 9999, |e| out.push(e));
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::AbsMotion { x: 0, y: 32767 }]);

        // AxisRange::new rejects zero and inverted ranges by falling back to DEFAULT.
        assert_eq!(AxisRange::new(0, 0), AxisRange::DEFAULT);
        assert_eq!(AxisRange::new(100, 100), AxisRange::DEFAULT);
        assert_eq!(AxisRange::new(500, -500), AxisRange::DEFAULT);
        assert_eq!(AxisRange::new(i32::MAX, i32::MIN), AxisRange::DEFAULT);

        // Even a directly constructed degenerate/inverted AxisRange never divides by zero or panics.
        let mut hostile = Translator::new(AxisRange { min: 42, max: 42 }, AxisRange { min: 1000, max: -1000 });
        out.clear();
        hostile.feed(EV_ABS, ABS_X, 42, |e| out.push(e));
        hostile.feed(EV_ABS, ABS_Y, 0, |e| out.push(e));
        hostile.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::AbsMotion { x: 0, y: 0 }]);

        // Full i32 span [i32::MIN, i32::MAX] normalizes without overflow.
        let mut full_i32 = Translator::new(AxisRange::new(i32::MIN, i32::MAX), AxisRange::new(i32::MIN, i32::MAX));
        out.clear();
        full_i32.feed(EV_ABS, ABS_X, i32::MIN as u32, |e| out.push(e));
        full_i32.feed(EV_ABS, ABS_Y, i32::MAX as u32, |e| out.push(e));
        full_i32.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::AbsMotion { x: 0, y: 32767 }]);
    }

    #[test]
    fn mouse_buttons_flush_motion_and_encode_cleanly() {
        let mut tr = Translator::new(AxisRange::DEFAULT, AxisRange::DEFAULT);
        let mut out = Collector::new();

        // Accumulated relative motion flushes BEFORE button press so clicks land at the new position.
        tr.feed(EV_REL, REL_X, 4, |e| out.push(e));
        tr.feed(EV_REL, REL_Y, (-2i32) as u32, |e| out.push(e));
        tr.feed(EV_KEY, keys::EV_BTN_LEFT, 1, |e| out.push(e));
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert_eq!(out.slice(), &[Event::RelMotion { dx: 4, dy: -2 }, Event::Button { code: silica_input::BTN_LEFT, down: true }]);

        // Press all 5 standard buttons, verify wire round-trip and button-state bitmask tracking.
        let buttons = [
            (keys::EV_BTN_LEFT, silica_input::BTN_LEFT),
            (keys::EV_BTN_RIGHT, silica_input::BTN_RIGHT),
            (keys::EV_BTN_MIDDLE, silica_input::BTN_MIDDLE),
            (keys::EV_BTN_SIDE, silica_input::BTN_BACK),
            (keys::EV_BTN_EXTRA, silica_input::BTN_FORWARD),
        ];
        let mut mask = 0u8;
        out.clear();
        for &(ev_code, _) in &buttons {
            tr.feed(EV_KEY, ev_code, 1, |e| out.push(e));
            // Repeats on buttons are dropped.
            tr.feed(EV_KEY, ev_code, 2, |e| out.push(e));
        }
        assert_eq!(out.slice().len(), 5);
        for (&ev, &(_, expected_btn)) in out.slice().iter().zip(&buttons) {
            let encoded = ev.encode();
            assert_eq!(encoded[7], silica_input::TAG_BUTTON);
            assert_eq!(Event::decode(encoded), Some(Event::Button { code: expected_btn, down: true }));
            mask |= 1u8 << (expected_btn - 1);
        }
        assert_eq!(mask, 0b0001_1111);

        // Releasing each button clears its bit in the button bitmask.
        out.clear();
        for &(ev_code, _) in &buttons {
            tr.feed(EV_KEY, ev_code, 0, |e| out.push(e));
        }
        for &ev in out.slice() {
            let Event::Button { code, down } = ev else { panic!("expected button event") };
            assert!(!down);
            mask &= !(1u8 << (code - 1));
        }
        assert_eq!(mask, 0);
    }

    #[test]
    fn hostile_and_unknown_evdev_events_never_panic() {
        let mut tr = Translator::new(AxisRange::DEFAULT, AxisRange::DEFAULT);
        let mut out = Collector::new();

        for ev_type in [0x04u16, 0x05, 0x11, 0x12, 0x7FFF, u16::MAX] {
            for code in [0u16, 1, 0x110, 0x7FFF, u16::MAX] {
                for value in [0u32, 1, 2, i32::MAX as u32, i32::MIN as u32, u32::MAX] {
                    tr.feed(ev_type, code, value, |e| out.push(e));
                }
            }
        }
        // Unknown sub-codes under known types.
        tr.feed(EV_SYN, 0xFF, u32::MAX, |e| out.push(e));
        tr.feed(EV_REL, 0xFF, u32::MAX, |e| out.push(e));
        tr.feed(EV_ABS, 0xFF, u32::MAX, |e| out.push(e));
        tr.feed(EV_SYN, SYN_REPORT, 0, |e| out.push(e));
        assert!(out.slice().is_empty());
    }

    #[test]
    fn capability_bitmap_and_device_classification() {
        assert!(!bitmap_has(&[], 0));
        assert!(!bitmap_has(&[0xFF], 8));
        assert!(bitmap_has(&[0b0000_0001], 0));
        assert!(bitmap_has(&[0b1000_0000], 7));
        let mut bits = [0u8; 36];
        bits[(keys::EV_BTN_LEFT / 8) as usize] = 1 << (keys::EV_BTN_LEFT % 8);
        assert!(bitmap_has(&bits, keys::EV_BTN_LEFT));
        assert!(!bitmap_has(&bits, keys::EV_BTN_RIGHT));

        assert_eq!(classify(Capabilities::default()), Kind::Keyboard);
        assert_eq!(classify(Capabilities { has_keys: true, ..Capabilities::default() }), Kind::Keyboard);
        assert_eq!(classify(Capabilities { has_rel_xy: true, has_buttons: true, ..Capabilities::default() }), Kind::Pointer);
        assert_eq!(classify(Capabilities { has_any_rel: true, ..Capabilities::default() }), Kind::Pointer);
        assert_eq!(
            classify(Capabilities { has_abs_xy: true, has_any_rel: true, has_buttons: true, ..Capabilities::default() }),
            Kind::Tablet
        );
        assert_eq!(classify(Capabilities { has_keys: true, has_rel_xy: true, ..Capabilities::default() }), Kind::Composite);
        assert_eq!(classify(Capabilities { has_keys: true, has_abs_xy: true, ..Capabilities::default() }), Kind::Composite);
    }
}
