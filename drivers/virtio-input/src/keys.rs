//! Linux's key and pointer-button codes (which virtio input devices speak)
//! to Silica's `silica.input.Device` v3 codes: USB HID keyboard usages
//! (page 7) and standard pointer button indices (`silica_input::BTN_*`).

/// Linux evdev pointer button codes (`input-event-codes.h`).
pub const EV_BTN_LEFT: u16 = 0x110;
pub const EV_BTN_RIGHT: u16 = 0x111;
pub const EV_BTN_MIDDLE: u16 = 0x112;
pub const EV_BTN_SIDE: u16 = 0x113;
pub const EV_BTN_EXTRA: u16 = 0x114;

/// Map a Linux evdev pointer button code to a `silica_input::BTN_*` index.
pub const fn button(code: u16) -> Option<u16> {
    match code {
        EV_BTN_LEFT => Some(silica_input::BTN_LEFT),
        EV_BTN_RIGHT => Some(silica_input::BTN_RIGHT),
        EV_BTN_MIDDLE => Some(silica_input::BTN_MIDDLE),
        EV_BTN_SIDE => Some(silica_input::BTN_BACK),
        EV_BTN_EXTRA => Some(silica_input::BTN_FORWARD),
        _ => None,
    }
}

/// The HID usage of Linux key code `code`, for the keys a keyboard has.
pub fn usage(code: u16) -> Option<u16> {
    // Letters in Linux's (keyboard row) order.
    const ROWS: [(u16, &[u8]); 3] = [(16, b"qwertyuiop"), (30, b"asdfghjkl"), (44, b"zxcvbnm")];
    for (first, letters) in ROWS {
        if let Some(i) = code.checked_sub(first).filter(|i| (*i as usize) < letters.len()) {
            return Some(0x04 + (letters[i as usize] - b'a') as u16);
        }
    }
    Some(match code {
        1 => 0x29,                   // Escape
        2..=10 => code + 0x1C,       // 1 to 9
        11 => 0x27,                  // 0
        12 => 0x2D,                  // minus
        13 => 0x2E,                  // equal
        14 => 0x2A,                  // backspace
        15 => 0x2B,                  // tab
        26 => 0x2F,                  // [
        27 => 0x30,                  // ]
        28 => 0x28,                  // enter
        29 => 0xE0,                  // left control
        39 => 0x33,                  // ;
        40 => 0x34,                  // '
        41 => 0x35,                  // `
        42 => 0xE1,                  // left shift
        43 => 0x31,                  // backslash
        51 => 0x36,                  // ,
        52 => 0x37,                  // .
        53 => 0x38,                  // /
        54 => 0xE5,                  // right shift
        56 => 0xE2,                  // left alt
        57 => 0x2C,                  // space
        58 => 0x39,                  // caps lock
        59..=68 => code - 59 + 0x3A, // F1 to F10
        87 => 0x44,                  // F11
        88 => 0x45,                  // F12
        97 => 0xE4,                  // right control
        100 => 0xE6,                 // right alt
        102 => 0x4A,                 // home
        103 => 0x52,                 // up
        104 => 0x4B,                 // page up
        105 => 0x50,                 // left
        106 => 0x4F,                 // right
        107 => 0x4D,                 // end
        108 => 0x51,                 // down
        109 => 0x4E,                 // page down
        110 => 0x49,                 // insert
        111 => 0x4C,                 // delete
        125 => 0xE3,                 // left meta
        126 => 0xE7,                 // right meta
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_and_digits_map_to_hid_usages() {
        // Sample across all three QWERTY rows plus full alphabet coverage.
        let mut seen = [false; 26];
        for (start, row) in [(16u16, b"qwertyuiop".as_slice()), (30, b"asdfghjkl"), (44, b"zxcvbnm")] {
            for (i, &ch) in row.iter().enumerate() {
                let expected = 0x04 + (ch - b'a') as u16;
                assert_eq!(usage(start + i as u16), Some(expected));
                seen[(ch - b'a') as usize] = true;
            }
        }
        assert!(seen.iter().all(|&present| present));

        // Digits 1..=9 -> 0x1E..=0x26, 0 -> 0x27.
        for d in 1u16..=9 {
            assert_eq!(usage(d + 1), Some(0x1D + d));
        }
        assert_eq!(usage(11), Some(0x27));
    }

    #[test]
    fn modifiers_arrows_navigation_and_function_keys_map_correctly() {
        // Modifiers (HID 0xE0..=0xE7).
        assert_eq!(usage(29), Some(0xE0)); // Left Ctrl
        assert_eq!(usage(42), Some(0xE1)); // Left Shift
        assert_eq!(usage(56), Some(0xE2)); // Left Alt
        assert_eq!(usage(125), Some(0xE3)); // Left Meta
        assert_eq!(usage(97), Some(0xE4)); // Right Ctrl
        assert_eq!(usage(54), Some(0xE5)); // Right Shift
        assert_eq!(usage(100), Some(0xE6)); // Right Alt
        assert_eq!(usage(126), Some(0xE7)); // Right Meta

        // Arrows and navigation cluster.
        assert_eq!(usage(103), Some(0x52)); // Up
        assert_eq!(usage(108), Some(0x51)); // Down
        assert_eq!(usage(105), Some(0x50)); // Left
        assert_eq!(usage(106), Some(0x4F)); // Right
        assert_eq!(usage(102), Some(0x4A)); // Home
        assert_eq!(usage(107), Some(0x4D)); // End
        assert_eq!(usage(104), Some(0x4B)); // Page Up
        assert_eq!(usage(109), Some(0x4E)); // Page Down
        assert_eq!(usage(110), Some(0x49)); // Insert
        assert_eq!(usage(111), Some(0x4C)); // Delete

        // Function keys F1..=F12 -> 0x3A..=0x45.
        for f in 0u16..10 {
            assert_eq!(usage(59 + f), Some(0x3A + f));
        }
        assert_eq!(usage(87), Some(0x44)); // F11
        assert_eq!(usage(88), Some(0x45)); // F12

        // Core editing keys.
        assert_eq!(usage(1), Some(0x29)); // Escape
        assert_eq!(usage(14), Some(0x2A)); // Backspace
        assert_eq!(usage(15), Some(0x2B)); // Tab
        assert_eq!(usage(28), Some(0x28)); // Enter
        assert_eq!(usage(57), Some(0x2C)); // Space
        assert_eq!(usage(58), Some(0x39)); // Caps Lock
    }

    #[test]
    fn pointer_buttons_and_unknown_codes_are_clean_and_disjoint() {
        assert_eq!(button(EV_BTN_LEFT), Some(silica_input::BTN_LEFT));
        assert_eq!(button(EV_BTN_RIGHT), Some(silica_input::BTN_RIGHT));
        assert_eq!(button(EV_BTN_MIDDLE), Some(silica_input::BTN_MIDDLE));
        assert_eq!(button(EV_BTN_SIDE), Some(silica_input::BTN_BACK));
        assert_eq!(button(EV_BTN_EXTRA), Some(silica_input::BTN_FORWARD));

        // Adjacent / unknown button codes return None.
        assert_eq!(button(0), None);
        assert_eq!(button(EV_BTN_LEFT - 1), None);
        assert_eq!(button(EV_BTN_EXTRA + 1), None);
        assert_eq!(button(u16::MAX), None);

        // Unknown / out-of-range keycodes return None.
        for unknown in [0u16, 69, 86, 89, 127, 255, EV_BTN_LEFT, u16::MAX] {
            assert_eq!(usage(unknown), None);
        }

        // Keyboard usages and pointer buttons are strictly disjoint across all u16 codes.
        for code in 0u16..=u16::MAX {
            assert!(!(usage(code).is_some() && button(code).is_some()));
        }
    }
}
