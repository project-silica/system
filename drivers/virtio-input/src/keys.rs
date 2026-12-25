pub const EV_BTN_LEFT: u16 = 0x110;
pub const EV_BTN_RIGHT: u16 = 0x111;
pub const EV_BTN_MIDDLE: u16 = 0x112;
pub const EV_BTN_SIDE: u16 = 0x113;
pub const EV_BTN_EXTRA: u16 = 0x114;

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

pub fn usage(code: u16) -> Option<u16> {
    const ROWS: [(u16, &[u8]); 3] = [(16, b"qwertyuiop"), (30, b"asdfghjkl"), (44, b"zxcvbnm")];
    for (first, letters) in ROWS {
        if let Some(i) = code.checked_sub(first).filter(|i| (*i as usize) < letters.len()) {
            return Some(0x04 + (letters[i as usize] - b'a') as u16);
        }
    }
    Some(match code {
        1 => 0x29,
        2..=10 => code + 0x1C,
        11 => 0x27,
        12 => 0x2D,
        13 => 0x2E,
        14 => 0x2A,
        15 => 0x2B,
        26 => 0x2F,
        27 => 0x30,
        28 => 0x28,
        29 => 0xE0,
        39 => 0x33,
        40 => 0x34,
        41 => 0x35,
        42 => 0xE1,
        43 => 0x31,
        51 => 0x36,
        52 => 0x37,
        53 => 0x38,
        54 => 0xE5,
        56 => 0xE2,
        57 => 0x2C,
        58 => 0x39,
        59..=68 => code - 59 + 0x3A,
        87 => 0x44,
        88 => 0x45,
        97 => 0xE4,
        100 => 0xE6,
        102 => 0x4A,
        103 => 0x52,
        104 => 0x4B,
        105 => 0x50,
        106 => 0x4F,
        107 => 0x4D,
        108 => 0x51,
        109 => 0x4E,
        110 => 0x49,
        111 => 0x4C,
        125 => 0xE3,
        126 => 0xE7,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_and_digits_map_to_hid_usages() {
        let mut seen = [false; 26];
        for (start, row) in [(16u16, b"qwertyuiop".as_slice()), (30, b"asdfghjkl"), (44, b"zxcvbnm")] {
            for (i, &ch) in row.iter().enumerate() {
                let expected = 0x04 + (ch - b'a') as u16;
                assert_eq!(usage(start + i as u16), Some(expected));
                seen[(ch - b'a') as usize] = true;
            }
        }
        assert!(seen.iter().all(|&present| present));

        for d in 1u16..=9 {
            assert_eq!(usage(d + 1), Some(0x1D + d));
        }
        assert_eq!(usage(11), Some(0x27));
    }

    #[test]
    fn modifiers_arrows_navigation_and_function_keys_map_correctly() {
        assert_eq!(usage(29), Some(0xE0));
        assert_eq!(usage(42), Some(0xE1));
        assert_eq!(usage(56), Some(0xE2));
        assert_eq!(usage(125), Some(0xE3));
        assert_eq!(usage(97), Some(0xE4));
        assert_eq!(usage(54), Some(0xE5));
        assert_eq!(usage(100), Some(0xE6));
        assert_eq!(usage(126), Some(0xE7));

        assert_eq!(usage(103), Some(0x52));
        assert_eq!(usage(108), Some(0x51));
        assert_eq!(usage(105), Some(0x50));
        assert_eq!(usage(106), Some(0x4F));
        assert_eq!(usage(102), Some(0x4A));
        assert_eq!(usage(107), Some(0x4D));
        assert_eq!(usage(104), Some(0x4B));
        assert_eq!(usage(109), Some(0x4E));
        assert_eq!(usage(110), Some(0x49));
        assert_eq!(usage(111), Some(0x4C));

        for f in 0u16..10 {
            assert_eq!(usage(59 + f), Some(0x3A + f));
        }
        assert_eq!(usage(87), Some(0x44));
        assert_eq!(usage(88), Some(0x45));

        assert_eq!(usage(1), Some(0x29));
        assert_eq!(usage(14), Some(0x2A));
        assert_eq!(usage(15), Some(0x2B));
        assert_eq!(usage(28), Some(0x28));
        assert_eq!(usage(57), Some(0x2C));
        assert_eq!(usage(58), Some(0x39));
    }

    #[test]
    fn pointer_buttons_and_unknown_codes_are_clean_and_disjoint() {
        assert_eq!(button(EV_BTN_LEFT), Some(silica_input::BTN_LEFT));
        assert_eq!(button(EV_BTN_RIGHT), Some(silica_input::BTN_RIGHT));
        assert_eq!(button(EV_BTN_MIDDLE), Some(silica_input::BTN_MIDDLE));
        assert_eq!(button(EV_BTN_SIDE), Some(silica_input::BTN_BACK));
        assert_eq!(button(EV_BTN_EXTRA), Some(silica_input::BTN_FORWARD));

        assert_eq!(button(0), None);
        assert_eq!(button(EV_BTN_LEFT - 1), None);
        assert_eq!(button(EV_BTN_EXTRA + 1), None);
        assert_eq!(button(u16::MAX), None);

        for unknown in [0u16, 69, 86, 89, 127, 255, EV_BTN_LEFT, u16::MAX] {
            assert_eq!(usage(unknown), None);
        }

        for code in 0u16..=u16::MAX {
            assert!(!(usage(code).is_some() && button(code).is_some()));
        }
    }
}
