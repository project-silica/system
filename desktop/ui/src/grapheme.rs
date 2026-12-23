//! Pure `#![no_std]` Unicode Extended Grapheme Cluster segmentation (UAX #29).
//!
//! Ensures cursor movement, text selection, Backspace, and Delete never split combining
//! diacritical marks, Arabic/Hebrew vowel points, Devanagari conjuncts/matras, Thai
//! stacked vowels/tone marks, CR+LF pairs, Regional Indicator flag pairs, or ZWJ sequences.

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gcb {
    Cr,
    Lf,
    Control,
    Extend,
    Zwj,
    RegionalIndicator,
    Prepend,
    SpacingMark,
    HangulL,
    HangulV,
    HangulT,
    HangulLv,
    HangulLvt,
    ExtPict,
    Other,
}

fn gcb(ch: char) -> Gcb {
    let cp = ch as u32;
    match cp {
        0x000D => Gcb::Cr,
        0x000A => Gcb::Lf,
        0x200D => Gcb::Zwj,
        0x0000..=0x0009
        | 0x000B..=0x000C
        | 0x000E..=0x001F
        | 0x007F..=0x009F
        | 0x00AD
        | 0x200B
        | 0x2028..=0x2029
        | 0x2060..=0x206F
        | 0xFEFF => Gcb::Control,
        0x1F1E6..=0x1F1FF => Gcb::RegionalIndicator,
        // Prepend characters (Arabic number signs, etc.)
        0x0600..=0x0605 | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 => Gcb::Prepend,
        // Extend: combining marks, viramas, variation selectors, emoji skin tone modifiers, ZWNJ
        0x0300..=0x036F
        | 0x0483..=0x0489
        | 0x0591..=0x05BD
        | 0x05BF
        | 0x05C1..=0x05C2
        | 0x05C4..=0x05C5
        | 0x05C7
        | 0x0610..=0x061A
        | 0x064B..=0x065F
        | 0x0670
        | 0x06D6..=0x06DC
        | 0x06DF..=0x06E4
        | 0x06E7..=0x06E8
        | 0x06EA..=0x06ED
        | 0x0900..=0x0902
        | 0x093A
        | 0x093C
        | 0x0941..=0x0948
        | 0x094D
        | 0x0951..=0x0957
        | 0x0962..=0x0963
        | 0x0E31
        | 0x0E34..=0x0E3A
        | 0x0E47..=0x0E4E
        | 0x200C
        | 0x20D0..=0x20FF
        | 0xFE00..=0xFE0F
        | 0xFE20..=0xFE2F
        | 0x1F3FB..=0x1F3FF
        | 0xE0100..=0xE01EF => Gcb::Extend,
        // SpacingMark (Devanagari / Thai dependent vowel signs)
        0x0903 | 0x093B | 0x093E..=0x0940 | 0x0949..=0x094C | 0x094E..=0x094F | 0x0E33 => Gcb::SpacingMark,
        // Hangul Jamo & Syllables
        0x1100..=0x115F | 0xA960..=0xA97C => Gcb::HangulL,
        0x1160..=0x11A7 | 0xD7B0..=0xD7C6 => Gcb::HangulV,
        0x11A8..=0x11FF | 0xD7CB..=0xD7FB => Gcb::HangulT,
        0xAC00..=0xD7A3 => {
            if (cp - 0xAC00).is_multiple_of(28) {
                Gcb::HangulLv
            } else {
                Gcb::HangulLvt
            }
        }
        // Extended Pictographic ranges (common emoji & symbols participating in ZWJ sequences)
        0x2600..=0x27BF | 0x1F000..=0x1FAFF => Gcb::ExtPict,
        _ => Gcb::Other,
    }
}

/// Return all UTF-8 extended grapheme cluster boundary byte offsets in `text` (including `0` and `text.len()`).
pub fn grapheme_boundaries(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    out.push(0);
    if text.is_empty() {
        return out;
    }

    let mut prev: Option<Gcb> = None;
    let mut prev_was_virama = false;
    let mut ri_odd = false;
    let mut in_ext_pict_zwj = false;

    for (idx, ch) in text.char_indices() {
        let cur = gcb(ch);
        if let Some(p) = prev {
            let no_break = match (p, cur) {
                // GB3: CR × LF
                (Gcb::Cr, Gcb::Lf) => true,
                // GB4 / GB5: Control / CR / LF always break
                (Gcb::Control | Gcb::Cr | Gcb::Lf, _) | (_, Gcb::Control | Gcb::Cr | Gcb::Lf) => false,
                // GB6–GB8: Hangul syllable sequences
                (Gcb::HangulL, Gcb::HangulL | Gcb::HangulV | Gcb::HangulLv | Gcb::HangulLvt)
                | (Gcb::HangulLv | Gcb::HangulV, Gcb::HangulV | Gcb::HangulT)
                | (Gcb::HangulLvt | Gcb::HangulT, Gcb::HangulT) => true,
                // GB9: × (Extend | ZWJ)
                (_, Gcb::Extend | Gcb::Zwj) => true,
                // GB9a: × SpacingMark
                (_, Gcb::SpacingMark) => true,
                // GB9b: Prepend ×
                (Gcb::Prepend, _) => true,
                // GB9c (Indic conjuncts): consonant after Devanagari virama (U+094D) stays in cluster
                (_, _) if prev_was_virama && matches!(ch as u32, 0x0915..=0x0939 | 0x0958..=0x095F) => true,
                // GB11: ExtPict Extend* ZWJ × ExtPict
                (Gcb::Zwj, Gcb::ExtPict) if in_ext_pict_zwj => true,
                // GB12–GB13: Regional Indicator pairs
                (Gcb::RegionalIndicator, Gcb::RegionalIndicator) if ri_odd => true,
                _ => false,
            };

            if !no_break {
                out.push(idx);
                ri_odd = false;
                in_ext_pict_zwj = false;
            }
        }

        if cur == Gcb::RegionalIndicator {
            ri_odd = !ri_odd;
        } else {
            ri_odd = false;
        }

        match cur {
            Gcb::ExtPict => in_ext_pict_zwj = true,
            Gcb::Extend | Gcb::Zwj => {}
            _ => in_ext_pict_zwj = false,
        }

        prev_was_virama = ch == '\u{094D}';
        prev = Some(cur);
    }

    out.push(text.len());
    out
}

/// Return the next extended grapheme cluster boundary strictly after `byte_idx` (clamped to `text.len()`).
pub fn next_grapheme_boundary(text: &str, byte_idx: usize) -> usize {
    if byte_idx >= text.len() {
        return text.len();
    }
    let bounds = grapheme_boundaries(text);
    for &b in &bounds {
        if b > byte_idx {
            return b;
        }
    }
    text.len()
}

/// Return the previous extended grapheme cluster boundary strictly before `byte_idx` (clamped to `0`).
pub fn prev_grapheme_boundary(text: &str, byte_idx: usize) -> usize {
    if byte_idx == 0 || text.is_empty() {
        return 0;
    }
    let clamped = byte_idx.min(text.len());
    let bounds = grapheme_boundaries(text);
    let mut best = 0usize;
    for &b in &bounds {
        if b < clamped {
            best = b;
        } else {
            break;
        }
    }
    best
}
