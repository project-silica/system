//! Pure `#![no_std]` Unicode Line Breaking Algorithm (UAX #14).
//!
//! Computes mandatory breaks and safe line-wrap opportunities across Latin, Arabic,
//! Hebrew, Devanagari, Thai, CJK, punctuation, and numeric runs without external crates.

use alloc::vec::Vec;

/// Kind of line break opportunity at a UTF-8 byte boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakKind {
    /// Mandatory line break (newline / paragraph separator / end of text).
    Mandatory,
    /// Allowed line-wrap opportunity.
    Opportunity,
}

/// A line break boundary in the source text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineBreak {
    /// UTF-8 byte offset where the next line may begin.
    pub byte_offset: usize,
    pub kind: BreakKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LbClass {
    Bk, // Mandatory break
    Cr,
    Lf,
    Sp,  // Space
    Zw,  // Zero-width space
    Wj,  // Word joiner
    Gl,  // Non-breaking glue (NBSP)
    Ba,  // Break after (tab, soft hyphen, em dash, etc.)
    Bb,  // Break before
    Hy,  // Hyphen-minus
    Cl,  // Close punctuation
    Cp,  // Close parenthesis
    Ex,  // Exclamation / interrogation
    In,  // Inseparable (ellipsis)
    Ns,  // Nonstarter
    Op,  // Open punctuation
    Qu,  // Ambiguous quotation
    Is,  // Infix numeric separator
    Nu,  // Numeric
    Po,  // Postfix numeric
    Pr,  // Prefix numeric
    Sy,  // Symbols allowing break after (/)
    Al,  // Alphabetic
    Id,  // Ideographic (CJK)
    Cm,  // Combining mark
    Zwj, // Zero-width joiner
}

fn lb_class(ch: char) -> LbClass {
    let cp = ch as u32;
    match cp {
        0x000D => LbClass::Cr,
        0x000A => LbClass::Lf,
        0x000B | 0x000C | 0x0085 | 0x2028 | 0x2029 => LbClass::Bk,
        0x0020 => LbClass::Sp,
        0x200B => LbClass::Zw,
        0x200D => LbClass::Zwj,
        0x2060 | 0xFEFF => LbClass::Wj,
        0x00A0 | 0x2011 | 0x202F => LbClass::Gl,
        0x0009 | 0x00AD | 0x2010 | 0x2012..=0x2014 | 0x2000..=0x200A => LbClass::Ba,
        0x002D => LbClass::Hy,
        0x002F => LbClass::Sy,
        0x0028 | 0x005B | 0x007B | 0x00A1 | 0x00BF | 0x2018 | 0x201C | 0x3008 | 0x300A | 0x300C | 0x300E | 0x3010 => LbClass::Op,
        0x0029 | 0x005D => LbClass::Cp,
        0x007D | 0x2019 | 0x201D | 0x3001 | 0x3002 | 0x3009 | 0x300B | 0x300D | 0x300F | 0x3011 | 0xFF0C | 0xFF0E => LbClass::Cl,
        0x0021 | 0x003F | 0x061F | 0xFF01 | 0xFF1F => LbClass::Ex,
        0x2024..=0x2026 => LbClass::In,
        0x0022 | 0x0027 => LbClass::Qu,
        0x002C | 0x002E | 0x003A | 0x003B | 0x060C | 0x061B => LbClass::Is,
        0x0030..=0x0039 | 0x0660..=0x0669 | 0x06F0..=0x06F9 => LbClass::Nu,
        0x0025 | 0x00B0 | 0x2030 => LbClass::Po,
        0x0024 | 0x002B | 0x00A3 | 0x00A5 | 0x20AC => LbClass::Pr,
        0x00B4 | 0x2015 => LbClass::Bb,
        0x3005 | 0x301C | 0x309B..=0x309E | 0x30A0 | 0x30FB..=0x30FE => LbClass::Ns,
        // Combining marks (Latin, Arabic, Hebrew, Devanagari, Thai, variation selectors)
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
        | 0x06D6..=0x06ED
        | 0x0900..=0x0903
        | 0x093A..=0x094F
        | 0x0951..=0x0957
        | 0x0962..=0x0963
        | 0x0E31
        | 0x0E34..=0x0E3A
        | 0x0E47..=0x0E4E
        | 0xFE00..=0xFE0F => LbClass::Cm,
        // CJK unified ideographs, Hiragana, Katakana, Hangul, Fullwidth, Emoji
        0x2E80..=0x2FFF | 0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF | 0xF900..=0xFAFF | 0x1F300..=0x1FAFF => {
            LbClass::Id
        }
        _ => LbClass::Al,
    }
}

/// Enumerate all UAX #14 line break boundaries in `text` (always ending with a mandatory break
/// at `text.len()` when `text` is non-empty).
pub fn line_breaks(text: &str) -> Vec<LineBreak> {
    let mut out = Vec::new();
    if text.is_empty() {
        return out;
    }

    let chars: Vec<(usize, char, LbClass)> = text.char_indices().map(|(i, c)| (i, c, lb_class(c))).collect();

    let mut prev = chars[0].2;
    let mut prev_non_sp = prev;
    let mut saw_sp = prev == LbClass::Sp;
    let mut saw_zw = prev == LbClass::Zw;

    for &(byte_off, _, cur) in chars.iter().skip(1) {
        // LB4–LB6: Always break after BK/LF/CR (except CR+LF); never break before BK/CR/LF.
        if prev == LbClass::Bk || prev == LbClass::Lf {
            out.push(LineBreak { byte_offset: byte_off, kind: BreakKind::Mandatory });
            prev = cur;
            prev_non_sp = cur;
            saw_sp = cur == LbClass::Sp;
            saw_zw = cur == LbClass::Zw;
            continue;
        }
        if prev == LbClass::Cr {
            if cur != LbClass::Lf {
                out.push(LineBreak { byte_offset: byte_off, kind: BreakKind::Mandatory });
            }
            prev = cur;
            prev_non_sp = cur;
            saw_sp = cur == LbClass::Sp;
            saw_zw = cur == LbClass::Zw;
            continue;
        }
        if matches!(cur, LbClass::Bk | LbClass::Cr | LbClass::Lf) {
            prev = cur;
            prev_non_sp = cur;
            saw_sp = false;
            saw_zw = false;
            continue;
        }

        // LB7: Never break before SP or ZW.
        if cur == LbClass::Sp {
            saw_sp = true;
            prev = cur;
            continue;
        }
        if cur == LbClass::Zw {
            saw_zw = true;
            prev = cur;
            continue;
        }

        // LB8: Break after ZW (even with intervening spaces).
        if saw_zw {
            out.push(LineBreak { byte_offset: byte_off, kind: BreakKind::Opportunity });
            prev = cur;
            prev_non_sp = cur;
            saw_sp = false;
            saw_zw = false;
            continue;
        }

        // LB8a: Never break after ZWJ.
        if prev == LbClass::Zwj {
            prev = cur;
            if cur != LbClass::Cm {
                prev_non_sp = cur;
            }
            saw_sp = false;
            continue;
        }

        // LB9: Combining marks attach to preceding base (unless SP/BK/CR/LF/ZW).
        if cur == LbClass::Cm || cur == LbClass::Zwj {
            if saw_sp {
                out.push(LineBreak { byte_offset: byte_off, kind: BreakKind::Opportunity });
                prev_non_sp = LbClass::Al;
                saw_sp = false;
            }
            prev = cur;
            continue;
        }

        // LB11: Never break before or after Word Joiner.
        if prev_non_sp == LbClass::Wj || cur == LbClass::Wj {
            prev = cur;
            prev_non_sp = cur;
            saw_sp = false;
            continue;
        }

        // LB12: Never break after GL (NBSP / non-breaking hyphen).
        if !saw_sp && prev_non_sp == LbClass::Gl {
            prev = cur;
            prev_non_sp = cur;
            continue;
        }

        // LB13: Never break before CL, CP, EX, IS, SY.
        if matches!(cur, LbClass::Cl | LbClass::Cp | LbClass::Ex | LbClass::Is | LbClass::Sy) {
            prev = cur;
            prev_non_sp = cur;
            saw_sp = false;
            continue;
        }

        // LB14: Never break after OP (even across spaces).
        if prev_non_sp == LbClass::Op {
            prev = cur;
            prev_non_sp = cur;
            saw_sp = false;
            continue;
        }

        // LB15–LB17: Do not break before NS/IN after SP only when allowed; handle SP break (LB18).
        if saw_sp {
            if cur != LbClass::Gl || prev_non_sp != LbClass::Sp {
                out.push(LineBreak { byte_offset: byte_off, kind: BreakKind::Opportunity });
            }
            prev = cur;
            prev_non_sp = cur;
            saw_sp = false;
            continue;
        }

        // LB12a: Never break before GL unless preceded by SP/BA/HY.
        if cur == LbClass::Gl && !matches!(prev_non_sp, LbClass::Ba | LbClass::Hy) {
            prev = cur;
            prev_non_sp = cur;
            continue;
        }

        // LB19: Do not break before or after QU.
        if prev_non_sp == LbClass::Qu || cur == LbClass::Qu {
            prev = cur;
            prev_non_sp = cur;
            continue;
        }

        // LB21: Do not break before BA, HY, NS; do not break after BB.
        if matches!(cur, LbClass::Ba | LbClass::Hy | LbClass::Ns) || prev_non_sp == LbClass::Bb {
            prev = cur;
            prev_non_sp = cur;
            continue;
        }

        // LB22: Do not break before IN.
        if cur == LbClass::In {
            prev = cur;
            prev_non_sp = cur;
            continue;
        }

        // LB23–LB25: Keep numbers, prefix/postfix/infix separators, and adjacent alphanumerics together.
        let keep_pair = matches!(
            (prev_non_sp, cur),
            (LbClass::Al, LbClass::Al)
                | (LbClass::Al, LbClass::Nu)
                | (LbClass::Nu, LbClass::Al)
                | (LbClass::Nu, LbClass::Nu)
                | (LbClass::Pr, LbClass::Nu)
                | (LbClass::Pr, LbClass::Op)
                | (LbClass::Nu, LbClass::Po)
                | (LbClass::Cl, LbClass::Po)
                | (LbClass::Cp, LbClass::Po)
                | (LbClass::Is, LbClass::Nu)
                | (LbClass::Sy, LbClass::Nu)
                | (LbClass::Hy, LbClass::Nu)
                | (LbClass::Po, LbClass::Op)
                | (LbClass::Po, LbClass::Nu)
                | (LbClass::Pr, LbClass::Al)
                | (LbClass::Al, LbClass::Op)
                | (LbClass::Nu, LbClass::Op)
                | (LbClass::Cp, LbClass::Al)
                | (LbClass::Cp, LbClass::Nu)
        );
        if !keep_pair {
            // Break allowed after BA/HY/SY, before/after ID (CJK), or between punctuation and text.
            if matches!(prev_non_sp, LbClass::Ba | LbClass::Hy | LbClass::Sy | LbClass::Id | LbClass::Cl | LbClass::Cp | LbClass::Ex)
                || matches!(cur, LbClass::Id | LbClass::Bb | LbClass::Op)
            {
                out.push(LineBreak { byte_offset: byte_off, kind: BreakKind::Opportunity });
            }
        }

        prev = cur;
        prev_non_sp = cur;
    }

    // LB3: Always break at the end of text.
    out.push(LineBreak { byte_offset: text.len(), kind: BreakKind::Mandatory });
    out
}
