//! Pure `#![no_std]` Unicode Bidirectional Algorithm (UAX #9).
//!
//! Computes embedding levels, base paragraph direction (P2/P3), explicit embeddings and
//! isolates (X1–X8), weak type resolution (W1–W7), paired-bracket & neutral resolution
//! (N0–N2), implicit levels (I1–I2), visual run reordering (L1–L2), and character
//! mirroring (L4) without external crates.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

/// Visual / paragraph text direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Ltr,
    Rtl,
}

impl Direction {
    #[inline]
    pub const fn level(self) -> u8 {
        match self {
            Self::Ltr => 0,
            Self::Rtl => 1,
        }
    }

    #[inline]
    pub const fn from_level(level: u8) -> Self {
        if (level & 1) == 0 { Self::Ltr } else { Self::Rtl }
    }
}

/// UAX #9 bidirectional character classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BidiClass {
    L,
    R,
    AL,
    EN,
    ES,
    ET,
    AN,
    CS,
    NSM,
    BN,
    B,
    S,
    WS,
    ON,
    LRE,
    LRO,
    RLE,
    RLO,
    PDF,
    LRI,
    RLI,
    FSI,
    PDI,
}

/// A contiguous byte slice of the input text ordered visually from left to right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BidiRun {
    /// Byte range within the original UTF-8 paragraph.
    pub range: Range<usize>,
    /// Resolved UAX #9 embedding level (even = LTR, odd = RTL).
    pub level: u8,
    /// Direction derived from `level`.
    pub dir: Direction,
}

/// Analyzed paragraph embedding levels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BidiParagraph {
    pub base_dir: Direction,
    /// One embedding level per Unicode scalar value (`char`) in logical order.
    pub levels: Vec<u8>,
}

/// Classify a Unicode scalar value into its UAX #9 [`BidiClass`].
pub fn bidi_class(ch: char) -> BidiClass {
    let cp = ch as u32;
    match cp {
        // Explicit formatting characters
        0x202A => return BidiClass::LRE,
        0x202B => return BidiClass::RLE,
        0x202C => return BidiClass::PDF,
        0x202D => return BidiClass::LRO,
        0x202E => return BidiClass::RLO,
        0x2066 => return BidiClass::LRI,
        0x2067 => return BidiClass::RLI,
        0x2068 => return BidiClass::FSI,
        0x2069 => return BidiClass::PDI,
        0x061C => return BidiClass::AL, // Arabic Letter Mark (ALM)
        0x200E => return BidiClass::L,  // LRM
        0x200F => return BidiClass::R,  // RLM
        // Paragraph & segment separators
        0x000A | 0x000D | 0x001C..=0x001E | 0x0085 | 0x2029 => return BidiClass::B,
        0x0009 | 0x000B | 0x001F => return BidiClass::S,
        // Whitespace
        0x000C | 0x0020 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x205F | 0x3000 => return BidiClass::WS,
        // Boundary neutral controls & zero-width formatters
        0x0000..=0x0008 | 0x000E..=0x001B | 0x007F..=0x0084 | 0x0086..=0x009F | 0x00AD | 0x200B..=0x200D | 0x2060..=0x2064 | 0xFEFF => {
            return BidiClass::BN;
        }
        // ASCII fast path
        0x0030..=0x0039 => return BidiClass::EN,
        0x002B | 0x002D => return BidiClass::ES,
        0x0023..=0x0025 | 0x00A2..=0x00A5 | 0x00B0 | 0x00B1 | 0x20A0..=0x20CF => return BidiClass::ET,
        0x002C | 0x002E | 0x002F | 0x003A | 0x00A0 | 0x060C => return BidiClass::CS,
        0x0041..=0x005A | 0x0061..=0x007A => return BidiClass::L,
        0x0021..=0x0022 | 0x0026..=0x002A | 0x003B..=0x0040 | 0x005B..=0x0060 | 0x007B..=0x007E => return BidiClass::ON,
        // Non-spacing combining marks (Latin, Greek, Cyrillic, Hebrew, Arabic, Devanagari, Thai, etc.)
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
        | 0xFE00..=0xFE0F => return BidiClass::NSM,
        // Arabic-Indic digits & decimal separators
        0x0660..=0x0669 | 0x066B..=0x066C => return BidiClass::AN,
        0x066A => return BidiClass::ET,
        0x06F0..=0x06F9 => return BidiClass::EN,
        // Hebrew block & presentation forms (R)
        0x05BE | 0x05C0 | 0x05C3 | 0x05C6 | 0x05D0..=0x05F4 | 0xFB1D | 0xFB1F..=0xFB28 | 0xFB2A..=0xFB4F => return BidiClass::R,
        // Arabic blocks & presentation forms (AL)
        0x0608
        | 0x060B
        | 0x060D
        | 0x061B..=0x064A
        | 0x066D..=0x066F
        | 0x0671..=0x06D5
        | 0x06E5..=0x06E6
        | 0x06EE..=0x06EF
        | 0x06FA..=0x074F
        | 0x0750..=0x077F
        | 0x0780..=0x07B1
        | 0x08A0..=0x08FF
        | 0xFB50..=0xFD3D
        | 0xFD50..=0xFDFC
        | 0xFE70..=0xFEFC => return BidiClass::AL,
        // Syriac / Thaana / NKo (R)
        0x07C0..=0x085F => return BidiClass::R,
        // General punctuation, arrows, symbols, brackets
        0x2010..=0x2027 | 0x2030..=0x205E | 0x2190..=0x2BFF | 0x3001..=0x3003 | 0x3008..=0x301F | 0xFD3E..=0xFD3F => {
            return BidiClass::ON;
        }
        _ => {}
    }
    BidiClass::L
}

/// Return the UAX #9 mirrored glyph counterpart for paired brackets/operators in RTL runs (L4).
pub const fn mirrored_char(ch: char) -> char {
    match ch {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '<' => '>',
        '>' => '<',
        '«' => '»',
        '»' => '«',
        '‹' => '›',
        '›' => '‹',
        '⟨' => '⟩',
        '⟩' => '⟨',
        '「' => '」',
        '」' => '「',
        '『' => '』',
        '』' => '『',
        '【' => '】',
        '】' => '【',
        _ => ch,
    }
}

const fn paired_bracket_close(ch: char) -> Option<char> {
    match ch {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        '⟨' => Some('⟩'),
        '「' => Some('」'),
        '『' => Some('』'),
        '【' => Some('】'),
        _ => None,
    }
}

const fn is_closing_bracket(ch: char) -> bool {
    matches!(ch, ')' | ']' | '}' | '⟩' | '」' | '』' | '】')
}

/// Detect the UAX #9 paragraph base direction (rules P2–P3) from the first strong character
/// outside explicit isolate spans.
pub fn detect_base_direction(text: &str) -> Direction {
    let mut isolate_depth: usize = 0;
    for ch in text.chars() {
        let cls = bidi_class(ch);
        match cls {
            BidiClass::LRI | BidiClass::RLI | BidiClass::FSI => isolate_depth = isolate_depth.saturating_add(1),
            BidiClass::PDI => isolate_depth = isolate_depth.saturating_sub(1),
            BidiClass::L if isolate_depth == 0 => return Direction::Ltr,
            BidiClass::R | BidiClass::AL if isolate_depth == 0 => return Direction::Rtl,
            _ => {}
        }
    }
    Direction::Ltr
}

/// Fast check: whether `text` contains any RTL or explicit Bidi control characters.
#[inline]
pub fn needs_bidi(text: &str) -> bool {
    if text.is_ascii() {
        return false;
    }
    text.chars().any(|ch| {
        matches!(
            bidi_class(ch),
            BidiClass::R
                | BidiClass::AL
                | BidiClass::AN
                | BidiClass::RLE
                | BidiClass::RLO
                | BidiClass::LRE
                | BidiClass::LRO
                | BidiClass::RLI
                | BidiClass::LRI
                | BidiClass::FSI
                | BidiClass::PDI
                | BidiClass::PDF
        )
    })
}

const MAX_DEPTH: u8 = 125;

#[derive(Clone, Copy)]
struct StatusEntry {
    level: u8,
    override_cls: Option<BidiClass>,
    isolate: bool,
}

fn next_odd(level: u8) -> Option<u8> {
    let next = (level + 1) | 1;
    if next <= MAX_DEPTH { Some(next) } else { None }
}

fn next_even(level: u8) -> Option<u8> {
    let next = (level + 2) & !1;
    if next <= MAX_DEPTH { Some(next) } else { None }
}

fn is_explicit_or_bn(cls: BidiClass) -> bool {
    matches!(cls, BidiClass::LRE | BidiClass::RLE | BidiClass::LRO | BidiClass::RLO | BidiClass::PDF | BidiClass::BN)
}

/// Analyze a single paragraph using UAX #9 and return resolved per-char embedding levels.
pub fn analyze(text: &str, base_dir: Option<Direction>) -> BidiParagraph {
    let base = base_dir.unwrap_or_else(|| detect_base_direction(text));
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    if n == 0 {
        return BidiParagraph { base_dir: base, levels: Vec::new() };
    }

    let orig_classes: Vec<BidiClass> = chars.iter().map(|&c| bidi_class(c)).collect();
    let mut classes = orig_classes.clone();
    let mut levels = vec![base.level(); n];

    // X1–X8: Explicit embeddings, overrides, and isolates.
    let mut stack: Vec<StatusEntry> = Vec::with_capacity(16);
    stack.push(StatusEntry { level: base.level(), override_cls: None, isolate: false });
    let mut overflow_isolate: usize = 0;
    let mut overflow_embedding: usize = 0;
    let mut valid_isolates: usize = 0;

    for i in 0..n {
        let cls = orig_classes[i];
        let top = *stack.last().unwrap();
        match cls {
            BidiClass::RLE | BidiClass::LRE | BidiClass::RLO | BidiClass::LRO => {
                levels[i] = top.level;
                let next_lvl = match cls {
                    BidiClass::RLE | BidiClass::RLO => next_odd(top.level),
                    _ => next_even(top.level),
                };
                let ov = match cls {
                    BidiClass::RLO => Some(BidiClass::R),
                    BidiClass::LRO => Some(BidiClass::L),
                    _ => None,
                };
                if let Some(nl) = next_lvl
                    && overflow_isolate == 0
                    && overflow_embedding == 0
                {
                    stack.push(StatusEntry { level: nl, override_cls: ov, isolate: false });
                } else if overflow_isolate == 0 {
                    overflow_embedding += 1;
                }
            }
            BidiClass::RLI | BidiClass::LRI | BidiClass::FSI => {
                levels[i] = top.level;
                if let Some(ov) = top.override_cls {
                    classes[i] = ov;
                }
                let want_rtl = match cls {
                    BidiClass::RLI => true,
                    BidiClass::LRI => false,
                    BidiClass::FSI => {
                        // Look ahead for first strong char before matching PDI.
                        let mut depth = 0usize;
                        let mut rtl = false;
                        for &c2 in &orig_classes[i + 1..] {
                            match c2 {
                                BidiClass::LRI | BidiClass::RLI | BidiClass::FSI => depth += 1,
                                BidiClass::PDI => {
                                    if depth == 0 {
                                        break;
                                    }
                                    depth -= 1;
                                }
                                BidiClass::L if depth == 0 => {
                                    rtl = false;
                                    break;
                                }
                                BidiClass::R | BidiClass::AL if depth == 0 => {
                                    rtl = true;
                                    break;
                                }
                                _ => {}
                            }
                        }
                        rtl
                    }
                    _ => false,
                };
                let next_lvl = if want_rtl { next_odd(top.level) } else { next_even(top.level) };
                if let Some(nl) = next_lvl
                    && overflow_isolate == 0
                    && overflow_embedding == 0
                {
                    valid_isolates += 1;
                    stack.push(StatusEntry { level: nl, override_cls: None, isolate: true });
                } else {
                    overflow_isolate += 1;
                }
            }
            BidiClass::PDI => {
                if overflow_isolate > 0 {
                    overflow_isolate -= 1;
                } else if valid_isolates > 0 {
                    overflow_embedding = 0;
                    while let Some(e) = stack.last() {
                        if e.isolate {
                            stack.pop();
                            break;
                        }
                        stack.pop();
                    }
                    valid_isolates -= 1;
                }
                let cur = *stack.last().unwrap();
                levels[i] = cur.level;
                if let Some(ov) = cur.override_cls {
                    classes[i] = ov;
                }
            }
            BidiClass::PDF => {
                levels[i] = top.level;
                if overflow_isolate > 0 {
                    // ignore
                } else if overflow_embedding > 0 {
                    overflow_embedding -= 1;
                } else if !top.isolate && stack.len() >= 2 {
                    stack.pop();
                }
            }
            BidiClass::B => {
                levels[i] = base.level();
            }
            _ => {
                levels[i] = top.level;
                if let Some(ov) = top.override_cls
                    && !is_explicit_or_bn(cls)
                {
                    classes[i] = ov;
                }
            }
        }
    }

    // Partition into level runs and resolve W1–W7, N0–N2, I1–I2 per run.
    let mut start = 0usize;
    while start < n {
        let run_level = levels[start];
        let mut end = start + 1;
        while end < n && levels[end] == run_level {
            end += 1;
        }
        let prev_level = if start > 0 { levels[start - 1] } else { base.level() };
        let next_level = if end < n { levels[end] } else { base.level() };
        let sos = if prev_level.max(run_level) & 1 == 1 { BidiClass::R } else { BidiClass::L };
        let eos = if next_level.max(run_level) & 1 == 1 { BidiClass::R } else { BidiClass::L };

        resolve_weak(&mut classes[start..end], sos);
        resolve_neutral(&chars[start..end], &mut classes[start..end], run_level, sos, eos);
        resolve_implicit(&classes[start..end], &mut levels[start..end], run_level);
        start = end;
    }

    // L1: Reset whitespace/isolates/separators before B/S/end-of-paragraph to paragraph level.
    let mut i = n;
    while i > 0 {
        i -= 1;
        match orig_classes[i] {
            BidiClass::B | BidiClass::S => {
                levels[i] = base.level();
                let mut j = i;
                while j > 0 {
                    j -= 1;
                    if matches!(
                        orig_classes[j],
                        BidiClass::WS | BidiClass::FSI | BidiClass::LRI | BidiClass::RLI | BidiClass::PDI | BidiClass::BN
                    ) || is_explicit_or_bn(orig_classes[j])
                    {
                        levels[j] = base.level();
                    } else {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    let mut j = n;
    while j > 0 {
        j -= 1;
        if matches!(orig_classes[j], BidiClass::WS | BidiClass::FSI | BidiClass::LRI | BidiClass::RLI | BidiClass::PDI | BidiClass::BN)
            || is_explicit_or_bn(orig_classes[j])
        {
            levels[j] = base.level();
        } else {
            break;
        }
    }

    BidiParagraph { base_dir: base, levels }
}

fn resolve_weak(cls: &mut [BidiClass], sos: BidiClass) {
    let n = cls.len();
    // W1: NSM takes previous non-BN type (or sos; isolates become ON).
    let mut prev = sos;
    for c in cls.iter_mut() {
        if is_explicit_or_bn(*c) {
            continue;
        }
        if *c == BidiClass::NSM {
            *c = if matches!(prev, BidiClass::LRI | BidiClass::RLI | BidiClass::FSI | BidiClass::PDI) { BidiClass::ON } else { prev };
        }
        prev = *c;
    }

    // W2: EN -> AN when last strong type was AL.
    let mut last_strong = sos;
    for c in cls.iter_mut() {
        match *c {
            BidiClass::L | BidiClass::R | BidiClass::AL => last_strong = *c,
            BidiClass::EN if last_strong == BidiClass::AL => *c = BidiClass::AN,
            _ => {}
        }
    }

    // W3: AL -> R.
    for c in cls.iter_mut() {
        if *c == BidiClass::AL {
            *c = BidiClass::R;
        }
    }

    // W4: Single ES between ENs -> EN; single CS between ENs or ANs -> same number type.
    for i in 1..n.saturating_sub(1) {
        if cls[i] == BidiClass::ES {
            if prev_non_bn(cls, i) == Some(BidiClass::EN) && next_non_bn(cls, i) == Some(BidiClass::EN) {
                cls[i] = BidiClass::EN;
            }
        } else if cls[i] == BidiClass::CS {
            let p = prev_non_bn(cls, i);
            let nx = next_non_bn(cls, i);
            if p == Some(BidiClass::EN) && nx == Some(BidiClass::EN) {
                cls[i] = BidiClass::EN;
            } else if p == Some(BidiClass::AN) && nx == Some(BidiClass::AN) {
                cls[i] = BidiClass::AN;
            }
        }
    }

    // W5: Sequence of ETs adjacent to EN -> EN.
    let mut i = 0;
    while i < n {
        if cls[i] == BidiClass::ET {
            let start = i;
            while i < n && (cls[i] == BidiClass::ET || is_explicit_or_bn(cls[i])) {
                i += 1;
            }
            let adj_en = prev_non_bn(cls, start) == Some(BidiClass::EN) || (i < n && cls[i] == BidiClass::EN);
            if adj_en {
                for c in &mut cls[start..i] {
                    if *c == BidiClass::ET {
                        *c = BidiClass::EN;
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    // W6: Remaining ES, ET, CS -> ON.
    for c in cls.iter_mut() {
        if matches!(*c, BidiClass::ES | BidiClass::ET | BidiClass::CS) {
            *c = BidiClass::ON;
        }
    }

    // W7: EN -> L when previous strong type is L.
    let mut last_strong = sos;
    for c in cls.iter_mut() {
        match *c {
            BidiClass::L | BidiClass::R => last_strong = *c,
            BidiClass::EN if last_strong == BidiClass::L => *c = BidiClass::L,
            _ => {}
        }
    }
}

fn prev_non_bn(cls: &[BidiClass], idx: usize) -> Option<BidiClass> {
    let mut i = idx;
    while i > 0 {
        i -= 1;
        if !is_explicit_or_bn(cls[i]) {
            return Some(cls[i]);
        }
    }
    None
}

fn next_non_bn(cls: &[BidiClass], idx: usize) -> Option<BidiClass> {
    let mut i = idx + 1;
    while i < cls.len() {
        if !is_explicit_or_bn(cls[i]) {
            return Some(cls[i]);
        }
        i += 1;
    }
    None
}

fn strong_for_neutral(c: BidiClass) -> Option<BidiClass> {
    match c {
        BidiClass::L => Some(BidiClass::L),
        BidiClass::R | BidiClass::EN | BidiClass::AN => Some(BidiClass::R),
        _ => None,
    }
}

fn resolve_neutral(chars: &[char], cls: &mut [BidiClass], run_level: u8, sos: BidiClass, eos: BidiClass) {
    let n = cls.len();
    let embed_dir = if (run_level & 1) == 0 { BidiClass::L } else { BidiClass::R };

    // N0: Paired brackets resolution (BD16).
    let mut open_stack: Vec<(usize, char)> = Vec::new();
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (i, &ch) in chars.iter().enumerate() {
        if cls[i] != BidiClass::ON {
            continue;
        }
        if let Some(close) = paired_bracket_close(ch) {
            if open_stack.len() < 63 {
                open_stack.push((i, close));
            }
        } else if is_closing_bracket(ch)
            && let Some(pos) = open_stack.iter().rposition(|&(_, want)| want == ch)
        {
            let (open_idx, _) = open_stack[pos];
            open_stack.truncate(pos);
            pairs.push((open_idx, i));
        }
    }
    pairs.sort_unstable_by_key(|&(o, _)| o);

    for (o, c) in pairs {
        let mut found_embed = false;
        let mut found_opp = false;
        for &k in &cls[o + 1..c] {
            if let Some(s) = strong_for_neutral(k) {
                if s == embed_dir {
                    found_embed = true;
                    break;
                } else {
                    found_opp = true;
                }
            }
        }
        if found_embed {
            cls[o] = embed_dir;
            cls[c] = embed_dir;
        } else if found_opp {
            let mut ctx = sos;
            for &k in cls[..o].iter().rev() {
                if let Some(s) = strong_for_neutral(k) {
                    ctx = s;
                    break;
                }
            }
            let target = if ctx == embed_dir { embed_dir } else { ctx };
            cls[o] = target;
            cls[c] = target;
        }
    }

    // N1 & N2: Remaining neutrals / isolates take surrounding strong direction or embedding dir.
    let mut i = 0;
    while i < n {
        if strong_for_neutral(cls[i]).is_some() || is_explicit_or_bn(cls[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && strong_for_neutral(cls[i]).is_none() {
            i += 1;
        }
        let left = cls[..start].iter().rev().find_map(|&k| strong_for_neutral(k)).unwrap_or(sos);
        let right = cls[i..].iter().find_map(|&k| strong_for_neutral(k)).unwrap_or(eos);
        let resolved = if left == right { left } else { embed_dir };
        for k in &mut cls[start..i] {
            if !is_explicit_or_bn(*k) {
                *k = resolved;
            }
        }
    }
}

fn resolve_implicit(cls: &[BidiClass], levels: &mut [u8], run_level: u8) {
    let even = (run_level & 1) == 0;
    for (c, lvl) in cls.iter().zip(levels.iter_mut()) {
        if even {
            match *c {
                BidiClass::R => *lvl = run_level.saturating_add(1),
                BidiClass::AN | BidiClass::EN => *lvl = run_level.saturating_add(2),
                _ => {}
            }
        } else {
            match *c {
                BidiClass::L | BidiClass::EN | BidiClass::AN => *lvl = run_level.saturating_add(1),
                _ => {}
            }
        }
    }
}

/// Produce visually ordered (left-to-right) [`BidiRun`]s for a single line/paragraph using
/// UAX #9 rule L2.
pub fn visual_runs(text: &str, base_dir: Option<Direction>) -> Vec<BidiRun> {
    if text.is_empty() {
        return Vec::new();
    }
    if !needs_bidi(text) && base_dir != Some(Direction::Rtl) {
        return vec![BidiRun { range: 0..text.len(), level: 0, dir: Direction::Ltr }];
    }

    let para = analyze(text, base_dir);
    let mut runs: Vec<BidiRun> = Vec::new();
    let mut char_iter = text.char_indices().peekable();
    let mut idx = 0usize;

    while let Some((byte_start, ch)) = char_iter.next() {
        let lvl = para.levels[idx];
        let mut byte_end = byte_start + ch.len_utf8();
        idx += 1;
        while let Some(&(next_byte, next_ch)) = char_iter.peek() {
            if para.levels[idx] != lvl {
                break;
            }
            byte_end = next_byte + next_ch.len_utf8();
            char_iter.next();
            idx += 1;
        }
        runs.push(BidiRun { range: byte_start..byte_end, level: lvl, dir: Direction::from_level(lvl) });
    }

    // L2: From highest level down to lowest odd level, reverse contiguous sequences >= level.
    let max_level = runs.iter().map(|r| r.level).max().unwrap_or(0);
    let min_odd = runs.iter().map(|r| r.level).filter(|&l| (l & 1) == 1).min();
    if let Some(min_odd_lvl) = min_odd {
        for lvl in (min_odd_lvl..=max_level).rev() {
            let mut i = 0;
            while i < runs.len() {
                if runs[i].level >= lvl {
                    let start = i;
                    while i < runs.len() && runs[i].level >= lvl {
                        i += 1;
                    }
                    runs[start..i].reverse();
                } else {
                    i += 1;
                }
            }
        }
    }

    runs
}
