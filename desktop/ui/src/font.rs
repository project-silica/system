//! Production TrueType/OpenType text shaping (`rustybuzz`), outline rasterization (`ttf-parser`),
//! bounded LRU shaped-run cache and glyph atlas, script-based Noto font fallback chain,
//! UAX #9 bidirectional visual ordering, and linear-light sRGB glyph compositing.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI16, AtomicU8, AtomicU16, Ordering};
use rustybuzz::{Direction as RbDirection, Face as RbFace, UnicodeBuffer};
use ttf_parser::{Face, GlyphId, OutlineBuilder};

use crate::bidi::{Direction, visual_runs};
use crate::gamma::{Canvas, Rect, blend_pixel_linear};
use crate::linebreak::{BreakKind, line_breaks};
use crate::math::{ceil_f32, floor_f32, round_f32, sqrt_f32};
use crate::tokens::Color;

/// Bundled humanist sans-serif fonts (`NotoSans-{Regular,Medium,Bold}.ttf`, SIL OFL 1.1).
static NOTO_SANS_REGULAR_TTF: &[u8] = include_bytes!("../fonts/NotoSans-Regular.ttf");
static NOTO_SANS_MEDIUM_TTF: &[u8] = include_bytes!("../fonts/NotoSans-Medium.ttf");
static NOTO_SANS_BOLD_TTF: &[u8] = include_bytes!("../fonts/NotoSans-Bold.ttf");

/// Bundled monospace fonts (`NotoSansMono-{Regular,Medium}.ttf`, SIL OFL 1.1).
static NOTO_MONO_REGULAR_TTF: &[u8] = include_bytes!("../fonts/NotoSansMono-Regular.ttf");
static NOTO_MONO_MEDIUM_TTF: &[u8] = include_bytes!("../fonts/NotoSansMono-Medium.ttf");

/// Bundled international script fallback fonts (SIL OFL 1.1).
static NOTO_ARABIC_TTF: &[u8] = include_bytes!("../fonts/NotoSansArabic-Regular.ttf");
static NOTO_HEBREW_TTF: &[u8] = include_bytes!("../fonts/NotoSansHebrew-Regular.ttf");
static NOTO_DEVANAGARI_TTF: &[u8] = include_bytes!("../fonts/NotoSansDevanagari-Regular.ttf");
static NOTO_THAI_TTF: &[u8] = include_bytes!("../fonts/NotoSansThai-Regular.ttf");

/// Maximum cached rasterized glyphs retained in a [`GlyphAtlas`] (strictly bounded memory).
pub const MAX_CACHED_GLYPHS: usize = 512;

/// Maximum cached shaped text runs retained in a [`GlyphAtlas`] (strictly bounded memory).
pub const MAX_SHAPED_RUNS: usize = 256;

/// Maximum text byte length eligible for the shaped-run cache (prevents unbounded keys).
const MAX_CACHED_RUN_BYTES: usize = 256;

const EMPTY_SLOT: u16 = u16::MAX;
const TOMBSTONE_SLOT: u16 = u16::MAX - 1;

/// Font family selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FontFamily {
    Sans,
    Mono,
}

/// Typographic weight hierarchy backed by real bundled TrueType weights (zero faux smear).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Weight {
    Light,
    Regular,
    Medium,
    SemiBold,
    Bold,
}

/// Internal bundled font slot (primary family/weight faces + complex-script fallbacks).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FontSlot {
    SansRegular = 0,
    SansMedium = 1,
    SansBold = 2,
    MonoRegular = 3,
    MonoMedium = 4,
    Arabic = 5,
    Hebrew = 6,
    Devanagari = 7,
    Thai = 8,
}

impl FontSlot {
    pub const COUNT: usize = 9;

    pub const ALL: [Self; Self::COUNT] = [
        Self::SansRegular,
        Self::SansMedium,
        Self::SansBold,
        Self::MonoRegular,
        Self::MonoMedium,
        Self::Arabic,
        Self::Hebrew,
        Self::Devanagari,
        Self::Thai,
    ];

    const FALLBACKS: [Self; 4] = [Self::Arabic, Self::Hebrew, Self::Devanagari, Self::Thai];

    /// Resolve the real bundled font face for `(family, weight)`.
    #[inline]
    pub const fn primary(family: FontFamily, weight: Weight) -> Self {
        match (family, weight) {
            (FontFamily::Sans, Weight::Light | Weight::Regular) => Self::SansRegular,
            (FontFamily::Sans, Weight::Medium) => Self::SansMedium,
            (FontFamily::Sans, Weight::SemiBold | Weight::Bold) => Self::SansBold,
            (FontFamily::Mono, Weight::Light | Weight::Regular) => Self::MonoRegular,
            (FontFamily::Mono, Weight::Medium | Weight::SemiBold | Weight::Bold) => Self::MonoMedium,
        }
    }

    #[inline]
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::SansRegular => NOTO_SANS_REGULAR_TTF,
            Self::SansMedium => NOTO_SANS_MEDIUM_TTF,
            Self::SansBold => NOTO_SANS_BOLD_TTF,
            Self::MonoRegular => NOTO_MONO_REGULAR_TTF,
            Self::MonoMedium => NOTO_MONO_MEDIUM_TTF,
            Self::Arabic => NOTO_ARABIC_TTF,
            Self::Hebrew => NOTO_HEBREW_TTF,
            Self::Devanagari => NOTO_DEVANAGARI_TTF,
            Self::Thai => NOTO_THAI_TTF,
        }
    }

    #[inline]
    pub const fn idx(self) -> usize {
        self as usize
    }
}

/// Hint the preferred fallback [`FontSlot`] for a character's Unicode script block.
#[inline]
const fn script_fallback_hint(ch: char) -> Option<FontSlot> {
    let cp = ch as u32;
    match cp {
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => Some(FontSlot::Arabic),
        0x0590..=0x05FF | 0xFB1D..=0xFB4F => Some(FontSlot::Hebrew),
        0x0900..=0x097F | 0xA8E0..=0xA8FF => Some(FontSlot::Devanagari),
        0x0E00..=0x0E7F => Some(FontSlot::Thai),
        _ => None,
    }
}

/// Whether `ch` is a joining/formatting character that should inherit the previous run's font.
#[inline]
const fn is_font_neutral(ch: char) -> bool {
    matches!(ch as u32, 0x200B..=0x200F | 0x2060..=0x2069 | 0xFE00..=0xFE0F | 0x061C | 0x00AD)
}

/// Lock-free `#![no_std]` cached font metrics for printable ASCII (`0x20..=0x7E`) used for
/// instant monospace measurement and vertical font metrics without re-parsing tables.
struct AsciiMetricsCache {
    /// 0 = uninitialized, 1 = initializing, 2 = ready.
    state: AtomicU8,
    units_per_em: AtomicU16,
    ascender: AtomicI16,
    descender: AtomicI16,
    ascii_adv: [AtomicU16; 95],
}

impl AsciiMetricsCache {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            units_per_em: AtomicU16::new(1000),
            ascender: AtomicI16::new(800),
            descender: AtomicI16::new(-200),
            ascii_adv: [const { AtomicU16::new(500) }; 95],
        }
    }

    fn ensure_loaded(&self, slot: FontSlot) -> bool {
        if self.state.load(Ordering::Acquire) == 2 {
            return true;
        }
        if self.state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            if let Ok(face) = Face::parse(slot.bytes(), 0) {
                let upem = face.units_per_em().max(1);
                let default_adv = upem / 2;
                let qmark_gid = face.glyph_index('?');
                self.units_per_em.store(upem, Ordering::Relaxed);
                self.ascender.store(face.ascender(), Ordering::Relaxed);
                self.descender.store(face.descender(), Ordering::Relaxed);
                for (i, adv_slot) in self.ascii_adv.iter().enumerate() {
                    let ch = (0x20u8 + i as u8) as char;
                    let gid = face.glyph_index(ch).or(qmark_gid).unwrap_or(GlyphId(0));
                    let adv = face.glyph_hor_advance(gid).unwrap_or(default_adv);
                    adv_slot.store(adv, Ordering::Relaxed);
                }
                self.state.store(2, Ordering::Release);
                return true;
            }
            self.state.store(0, Ordering::Release);
            return false;
        }
        self.state.load(Ordering::Acquire) == 2
    }

    #[inline]
    fn line_height(&self, size_px: u16) -> u32 {
        let upem = (self.units_per_em.load(Ordering::Relaxed) as f32).max(1.0);
        let scale = (size_px as f32) / upem;
        let asc = ceil_f32((self.ascender.load(Ordering::Relaxed) as f32) * scale).max(1.0) as i32;
        let desc = ceil_f32((-(self.descender.load(Ordering::Relaxed) as f32)) * scale).max(0.0) as i32;
        ((asc + desc) as u32).max(size_px as u32)
    }

    #[inline]
    fn ascii_width(&self, size_px: u16, text: &str) -> f32 {
        let upem = (self.units_per_em.load(Ordering::Relaxed) as f32).max(1.0);
        let scale = (size_px as f32) / upem;
        let mut pen = 0.0f32;
        for b in text.bytes() {
            let adv = self.ascii_adv[(b - 0x20) as usize].load(Ordering::Relaxed);
            pen += (adv as f32) * scale;
        }
        pen.max(0.0)
    }
}

static PRIMARY_METRICS: [AsciiMetricsCache; 5] =
    [AsciiMetricsCache::new(), AsciiMetricsCache::new(), AsciiMetricsCache::new(), AsciiMetricsCache::new(), AsciiMetricsCache::new()];

#[inline]
fn primary_metrics(slot: FontSlot) -> &'static AsciiMetricsCache {
    &PRIMARY_METRICS[slot.idx().min(4)]
}

/// A single shaped & positioned glyph from `rustybuzz`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShapedGlyph {
    /// Bundled font face that owns `glyph_id`.
    pub font: FontSlot,
    /// Glyph index in `font`.
    pub glyph_id: u16,
    /// Horizontal advance in pixels (includes OpenType GPOS kerning).
    pub x_advance: f32,
    /// Horizontal placement offset in pixels (GPOS mark / cursive positioning).
    pub x_offset: f32,
    /// Vertical placement offset in pixels (positive = upward in font coords).
    pub y_offset: f32,
    /// UTF-8 byte offset in the input string where this glyph's cluster starts.
    pub cluster: u32,
    /// Whether this glyph came from an RTL bidi run.
    pub rtl: bool,
}

/// Complete shaped visual line returned by [`GlyphAtlas::shape_run`] or [`shape_text`].
#[derive(Clone, Debug)]
pub struct ShapedRun {
    pub glyphs: Vec<ShapedGlyph>,
    /// Total visual advance width in pixels.
    pub width: f32,
    /// Line ascent above baseline in pixels.
    pub ascent: i32,
    /// Line descent below baseline in pixels (non-negative).
    pub descent: i32,
    /// Recommended line height in pixels.
    pub line_height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GlyphKey {
    font: FontSlot,
    size_px: u16,
    glyph_id: u16,
}

impl GlyphKey {
    #[inline]
    fn hash_u32(self) -> u32 {
        let mut h = (self.glyph_id as u32) | ((self.size_px as u32) << 16);
        h ^= (self.font.idx() as u32) << 27;
        h = h.wrapping_mul(0x9E37_79B9);
        h ^ (h >> 16)
    }
}

/// Rasterized alpha-mask glyph stored in [`GlyphAtlas`].
#[derive(Clone, Debug)]
pub struct CachedGlyph {
    pub width: u16,
    pub height: u16,
    /// Horizontal bearing from pen x to bitmap left edge (pixels).
    pub offset_x: i16,
    /// Vertical offset from baseline to bitmap top edge (pixels, typically negative).
    pub offset_y: i16,
    /// Horizontal advance in pixels (rounded).
    pub advance: i16,
    /// Row-major `width * height` coverage alpha (`0..=255`).
    pub alpha: Vec<u8>,
}

struct AtlasEntry {
    key: GlyphKey,
    glyph: CachedGlyph,
    last_used: u64,
}

/// Open-addressed hash-indexed LRU glyph storage.
struct GlyphStore {
    entries: Vec<AtlasEntry>,
    index_table: Vec<u16>,
    tombstones: usize,
    tick: u64,
    capacity: usize,
}

impl GlyphStore {
    fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_CACHED_GLYPHS);
        let table_len = (cap * 2).next_power_of_two().max(16);
        Self { entries: Vec::with_capacity(cap.min(64)), index_table: vec![EMPTY_SLOT; table_len], tombstones: 0, tick: 0, capacity: cap }
    }

    #[inline]
    fn clear(&mut self) {
        self.entries.clear();
        self.index_table.fill(EMPTY_SLOT);
        self.tombstones = 0;
        self.tick = 0;
    }

    fn rebuild_index(&mut self) {
        self.index_table.fill(EMPTY_SLOT);
        self.tombstones = 0;
        let mask = self.index_table.len() - 1;
        for (idx, entry) in self.entries.iter().enumerate() {
            let mut slot = (entry.key.hash_u32() as usize) & mask;
            while self.index_table[slot] != EMPTY_SLOT {
                slot = (slot + 1) & mask;
            }
            self.index_table[slot] = idx as u16;
        }
    }

    #[inline]
    fn lookup(&self, key: GlyphKey) -> Option<usize> {
        let mask = self.index_table.len() - 1;
        let mut slot = (key.hash_u32() as usize) & mask;
        loop {
            let val = self.index_table[slot];
            if val == EMPTY_SLOT {
                return None;
            }
            if val != TOMBSTONE_SLOT {
                let idx = val as usize;
                if self.entries[idx].key == key {
                    return Some(idx);
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    fn remove_from_index(&mut self, key: GlyphKey) {
        let mask = self.index_table.len() - 1;
        let mut slot = (key.hash_u32() as usize) & mask;
        loop {
            let val = self.index_table[slot];
            if val == EMPTY_SLOT {
                return;
            }
            if val != TOMBSTONE_SLOT && self.entries[val as usize].key == key {
                self.index_table[slot] = TOMBSTONE_SLOT;
                self.tombstones += 1;
                return;
            }
            slot = (slot + 1) & mask;
        }
    }

    fn insert_into_index(&mut self, key: GlyphKey, entry_idx: usize) {
        if self.tombstones > self.index_table.len() / 4 {
            self.rebuild_index();
            return;
        }
        let mask = self.index_table.len() - 1;
        let mut slot = (key.hash_u32() as usize) & mask;
        loop {
            let val = self.index_table[slot];
            if val == EMPTY_SLOT || val == TOMBSTONE_SLOT {
                if val == TOMBSTONE_SLOT {
                    self.tombstones -= 1;
                }
                self.index_table[slot] = entry_idx as u16;
                return;
            }
            slot = (slot + 1) & mask;
        }
    }

    fn get_or_rasterize(&mut self, face: &Face<'_>, font: FontSlot, size_px: u16, glyph_id: GlyphId) -> &CachedGlyph {
        self.tick = self.tick.wrapping_add(1);
        let now = self.tick;
        let key = GlyphKey { font, size_px, glyph_id: glyph_id.0 };

        if let Some(idx) = self.lookup(key) {
            self.entries[idx].last_used = now;
            return &self.entries[idx].glyph;
        }

        let glyph = rasterize_glyph_clean(face, glyph_id, size_px);
        if self.entries.len() >= self.capacity
            && let Some((evict_idx, _)) = self.entries.iter().enumerate().min_by_key(|(_, e)| e.last_used)
        {
            let old_key = self.entries[evict_idx].key;
            self.remove_from_index(old_key);
            self.entries[evict_idx] = AtlasEntry { key, glyph, last_used: now };
            self.insert_into_index(key, evict_idx);
            return &self.entries[evict_idx].glyph;
        }
        let idx = self.entries.len();
        self.entries.push(AtlasEntry { key, glyph, last_used: now });
        self.insert_into_index(key, idx);
        &self.entries[idx].glyph
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RunKey {
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    /// 0 = auto, 1 = LTR, 2 = RTL.
    dir_mode: u8,
    text: String,
}

#[inline]
fn hash_run_parts(family: FontFamily, size_px: u16, weight: Weight, dir_mode: u8, text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, b: u8| {
        *h ^= b as u64;
        *h = h.wrapping_mul(0x0000_0100_0000_01B3);
    };
    mix(&mut h, family as u8);
    mix(&mut h, (size_px & 0xFF) as u8);
    mix(&mut h, (size_px >> 8) as u8);
    mix(&mut h, weight as u8);
    mix(&mut h, dir_mode);
    for &b in text.as_bytes() {
        mix(&mut h, b);
    }
    h
}

#[inline]
fn dir_mode_byte(base_dir: Option<Direction>) -> u8 {
    match base_dir {
        None => 0,
        Some(Direction::Ltr) => 1,
        Some(Direction::Rtl) => 2,
    }
}

struct RunCacheEntry {
    hash: u64,
    key: RunKey,
    run: ShapedRun,
    last_used: u64,
}

/// Bounded open-addressed LRU cache of shaped OpenType text runs.
struct ShapedRunCache {
    entries: Vec<RunCacheEntry>,
    index_table: Vec<u16>,
    tombstones: usize,
    tick: u64,
    capacity: usize,
}

impl ShapedRunCache {
    fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_SHAPED_RUNS);
        let table_len = (cap * 2).next_power_of_two().max(16);
        Self { entries: Vec::with_capacity(cap.min(64)), index_table: vec![EMPTY_SLOT; table_len], tombstones: 0, tick: 0, capacity: cap }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.index_table.fill(EMPTY_SLOT);
        self.tombstones = 0;
        self.tick = 0;
    }

    fn rebuild_index(&mut self) {
        self.index_table.fill(EMPTY_SLOT);
        self.tombstones = 0;
        let mask = self.index_table.len() - 1;
        for (idx, entry) in self.entries.iter().enumerate() {
            let mut slot = (entry.hash as usize) & mask;
            while self.index_table[slot] != EMPTY_SLOT {
                slot = (slot + 1) & mask;
            }
            self.index_table[slot] = idx as u16;
        }
    }

    fn lookup(&self, hash: u64, family: FontFamily, size_px: u16, weight: Weight, dir_mode: u8, text: &str) -> Option<usize> {
        let mask = self.index_table.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            let val = self.index_table[slot];
            if val == EMPTY_SLOT {
                return None;
            }
            if val != TOMBSTONE_SLOT {
                let idx = val as usize;
                let e = &self.entries[idx];
                if e.hash == hash
                    && e.key.size_px == size_px
                    && e.key.family == family
                    && e.key.weight == weight
                    && e.key.dir_mode == dir_mode
                    && e.key.text == text
                {
                    return Some(idx);
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    fn remove_from_index(&mut self, hash: u64, entry_idx: usize) {
        let mask = self.index_table.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            let val = self.index_table[slot];
            if val == EMPTY_SLOT {
                return;
            }
            if val != TOMBSTONE_SLOT && val as usize == entry_idx {
                self.index_table[slot] = TOMBSTONE_SLOT;
                self.tombstones += 1;
                return;
            }
            slot = (slot + 1) & mask;
        }
    }

    fn insert_into_index(&mut self, hash: u64, entry_idx: usize) {
        if self.tombstones > self.index_table.len() / 4 {
            self.rebuild_index();
            return;
        }
        let mask = self.index_table.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            let val = self.index_table[slot];
            if val == EMPTY_SLOT || val == TOMBSTONE_SLOT {
                if val == TOMBSTONE_SLOT {
                    self.tombstones -= 1;
                }
                self.index_table[slot] = entry_idx as u16;
                return;
            }
            slot = (slot + 1) & mask;
        }
    }

    fn get_or_shape(
        &mut self,
        faces: &[Option<RbFace<'static>>; FontSlot::COUNT],
        family: FontFamily,
        size_px: u16,
        weight: Weight,
        base_dir: Option<Direction>,
        text: &str,
    ) -> &ShapedRun {
        self.tick = self.tick.wrapping_add(1);
        let now = self.tick;
        let dir_mode = dir_mode_byte(base_dir);
        let hash = hash_run_parts(family, size_px, weight, dir_mode, text);

        if let Some(idx) = self.lookup(hash, family, size_px, weight, dir_mode, text) {
            self.entries[idx].last_used = now;
            return &self.entries[idx].run;
        }

        let run = shape_with_faces(faces, family, size_px, weight, base_dir, text);
        let key = RunKey { family, size_px, weight, dir_mode, text: String::from(text) };

        if self.entries.len() >= self.capacity
            && let Some((evict_idx, _)) = self.entries.iter().enumerate().min_by_key(|(_, e)| e.last_used)
        {
            let old_hash = self.entries[evict_idx].hash;
            self.remove_from_index(old_hash, evict_idx);
            self.entries[evict_idx] = RunCacheEntry { hash, key, run, last_used: now };
            self.insert_into_index(hash, evict_idx);
            return &self.entries[evict_idx].run;
        }

        let idx = self.entries.len();
        self.entries.push(RunCacheEntry { hash, key, run, last_used: now });
        self.insert_into_index(hash, idx);
        &self.entries[idx].run
    }
}

/// Pre-parsed collection of all bundled OpenType faces.
fn parse_all_faces() -> [Option<RbFace<'static>>; FontSlot::COUNT] {
    [
        RbFace::from_slice(FontSlot::SansRegular.bytes(), 0),
        RbFace::from_slice(FontSlot::SansMedium.bytes(), 0),
        RbFace::from_slice(FontSlot::SansBold.bytes(), 0),
        RbFace::from_slice(FontSlot::MonoRegular.bytes(), 0),
        RbFace::from_slice(FontSlot::MonoMedium.bytes(), 0),
        RbFace::from_slice(FontSlot::Arabic.bytes(), 0),
        RbFace::from_slice(FontSlot::Hebrew.bytes(), 0),
        RbFace::from_slice(FontSlot::Devanagari.bytes(), 0),
        RbFace::from_slice(FontSlot::Thai.bytes(), 0),
    ]
}

/// Select the best bundled [`FontSlot`] for `ch` given the preferred `primary` slot.
fn resolve_slot_for_char(
    faces: &[Option<RbFace<'static>>; FontSlot::COUNT],
    primary: FontSlot,
    prev_slot: Option<FontSlot>,
    ch: char,
) -> FontSlot {
    if is_font_neutral(ch)
        && let Some(prev) = prev_slot
    {
        return prev;
    }
    if let Some(ref pf) = faces[primary.idx()]
        && pf.glyph_index(ch).is_some()
    {
        return primary;
    }
    if let Some(hint) = script_fallback_hint(ch)
        && let Some(ref ff) = faces[hint.idx()]
        && ff.glyph_index(ch).is_some()
    {
        return hint;
    }
    for fb in FontSlot::FALLBACKS {
        if let Some(ref ff) = faces[fb.idx()]
            && ff.glyph_index(ch).is_some()
        {
            return fb;
        }
    }
    primary
}

/// Shape `text` into visually ordered OpenType glyphs across script fallback faces using `rustybuzz`.
fn shape_with_faces(
    faces: &[Option<RbFace<'static>>; FontSlot::COUNT],
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    base_dir: Option<Direction>,
    text: &str,
) -> ShapedRun {
    let primary = FontSlot::primary(family, weight);
    let (ascent, descent, line_height) = match faces[primary.idx()].as_ref() {
        Some(f) => font_metrics_px(f, size_px),
        None => (size_px as i32, 0, size_px as u32),
    };
    if text.is_empty() || size_px == 0 {
        return ShapedRun { glyphs: Vec::new(), width: 0.0, ascent, descent, line_height };
    }

    let runs = visual_runs(text, base_dir);
    let mut out_glyphs: Vec<ShapedGlyph> = Vec::with_capacity(text.len());
    let mut total_width = 0.0f32;

    for bidi_run in runs {
        let slice = &text[bidi_run.range.clone()];
        if slice.is_empty() {
            continue;
        }
        let is_rtl = bidi_run.dir == Direction::Rtl;

        // Segment this directional run into homogeneous font-fallback sub-runs.
        let mut sub_runs: Vec<(FontSlot, usize, usize)> = Vec::new();
        let mut cur_slot: Option<FontSlot> = None;
        let mut cur_start = 0usize;
        for (rel_off, ch) in slice.char_indices() {
            let slot = resolve_slot_for_char(faces, primary, cur_slot, ch);
            match cur_slot {
                None => {
                    cur_slot = Some(slot);
                    cur_start = rel_off;
                }
                Some(prev) if prev != slot => {
                    sub_runs.push((prev, cur_start, rel_off));
                    cur_slot = Some(slot);
                    cur_start = rel_off;
                }
                _ => {}
            }
        }
        if let Some(last) = cur_slot {
            sub_runs.push((last, cur_start, slice.len()));
        }

        // Inside an RTL bidi run, logically later font sub-runs appear visually to the left.
        if is_rtl && sub_runs.len() > 1 {
            sub_runs.reverse();
        }

        for (slot, rel_start, rel_end) in sub_runs {
            let sub = &slice[rel_start..rel_end];
            let abs_base = bidi_run.range.start + rel_start;
            let Some(ref rb_face) = faces[slot.idx()] else {
                continue;
            };
            let upem = (rb_face.units_per_em() as f32).max(1.0);
            let scale = (size_px as f32) / upem;

            let mut buf = UnicodeBuffer::new();
            buf.set_direction(if is_rtl { RbDirection::RightToLeft } else { RbDirection::LeftToRight });
            buf.push_str(sub);
            let output = rustybuzz::shape(rb_face, &[], buf);
            let infos = output.glyph_infos();
            let positions = output.glyph_positions();

            for (info, pos) in infos.iter().zip(positions.iter()) {
                let x_adv = (pos.x_advance as f32) * scale;
                let x_off = (pos.x_offset as f32) * scale;
                let y_off = (pos.y_offset as f32) * scale;
                total_width += x_adv;
                out_glyphs.push(ShapedGlyph {
                    font: slot,
                    glyph_id: info.glyph_id as u16,
                    x_advance: x_adv,
                    x_offset: x_off,
                    y_offset: y_off,
                    cluster: (abs_base + info.cluster as usize) as u32,
                    rtl: is_rtl,
                });
            }
        }
    }

    ShapedRun { glyphs: out_glyphs, width: total_width.max(0.0), ascent, descent, line_height }
}

/// Bounded hash-indexed LRU cache of rasterized TrueType glyphs and shaped OpenType runs
/// over pre-parsed bundled Noto font faces.
pub struct GlyphAtlas {
    store: GlyphStore,
    runs: ShapedRunCache,
    faces: [Option<RbFace<'static>>; FontSlot::COUNT],
}

impl Default for GlyphAtlas {
    fn default() -> Self {
        Self::new()
    }
}

impl GlyphAtlas {
    /// Create a glyph atlas with default capacities ([`MAX_CACHED_GLYPHS`] glyphs, [`MAX_SHAPED_RUNS`] runs).
    pub fn new() -> Self {
        Self::with_capacity(MAX_CACHED_GLYPHS)
    }

    /// Create a glyph atlas bounded to at most `capacity` cached glyphs (clamped to `1..=MAX_CACHED_GLYPHS`).
    pub fn with_capacity(capacity: usize) -> Self {
        Self { store: GlyphStore::with_capacity(capacity), runs: ShapedRunCache::with_capacity(MAX_SHAPED_RUNS), faces: parse_all_faces() }
    }

    /// Number of currently cached rasterized glyphs.
    #[inline]
    pub fn len(&self) -> usize {
        self.store.entries.len()
    }

    /// Whether the glyph cache is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.store.entries.is_empty()
    }

    /// Number of currently cached shaped runs.
    #[inline]
    pub fn shaped_run_count(&self) -> usize {
        self.runs.entries.len()
    }

    /// Clear all cached glyphs and shaped runs (keeps pre-parsed font faces alive).
    pub fn clear(&mut self) {
        self.store.clear();
        self.runs.clear();
    }

    /// Access the pre-parsed bundled [`ttf_parser::Face`] for `slot`.
    #[inline]
    pub fn face(&self, slot: FontSlot) -> Option<&Face<'static>> {
        self.faces[slot.idx()].as_deref()
    }

    /// Fetch or rasterize `glyph_id` for `(family, size_px, weight)` from the primary face.
    pub fn get_or_rasterize(
        &mut self,
        face: &Face<'_>,
        family: FontFamily,
        size_px: u16,
        weight: Weight,
        glyph_id: GlyphId,
    ) -> &CachedGlyph {
        let slot = FontSlot::primary(family, weight);
        self.store.get_or_rasterize(face, slot, size_px, glyph_id)
    }

    /// Shape `text` (hitting the bounded LRU shaped-run cache for steady-state strings).
    pub fn shape_run(&mut self, family: FontFamily, size_px: u16, weight: Weight, base_dir: Option<Direction>, text: &str) -> ShapedRun {
        if text.len() <= MAX_CACHED_RUN_BYTES {
            self.runs.get_or_shape(&self.faces, family, size_px, weight, base_dir, text).clone()
        } else {
            shape_with_faces(&self.faces, family, size_px, weight, base_dir, text)
        }
    }

    /// Measure `(width_px, height_px)` of single-line `text` using the atlas's shaped-run cache.
    pub fn measure_text(&mut self, family: FontFamily, size_px: u16, weight: Weight, text: &str) -> (u32, u32) {
        if size_px == 0 {
            return (0, 0);
        }
        let primary = FontSlot::primary(family, weight);
        if text.is_empty() {
            let line_h = self.faces[primary.idx()].as_deref().map_or(size_px as u32, |f| font_metrics_px(f, size_px).2);
            return (0, line_h);
        }
        if text.len() <= MAX_CACHED_RUN_BYTES {
            let run = self.runs.get_or_shape(&self.faces, family, size_px, weight, None, text);
            (ceil_f32(run.width) as u32, run.line_height)
        } else {
            let run = shape_with_faces(&self.faces, family, size_px, weight, None, text);
            (ceil_f32(run.width) as u32, run.line_height)
        }
    }

    /// Wrap `text` into lines fitting within `max_width_px` using UAX #14 line break opportunities
    /// and real shaped-run widths.
    pub fn wrap_lines(
        &mut self,
        family: FontFamily,
        size_px: u16,
        weight: Weight,
        text: &str,
        max_width_px: u32,
    ) -> Vec<core::ops::Range<usize>> {
        let mut lines = Vec::new();
        if text.is_empty() {
            return lines;
        }
        let breaks = line_breaks(text);
        let mut line_start = 0usize;
        let mut last_good_end = 0usize;

        for br in breaks {
            let end = br.byte_offset;
            let trimmed = text[line_start..end].trim_end_matches(['\r', '\n']);
            let trimmed_no_sp = trimmed.trim_end_matches(' ');
            let (w, _) = self.measure_text(family, size_px, weight, trimmed_no_sp);

            if w <= max_width_px || last_good_end <= line_start {
                last_good_end = end;
                if br.kind == BreakKind::Mandatory {
                    let clean_end = line_start + trimmed.len();
                    lines.push(line_start..clean_end);
                    line_start = end;
                    last_good_end = end;
                }
            } else {
                let clean = text[line_start..last_good_end].trim_end_matches([' ', '\r', '\n']);
                lines.push(line_start..(line_start + clean.len()));
                line_start = last_good_end;
                while line_start < end && text.as_bytes()[line_start] == b' ' {
                    line_start += 1;
                }
                last_good_end = end;
                if br.kind == BreakKind::Mandatory {
                    let tail = text[line_start..end].trim_end_matches(['\r', '\n']);
                    if !tail.is_empty() || line_start < end {
                        lines.push(line_start..(line_start + tail.len()));
                    }
                    line_start = end;
                    last_good_end = end;
                }
            }
        }
        lines
    }
}

/// Parse the bundled TrueType [`Face`] for `family` (Regular weight).
#[inline]
pub fn bundled_face(family: FontFamily) -> Option<Face<'static>> {
    bundled_face_weighted(family, Weight::Regular)
}

/// Parse the bundled TrueType [`Face`] for `(family, weight)`.
#[inline]
pub fn bundled_face_weighted(family: FontFamily, weight: Weight) -> Option<Face<'static>> {
    Face::parse(FontSlot::primary(family, weight).bytes(), 0).ok()
}

/// Shape `text` without an atlas (returns visual glyphs, advances, and metrics).
pub fn shape_text(family: FontFamily, size_px: u16, weight: Weight, base_dir: Option<Direction>, text: &str) -> ShapedRun {
    let faces = parse_all_faces();
    shape_with_faces(&faces, family, size_px, weight, base_dir, text)
}

/// Font vertical metrics in pixels: `(ascent, descent_positive, line_height)`.
pub fn font_metrics_px(face: &Face<'_>, size_px: u16) -> (i32, i32, u32) {
    let upem = (face.units_per_em() as f32).max(1.0);
    let scale = (size_px as f32) / upem;
    let asc = ceil_f32((face.ascender() as f32) * scale).max(1.0) as i32;
    let desc = ceil_f32((-(face.descender() as f32)) * scale).max(0.0) as i32;
    let line_h = ((asc + desc) as u32).max(size_px as u32);
    (asc, desc, line_h)
}

/// Measure rendered `(width_px, height_px)` of single-line `text` in `(family, size_px, weight)`.
pub fn measure_text(family: FontFamily, size_px: u16, weight: Weight, text: &str) -> (u32, u32) {
    if size_px == 0 {
        return (0, 0);
    }
    let primary = FontSlot::primary(family, weight);
    let cache = primary_metrics(primary);
    if cache.ensure_loaded(primary) {
        let line_h = cache.line_height(size_px);
        if text.is_empty() {
            return (0, line_h);
        }
        // Monospace ASCII has fixed advance, zero kerning, and zero ligatures.
        if family == FontFamily::Mono && text.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return (ceil_f32(cache.ascii_width(size_px, text)) as u32, line_h);
        }
    }
    let run = shape_text(family, size_px, weight, None, text);
    (ceil_f32(run.width) as u32, run.line_height)
}

/// Return the valid UTF-8 byte index in `text` whose caret position is nearest to `rel_x`
/// (horizontal offset in logical pixels from the start of `text`).
pub fn char_index_at_x(family: FontFamily, px: u16, weight: Weight, text: &str, rel_x: i32) -> usize {
    if rel_x <= 0 || text.is_empty() || px == 0 {
        return 0;
    }
    let target = rel_x as f32;
    let primary = FontSlot::primary(family, weight);
    if family == FontFamily::Mono && text.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        let cache = primary_metrics(primary);
        if cache.ensure_loaded(primary) {
            let upem = (cache.units_per_em.load(Ordering::Relaxed) as f32).max(1.0);
            let scale = (px as f32) / upem;
            let mut pen_x = 0.0f32;
            for (byte_idx, b) in text.bytes().enumerate() {
                let adv = cache.ascii_adv[(b - 0x20) as usize].load(Ordering::Relaxed);
                let step = (adv as f32) * scale;
                if target < pen_x + step * 0.5 {
                    return byte_idx;
                }
                pen_x += step;
            }
            return text.len();
        }
    }

    let run = shape_text(family, px, weight, None, text);
    let mut pen_x = 0.0f32;
    let mut i = 0usize;
    while i < run.glyphs.len() {
        let cluster = run.glyphs[i].cluster as usize;
        let rtl = run.glyphs[i].rtl;
        let mut cluster_adv = run.glyphs[i].x_advance;
        let mut j = i + 1;
        while j < run.glyphs.len() && run.glyphs[j].cluster as usize == cluster {
            cluster_adv += run.glyphs[j].x_advance;
            j += 1;
        }
        let mid = pen_x + cluster_adv * 0.5;
        if target < mid {
            if !rtl {
                return cluster.min(text.len());
            } else {
                // Next logical boundary after this cluster.
                return crate::grapheme::next_grapheme_boundary(text, cluster.min(text.len()));
            }
        }
        pen_x += cluster_adv;
        i = j;
    }
    text.len()
}

/// Return the horizontal pixel offset from the start of `text` to `byte_idx`.
///
/// UTF-8 safe: clamps `byte_idx` to `text.len()` and aligns down to a valid character boundary.
pub fn x_for_char_index(family: FontFamily, px: u16, weight: Weight, text: &str, byte_idx: usize) -> i32 {
    if px == 0 || text.is_empty() || byte_idx == 0 {
        return 0;
    }
    let mut clamped = byte_idx.min(text.len());
    while clamped > 0 && !text.is_char_boundary(clamped) {
        clamped -= 1;
    }
    if clamped == 0 {
        return 0;
    }
    let prefix = &text[..clamped];
    let primary = FontSlot::primary(family, weight);
    if family == FontFamily::Mono && prefix.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        let cache = primary_metrics(primary);
        if cache.ensure_loaded(primary) {
            return round_f32(cache.ascii_width(px, prefix)) as i32;
        }
    }
    let run = shape_text(family, px, weight, None, prefix);
    round_f32(run.width) as i32
}

/// Blit a pre-shaped run into `canvas` at physical `(phys_x, phys_y)` with physical font `phys_size`.
#[allow(clippy::too_many_arguments)]
fn draw_shaped_run_phys(
    canvas: &mut Canvas<'_>,
    store: &mut GlyphStore,
    faces: &[Option<RbFace<'static>>; FontSlot::COUNT],
    run: &ShapedRun,
    phys_x: i32,
    phys_y: i32,
    phys_size: u16,
    color: Color,
) -> i32 {
    let baseline_y = phys_y + run.ascent;
    let mut pen_x = phys_x as f32;
    let stride = canvas.stride as usize;
    let clip = canvas.clip.intersect(canvas.bounds());
    if clip.is_empty() {
        return phys_x;
    }

    for g in &run.glyphs {
        let Some(ref rb_face) = faces[g.font.idx()] else {
            pen_x += g.x_advance;
            continue;
        };
        let glyph = store.get_or_rasterize(rb_face, g.font, phys_size, GlyphId(g.glyph_id));
        let gx0 = round_f32(pen_x + g.x_offset) as i32 + (glyph.offset_x as i32);
        let gy0 = baseline_y - (round_f32(g.y_offset) as i32) + (glyph.offset_y as i32);
        let gw = glyph.width as i32;
        let gh = glyph.height as i32;

        if gw > 0 && gh > 0 {
            let sx0 = (clip.x - gx0).max(0);
            let sy0 = (clip.y - gy0).max(0);
            let sx1 = (clip.right() - gx0).min(gw);
            let sy1 = (clip.bottom() - gy0).min(gh);
            if sx0 < sx1 && sy0 < sy1 {
                let gw_u = glyph.width as usize;
                for gy in sy0..sy1 {
                    let dst_y = (gy0 + gy) as usize;
                    let dst_row = dst_y * stride;
                    let src_row = (gy as usize) * gw_u;
                    for gx in sx0..sx1 {
                        let cov = glyph.alpha[src_row + gx as usize];
                        if cov != 0 {
                            let dst_x = (gx0 + gx) as usize;
                            let dst = &mut canvas.pixels[dst_row + dst_x];
                            *dst = blend_pixel_linear(*dst, color, cov);
                        }
                    }
                }
            }
        }
        pen_x += g.x_advance;
    }

    round_f32(pen_x) as i32
}

/// Draw single-line `text` at logical `(x, y)` using real OpenType shaping, script fallback,
/// UAX #9 bidi reordering, and linear-light sRGB glyph compositing at `canvas.scale_pct`.
/// Returns the final logical pen `x` coordinate.
#[allow(clippy::too_many_arguments)]
pub fn draw_text(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    x: i32,
    y: i32,
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    color: Color,
    text: &str,
) -> i32 {
    draw_text_bidi(canvas, atlas, x, y, family, size_px, weight, None, color, text)
}

/// Draw single-line `text` with an explicit UAX #9 base paragraph direction (`None` = auto-detect).
/// Returns the final logical pen `x` coordinate.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_bidi(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    x: i32,
    y: i32,
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    base_dir: Option<Direction>,
    color: Color,
    text: &str,
) -> i32 {
    if text.is_empty() || size_px == 0 || color.a == 0 {
        return x;
    }
    let phys_size = canvas.to_phys_u16(size_px);
    if phys_size == 0 {
        return x;
    }
    let phys_x = canvas.to_phys_i32(x);
    let phys_y = canvas.to_phys_i32(y);

    let phys_end = if text.len() <= MAX_CACHED_RUN_BYTES {
        let run = atlas.runs.get_or_shape(&atlas.faces, family, phys_size, weight, base_dir, text);
        draw_shaped_run_phys(canvas, &mut atlas.store, &atlas.faces, run, phys_x, phys_y, phys_size, color)
    } else {
        let run = shape_with_faces(&atlas.faces, family, phys_size, weight, base_dir, text);
        draw_shaped_run_phys(canvas, &mut atlas.store, &atlas.faces, &run, phys_x, phys_y, phys_size, color)
    };
    canvas.from_phys_i32(phys_end)
}

/// Draw single-line text clipped cleanly with an ellipsis (`…`) if wider than logical `max_width`.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_truncated(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    x: i32,
    y: i32,
    max_width: u32,
    family: FontFamily,
    size_px: u16,
    weight: Weight,
    color: Color,
    text: &str,
) -> i32 {
    if text.is_empty() || size_px == 0 || color.a == 0 || max_width == 0 {
        return x;
    }
    let phys_size = canvas.to_phys_u16(size_px);
    let phys_max_w = canvas.to_phys_u32(max_width);
    if phys_size == 0 || phys_max_w == 0 {
        return x;
    }

    let full_run = atlas.shape_run(family, phys_size, weight, None, text);
    let clip_logical_h = ((full_run.line_height as u64 * 100) / (canvas.scale_pct as u64).max(1)) as u32 + 4;
    let mut clipped = canvas.with_clip(Rect::new(x, y, max_width, clip_logical_h));

    if ceil_f32(full_run.width) as u32 <= phys_max_w {
        let phys_x = clipped.to_phys_i32(x);
        let phys_y = clipped.to_phys_i32(y);
        let phys_end = draw_shaped_run_phys(&mut clipped, &mut atlas.store, &atlas.faces, &full_run, phys_x, phys_y, phys_size, color);
        return clipped.from_phys_i32(phys_end);
    }

    let ellipsis = "…";
    let ell_run = atlas.shape_run(family, phys_size, weight, None, ellipsis);
    let ell_w = ceil_f32(ell_run.width) as u32;
    if ell_w > phys_max_w {
        return x;
    }
    let budget = phys_max_w.saturating_sub(ell_w);

    // Binary search on extended grapheme cluster boundaries so truncation never splits a cluster.
    let bounds = crate::grapheme::grapheme_boundaries(text);
    let mut lo = 0usize;
    let mut hi = bounds.len().saturating_sub(1);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let candidate = text[..bounds[mid]].trim_end();
        let cand_run = atlas.shape_run(family, phys_size, weight, None, candidate);
        if ceil_f32(cand_run.width) as u32 <= budget {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let prefix = text[..bounds[lo]].trim_end();
    let phys_x = clipped.to_phys_i32(x);
    let phys_y = clipped.to_phys_i32(y);
    let after_prefix = if prefix.is_empty() {
        phys_x
    } else {
        let p_run = atlas.shape_run(family, phys_size, weight, None, prefix);
        draw_shaped_run_phys(&mut clipped, &mut atlas.store, &atlas.faces, &p_run, phys_x, phys_y, phys_size, color)
    };
    let phys_end = draw_shaped_run_phys(&mut clipped, &mut atlas.store, &atlas.faces, &ell_run, after_prefix, phys_y, phys_size, color);
    clipped.from_phys_i32(phys_end)
}

/// Flattens TrueType contours (quadratic & cubic Béziers) into directed line segments
/// in pixel space (origin at baseline pen, `y` pointing down).
struct OutlineCollector {
    scale: f32,
    segments: Vec<(f32, f32, f32, f32)>,
    start_x: f32,
    start_y: f32,
    cur_x: f32,
    cur_y: f32,
    has_cur: bool,
    min_x: f32,
    min_y: f32,
    max_x: f32,
    max_y: f32,
}

impl OutlineCollector {
    fn new(scale: f32) -> Self {
        Self {
            scale,
            segments: Vec::with_capacity(64),
            start_x: 0.0,
            start_y: 0.0,
            cur_x: 0.0,
            cur_y: 0.0,
            has_cur: false,
            min_x: f32::INFINITY,
            min_y: f32::INFINITY,
            max_x: f32::NEG_INFINITY,
            max_y: f32::NEG_INFINITY,
        }
    }

    #[inline]
    fn push_seg(&mut self, x0: f32, y0: f32, x1: f32, y1: f32) {
        self.min_x = self.min_x.min(x0).min(x1);
        self.min_y = self.min_y.min(y0).min(y1);
        self.max_x = self.max_x.max(x0).max(x1);
        self.max_y = self.max_y.max(y0).max(y1);
        if (y1 - y0).abs() > 1e-6 {
            self.segments.push((x0, y0, x1, y1));
        }
    }
}

impl OutlineBuilder for OutlineCollector {
    fn move_to(&mut self, x: f32, y: f32) {
        let px = x * self.scale;
        let py = -y * self.scale;
        self.start_x = px;
        self.start_y = py;
        self.cur_x = px;
        self.cur_y = py;
        self.has_cur = true;
    }

    fn line_to(&mut self, x: f32, y: f32) {
        let px = x * self.scale;
        let py = -y * self.scale;
        if self.has_cur {
            self.push_seg(self.cur_x, self.cur_y, px, py);
        }
        self.cur_x = px;
        self.cur_y = py;
    }

    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        let x0 = self.cur_x;
        let y0 = self.cur_y;
        let cx = x1 * self.scale;
        let cy = -y1 * self.scale;
        let x2 = x * self.scale;
        let y2 = -y * self.scale;

        let err = ((x0 + x2 - 2.0 * cx).abs() + (y0 + y2 - 2.0 * cy).abs()) * 0.25;
        let steps = (ceil_f32(sqrt_f32((err / 0.12).max(0.0))) as usize).clamp(1, 28);
        let inv = 1.0 / (steps as f32);
        let mut px = x0;
        let mut py = y0;
        for s in 1..=steps {
            let t = (s as f32) * inv;
            let u = 1.0 - t;
            let nx = u * u * x0 + 2.0 * u * t * cx + t * t * x2;
            let ny = u * u * y0 + 2.0 * u * t * cy + t * t * y2;
            self.push_seg(px, py, nx, ny);
            px = nx;
            py = ny;
        }
        self.cur_x = x2;
        self.cur_y = y2;
    }

    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        let x0 = self.cur_x;
        let y0 = self.cur_y;
        let c1x = x1 * self.scale;
        let c1y = -y1 * self.scale;
        let c2x = x2 * self.scale;
        let c2y = -y2 * self.scale;
        let x3 = x * self.scale;
        let y3 = -y * self.scale;

        let d1 = (x0 - 2.0 * c1x + c2x).abs() + (y0 - 2.0 * c1y + c2y).abs();
        let d2 = (c1x - 2.0 * c2x + x3).abs() + (c1y - 2.0 * c2y + y3).abs();
        let err = d1.max(d2) * 0.3;
        let steps = (ceil_f32(sqrt_f32((err / 0.12).max(0.0))) as usize).clamp(2, 32);
        let inv = 1.0 / (steps as f32);
        let mut px = x0;
        let mut py = y0;
        for s in 1..=steps {
            let t = (s as f32) * inv;
            let u = 1.0 - t;
            let nx = u * u * u * x0 + 3.0 * u * u * t * c1x + 3.0 * u * t * t * c2x + t * t * t * x3;
            let ny = u * u * u * y0 + 3.0 * u * u * t * c1y + 3.0 * u * t * t * c2y + t * t * t * y3;
            self.push_seg(px, py, nx, ny);
            px = nx;
            py = ny;
        }
        self.cur_x = x3;
        self.cur_y = y3;
    }

    fn close(&mut self) {
        if self.has_cur {
            self.push_seg(self.cur_x, self.cur_y, self.start_x, self.start_y);
            self.cur_x = self.start_x;
            self.cur_y = self.start_y;
        }
    }
}

/// Accumulate exact analytical pixel coverage of directed segment `(x0, y0) -> (x1, y1)`
/// into row-major prefix-sum buffer `buf` of stride `w + 1` and height `h`.
pub fn accumulate_segment(buf: &mut [f32], w: usize, h: usize, x0: f32, y0: f32, x1: f32, y1: f32) {
    let dir = if y1 > y0 { 1.0f32 } else { -1.0f32 };
    let (mut sx0, mut sy0, sx1, mut sy1) = if y1 > y0 { (x0, y0, x1, y1) } else { (x1, y1, x0, y0) };

    if sy1 <= 0.0 || sy0 >= (h as f32) {
        return;
    }
    let dy_total = sy1 - sy0;
    if dy_total <= 1e-6 {
        return;
    }
    let dx_per_dy = (sx1 - sx0) / dy_total;

    if sy0 < 0.0 {
        sx0 += -sy0 * dx_per_dy;
        sy0 = 0.0;
    }
    if sy1 > (h as f32) {
        sy1 = h as f32;
    }

    let row_start = (floor_f32(sy0) as i32).clamp(0, (h as i32) - 1) as usize;
    let row_end = (ceil_f32(sy1) as i32 - 1).clamp(0, (h as i32) - 1) as usize;
    let stride = w + 1;

    for iy in row_start..=row_end {
        let ry0 = sy0.max(iy as f32);
        let ry1 = sy1.min((iy + 1) as f32);
        if ry1 <= ry0 {
            continue;
        }
        let rx0 = sx0 + (ry0 - sy0) * dx_per_dy;
        let rx1 = sx0 + (ry1 - sy0) * dx_per_dy;
        let row_off = iy * stride;

        let (lx0, ly0, lx1, ly1) = if rx0 <= rx1 { (rx0, ry0, rx1, ry1) } else { (rx1, ry1, rx0, ry0) };
        let r_dx = lx1 - lx0;
        let r_dy = ly1 - ly0;

        if r_dx < 1e-5 {
            let cdy = dir * (ry1 - ry0);
            let mx_world = 0.5 * (rx0 + rx1);
            if mx_world <= 0.0 {
                buf[row_off] += cdy;
            } else if mx_world < (w as f32) {
                let ix = floor_f32(mx_world) as usize;
                let frac = (mx_world - ix as f32).clamp(0.0, 1.0);
                buf[row_off + ix] += (1.0 - frac) * cdy;
                buf[row_off + ix + 1] += frac * cdy;
            }
            continue;
        }

        let dy_per_dx = r_dy / r_dx;
        let c_start = floor_f32(lx0) as i32;
        let c_end = (ceil_f32(lx1) as i32 - 1).max(c_start);
        for ix_i in c_start..=c_end {
            let cx0 = lx0.max(ix_i as f32);
            let cx1 = lx1.min((ix_i + 1) as f32);
            if cx1 <= cx0 {
                continue;
            }
            let cy0 = ly0 + (cx0 - lx0) * dy_per_dx;
            let cy1 = ly0 + (cx1 - lx0) * dy_per_dx;
            let seg_h = (cy1 - cy0).abs();
            let cdy = dir * seg_h;

            if ix_i < 0 {
                buf[row_off] += cdy;
            } else if (ix_i as usize) < w {
                let ix = ix_i as usize;
                let frac = (0.5 * (cx0 + cx1) - ix as f32).clamp(0.0, 1.0);
                buf[row_off + ix] += (1.0 - frac) * cdy;
                buf[row_off + ix + 1] += frac * cdy;
            }
        }
    }
}

/// Rasterize directed closed outline segments into a `w × h` coverage alpha buffer (`0..=255`).
pub fn rasterize_segments_alpha(segments: &[(f32, f32, f32, f32)], ox: f32, oy: f32, w: usize, h: usize) -> Vec<u8> {
    if w == 0 || h == 0 {
        return Vec::new();
    }
    let mut buf = vec![0.0f32; (w + 1) * h];
    for &(x0, y0, x1, y1) in segments {
        accumulate_segment(&mut buf, w, h, x0 - ox, y0 - oy, x1 - ox, y1 - oy);
    }
    let mut alpha = vec![0u8; w * h];
    let stride = w + 1;
    for y in 0..h {
        let mut acc = 0.0f32;
        let b_row = y * stride;
        let a_row = y * w;
        for x in 0..w {
            acc += buf[b_row + x];
            let cov = acc.abs().min(1.0);
            alpha[a_row + x] = (cov * 255.0 + 0.5) as u8;
        }
    }
    alpha
}

/// Rasterize a single glyph from its true TrueType outline at `size_px` (zero faux weight smear).
fn rasterize_glyph_clean(face: &Face<'_>, glyph_id: GlyphId, size_px: u16) -> CachedGlyph {
    let upem = (face.units_per_em() as f32).max(1.0);
    let scale = (size_px as f32) / upem;
    let adv_exact = (face.glyph_hor_advance(glyph_id).unwrap_or(face.units_per_em() / 2) as f32) * scale;
    let adv_px = round_f32(adv_exact) as i16;

    let mut collector = OutlineCollector::new(scale);
    if face.outline_glyph(glyph_id, &mut collector).is_none() || collector.segments.is_empty() {
        return CachedGlyph { width: 0, height: 0, offset_x: 0, offset_y: 0, advance: adv_px, alpha: Vec::new() };
    }

    let min_x = floor_f32(collector.min_x) as i32;
    let min_y = floor_f32(collector.min_y) as i32;
    let max_x = ceil_f32(collector.max_x) as i32;
    let max_y = ceil_f32(collector.max_y) as i32;

    let w = (max_x - min_x).clamp(0, 256) as usize;
    let h = (max_y - min_y).clamp(0, 256) as usize;
    if w == 0 || h == 0 {
        return CachedGlyph { width: 0, height: 0, offset_x: 0, offset_y: 0, advance: adv_px, alpha: Vec::new() };
    }

    let alpha = rasterize_segments_alpha(&collector.segments, min_x as f32, min_y as f32, w, h);

    CachedGlyph { width: w as u16, height: h as u16, offset_x: min_x as i16, offset_y: min_y as i16, advance: adv_px, alpha }
}
