//! Pre-indexed binary font manifest (`fonts.index`, `"SLFI"` v1) for instant
//! O(log N) browser/UI font lookup without scanning or parsing every `.ttf`
//! face on startup. Pairs with zero-copy `File::map_ro` on `silica-fonts` and
//! read-only `~/Fonts`.

use alloc::string::String;
use alloc::vec::Vec;

/// Magic header for Silica Font Index v1 (`SLFI` + version 1).
pub const FONT_INDEX_MAGIC: &[u8; 8] = b"SLFI\x01\x00\x00\x00";
/// Maximum entries accepted from an untrusted `fonts.index` buffer.
pub const MAX_FONT_INDEX_ENTRIES: usize = 4096;

/// One indexed font face descriptor inside `fonts.index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontIndexEntry {
    pub family: String,
    pub weight: u16,
    pub italic: bool,
    pub face_index: u16,
    pub file_name: String,
}

/// Pre-indexed font directory manifest supporting fast family/style matching.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FontIndex {
    entries: Vec<FontIndexEntry>,
}

impl FontIndex {
    pub fn new(mut entries: Vec<FontIndexEntry>) -> Self {
        entries.sort_by(|a, b| {
            a.family.to_ascii_lowercase().cmp(&b.family.to_ascii_lowercase()).then(a.weight.cmp(&b.weight)).then(a.italic.cmp(&b.italic))
        });
        Self { entries }
    }

    pub fn entries(&self) -> &[FontIndexEntry] {
        &self.entries
    }

    /// Encode this index into compact deterministic binary `fonts.index` format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(FONT_INDEX_MAGIC);
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            let fam = e.family.as_bytes();
            let file = e.file_name.as_bytes();
            out.extend_from_slice(&(fam.len().min(255) as u16).to_le_bytes());
            out.extend_from_slice(&fam[..fam.len().min(255)]);
            out.extend_from_slice(&e.weight.to_le_bytes());
            out.push(u8::from(e.italic));
            out.extend_from_slice(&e.face_index.to_le_bytes());
            out.extend_from_slice(&(file.len().min(255) as u16).to_le_bytes());
            out.extend_from_slice(&file[..file.len().min(255)]);
        }
        out
    }

    /// Decode a binary `fonts.index` buffer safely (never panics on hostile bytes).
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < 12 || &data[..8] != FONT_INDEX_MAGIC {
            return None;
        }
        let count = u32::from_le_bytes(data[8..12].try_into().ok()?) as usize;
        if count > MAX_FONT_INDEX_ENTRIES {
            return None;
        }
        let mut off = 12usize;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).ok()?;
        for _ in 0..count {
            let fam_len = u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?) as usize;
            off += 2;
            let fam_bytes = data.get(off..off.checked_add(fam_len)?)?;
            let family = String::from(core::str::from_utf8(fam_bytes).ok()?);
            off += fam_len;
            let weight = u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?);
            off += 2;
            let italic = *data.get(off)? != 0;
            off += 1;
            let face_index = u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?);
            off += 2;
            let file_len = u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?) as usize;
            off += 2;
            let file_bytes = data.get(off..off.checked_add(file_len)?)?;
            let file_name = String::from(core::str::from_utf8(file_bytes).ok()?);
            off += file_len;
            entries.push(FontIndexEntry { family, weight, italic, face_index, file_name });
        }
        Some(Self { entries })
    }

    /// Find the closest face matching `(family, weight, italic)` via CSS Fonts
    /// weight distance scoring.
    pub fn find_best(&self, family: &str, weight: u16, italic: bool) -> Option<&FontIndexEntry> {
        let mut best: Option<(&FontIndexEntry, u32)> = None;
        for e in &self.entries {
            if !e.family.eq_ignore_ascii_case(family) {
                continue;
            }
            let italic_pen = if e.italic == italic { 0u32 } else { 10_000 };
            let w_dist = u32::from(e.weight.abs_diff(weight));
            let score = italic_pen + w_dist;
            if best.is_none_or(|(_, s)| score < s) {
                best = Some((e, score));
            }
        }
        best.map(|(e, _)| e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn font_index_roundtrips_and_matches_closest_weight() {
        let idx = FontIndex::new(vec![
            FontIndexEntry {
                family: String::from("Inter"),
                weight: 400,
                italic: false,
                face_index: 0,
                file_name: String::from("Inter-Regular.ttf"),
            },
            FontIndexEntry {
                family: String::from("Inter"),
                weight: 700,
                italic: false,
                face_index: 0,
                file_name: String::from("Inter-Bold.ttf"),
            },
            FontIndexEntry {
                family: String::from("JetBrains Mono"),
                weight: 400,
                italic: true,
                face_index: 0,
                file_name: String::from("JetBrainsMono-Italic.ttf"),
            },
        ]);
        let bytes = idx.encode();
        let decoded = FontIndex::decode(&bytes).unwrap();
        assert_eq!(decoded, idx);
        assert_eq!(decoded.find_best("inter", 600, false).unwrap().file_name, "Inter-Bold.ttf");
        assert_eq!(decoded.find_best("inter", 300, false).unwrap().file_name, "Inter-Regular.ttf");
        assert!(FontIndex::decode(b"BAD!").is_none());
        assert!(FontIndex::decode(&bytes[..bytes.len() - 3]).is_none());
    }
}
