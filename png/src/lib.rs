//! PNG (ISO/IEC 15948) encoding and decoding, `no_std`, no unsafe code.
//!
//! Decoding reads every valid PNG: all bit depths and colour types, `tRNS`
//! transparency and Adam7 interlacing. The input is untrusted (icons inside
//! third-party bundles): chunk CRCs and the zlib checksum are verified, a
//! critical chunk Silica does not know is refused (as the standard requires),
//! and the caller bounds the pixel count before any image memory is taken.
//! Colour-management chunks (`gAMA`, `cHRM`, `iCCP`, `sRGB`) are not applied:
//! pixels are taken to be sRGB, which is what the renderer composes in.
//!
//! Encoding writes 8-bit RGB (opaque images) or RGBA with per-row adaptive
//! filters and real DEFLATE compression, so committed golden images stay
//! small; it is deterministic, byte for byte.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

pub mod deflate;
pub mod inflate;

pub use inflate::InflateError;

/// Compute a deterministic 64-bit FNV-1a hash over a `BGRA8888` pixel buffer.
pub fn fnv1a_bgra(bgra: &[u32]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    for &px in bgra {
        for b in px.to_le_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// CRC-32 (ISO 3309), as PNG chunks use it.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    let c = crc32(&out[start..]);
    out.extend_from_slice(&c.to_be_bytes());
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i16::from(a) + i16::from(b) - i16::from(c);
    let (pa, pb, pc) = ((p - i16::from(a)).abs(), (p - i16::from(b)).abs(), (p - i16::from(c)).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Filter one row with filter `kind` into `out` (without the filter byte).
fn filter_row(kind: u8, row: &[u8], prior: &[u8], bpp: usize, out: &mut [u8]) {
    for i in 0..row.len() {
        let a = if i >= bpp { row[i - bpp] } else { 0 };
        let b = prior[i];
        let c = if i >= bpp { prior[i - bpp] } else { 0 };
        out[i] = row[i].wrapping_sub(match kind {
            0 => 0,
            1 => a,
            2 => b,
            3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
            _ => paeth(a, b, c),
        });
    }
}

/// Encode a `BGRA8888` (`0xAARRGGBB`, straight alpha) image as PNG. Pixels
/// past the end of `bgra` are opaque black.
pub fn encode_bgra_png(width: u32, height: u32, bgra: &[u32]) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let px = |i: usize| bgra.get(i).copied().unwrap_or(0xFF00_0000);
    let opaque = (0..w * h).all(|i| px(i) >> 24 == 0xFF);
    let channels = if opaque { 3 } else { 4 };
    let stride = w * channels;

    let mut raw = Vec::with_capacity((stride + 1) * h);
    let mut prior = vec![0u8; stride];
    let mut row = vec![0u8; stride];
    let mut trial = vec![0u8; stride];
    let mut best = vec![0u8; stride];
    for y in 0..h {
        for x in 0..w {
            let p = px(y * w + x);
            let rgba = [(p >> 16) as u8, (p >> 8) as u8, p as u8, (p >> 24) as u8];
            row[x * channels..x * channels + channels].copy_from_slice(&rgba[..channels]);
        }
        // The filter whose output has the smallest sum of absolute values
        // (the standard's recommended heuristic).
        let mut best_kind = 0;
        let mut best_cost = u64::MAX;
        for kind in 0..5u8 {
            filter_row(kind, &row, &prior, channels, &mut trial);
            let cost: u64 = trial.iter().map(|&v| u64::from((v as i8).unsigned_abs())).sum();
            if cost < best_cost {
                best_cost = cost;
                best_kind = kind;
                best.copy_from_slice(&trial);
            }
        }
        raw.push(best_kind);
        raw.extend_from_slice(&best);
        core::mem::swap(&mut prior, &mut row);
    }

    let mut png = Vec::new();
    png.extend_from_slice(SIGNATURE);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = if opaque { 2 } else { 6 };
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &deflate::zlib_compress(&raw));
    push_chunk(&mut png, b"IEND", &[]);
    png
}

/// A decoded image: `BGRA8888` pixels (`0xAARRGGBB`, straight alpha), row by
/// row with no padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

/// Why a PNG was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PngError {
    /// Not a PNG: the 8-byte signature is wrong.
    Signature,
    /// A chunk runs past the end of the data.
    Truncated,
    /// A chunk's CRC does not match its contents.
    Crc,
    /// The header is missing, malformed, or names an invalid combination of
    /// bit depth, colour type, compression, filter or interlace method.
    Header,
    /// Chunks out of the order the standard requires (`IHDR` first, `PLTE`
    /// before `IDAT`, `IDAT`s together, `IEND` last), or a required one missing.
    Order,
    /// A critical chunk this decoder does not know.
    UnknownCritical([u8; 4]),
    /// A palette that is empty, too long, not a multiple of 3, or a pixel
    /// index past its end; or a `tRNS` chunk that does not fit the image.
    Palette,
    /// The image has more pixels than the caller allowed.
    TooLarge,
    /// The image data is not a valid zlib stream.
    Compressed(InflateError),
    /// The decompressed data has the wrong length or an unknown row filter.
    Data,
}

struct Header {
    width: usize,
    height: usize,
    depth: u8,
    color: u8,
    interlaced: bool,
}

impl Header {
    fn channels(&self) -> usize {
        match self.color {
            0 | 3 => 1,
            4 => 2,
            2 => 3,
            _ => 4,
        }
    }

    fn bits_per_pixel(&self) -> usize {
        self.channels() * usize::from(self.depth)
    }

    fn row_bytes(&self, width: usize) -> usize {
        (width * self.bits_per_pixel()).div_ceil(8)
    }

    /// Bytes to the corresponding byte of the previous pixel (at least 1).
    fn filter_bpp(&self) -> usize {
        self.bits_per_pixel().div_ceil(8)
    }
}

fn parse_header(d: &[u8]) -> Result<Header, PngError> {
    if d.len() != 13 {
        return Err(PngError::Header);
    }
    let width = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    let height = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
    let (depth, color, compression, filter, interlace) = (d[8], d[9], d[10], d[11], d[12]);
    let depth_ok = match color {
        0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(depth, 1 | 2 | 4 | 8),
        2 | 4 | 6 => matches!(depth, 8 | 16),
        _ => false,
    };
    // The standard limits each dimension to 2^31 - 1.
    if width == 0
        || height == 0
        || width > i32::MAX as u32
        || height > i32::MAX as u32
        || !depth_ok
        || compression != 0
        || filter != 0
        || interlace > 1
    {
        return Err(PngError::Header);
    }
    Ok(Header { width: width as usize, height: height as usize, depth, color, interlaced: interlace == 1 })
}

/// Undo the row filters of one (sub-)image in place; `data` holds `height`
/// rows of a filter byte and `row_bytes` bytes. Returns the unfiltered rows.
fn unfilter(data: &[u8], row_bytes: usize, height: usize, bpp: usize) -> Result<Vec<u8>, PngError> {
    let mut out = vec![0u8; row_bytes * height];
    for y in 0..height {
        let src = &data[y * (row_bytes + 1)..(y + 1) * (row_bytes + 1)];
        let kind = src[0];
        let (done, rest) = out.split_at_mut(y * row_bytes);
        let prior = if y > 0 { &done[(y - 1) * row_bytes..] } else { &[][..] };
        let row = &mut rest[..row_bytes];
        for i in 0..row_bytes {
            let a = if i >= bpp { row[i - bpp] } else { 0 };
            let b = prior.get(i).copied().unwrap_or(0);
            let c = if i >= bpp { prior.get(i - bpp).copied().unwrap_or(0) } else { 0 };
            row[i] = src[1 + i].wrapping_add(match kind {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                4 => paeth(a, b, c),
                _ => return Err(PngError::Data),
            });
        }
    }
    Ok(out)
}

fn sample(row: &[u8], index: usize, depth: u8) -> u16 {
    match depth {
        16 => u16::from_be_bytes([row[index * 2], row[index * 2 + 1]]),
        8 => u16::from(row[index]),
        _ => {
            let bit = index * usize::from(depth);
            let shift = 8 - usize::from(depth) - bit % 8;
            u16::from(row[bit / 8] >> shift) & ((1 << depth) - 1)
        }
    }
}

fn to8(v: u16, depth: u8) -> u8 {
    match depth {
        16 => ((u32::from(v) * 255 + 32767) / 65535) as u8,
        8 => v as u8,
        _ => (u32::from(v) * 255 / ((1u32 << depth) - 1)) as u8,
    }
}

fn argb(r: u8, g: u8, b: u8, a: u8) -> u32 {
    u32::from(a) << 24 | u32::from(r) << 16 | u32::from(g) << 8 | u32::from(b)
}

struct Colors<'a> {
    palette: &'a [u8],
    palette_alpha: &'a [u8],
    /// The `tRNS` key colour of a grey or truecolour image, in raw samples.
    key: Option<[u16; 3]>,
}

/// Convert row `y` of a (sub-)image into pixels.
fn row_pixels(h: &Header, colors: &Colors<'_>, row: &[u8], width: usize, mut put: impl FnMut(usize, u32)) -> Result<(), PngError> {
    let d = h.depth;
    for x in 0..width {
        let px = match h.color {
            0 => {
                let g = sample(row, x, d);
                let a = if colors.key.is_some_and(|k| k[0] == g) { 0 } else { 255 };
                let g8 = to8(g, d);
                argb(g8, g8, g8, a)
            }
            2 => {
                let (r, g, b) = (sample(row, 3 * x, d), sample(row, 3 * x + 1, d), sample(row, 3 * x + 2, d));
                let a = if colors.key == Some([r, g, b]) { 0 } else { 255 };
                argb(to8(r, d), to8(g, d), to8(b, d), a)
            }
            3 => {
                let i = usize::from(sample(row, x, d));
                let rgb = colors.palette.get(3 * i..3 * i + 3).ok_or(PngError::Palette)?;
                let a = colors.palette_alpha.get(i).copied().unwrap_or(255);
                argb(rgb[0], rgb[1], rgb[2], a)
            }
            4 => {
                let g = to8(sample(row, 2 * x, d), d);
                argb(g, g, g, to8(sample(row, 2 * x + 1, d), d))
            }
            _ => argb(
                to8(sample(row, 4 * x, d), d),
                to8(sample(row, 4 * x + 1, d), d),
                to8(sample(row, 4 * x + 2, d), d),
                to8(sample(row, 4 * x + 3, d), d),
            ),
        };
        put(x, px);
    }
    Ok(())
}

/// Adam7 passes: (x start, y start, x step, y step).
const ADAM7: [(usize, usize, usize, usize); 7] =
    [(0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2)];

fn pass_size(total: usize, start: usize, step: usize) -> usize {
    if total > start { (total - start).div_ceil(step) } else { 0 }
}

/// Decode a PNG of at most `max_pixels` pixels.
pub fn decode(data: &[u8], max_pixels: usize) -> Result<Image, PngError> {
    if data.get(..8) != Some(&SIGNATURE[..]) {
        return Err(PngError::Signature);
    }
    let mut pos = 8;
    let mut header: Option<Header> = None;
    let mut palette: &[u8] = &[];
    let mut trns: Option<&[u8]> = None;
    let mut idat = Vec::new();
    // 0: before IDAT, 1: in the IDAT run, 2: after it.
    let mut idat_state = 0;
    let mut ended = false;
    while !ended {
        let len_bytes = data.get(pos..pos + 4).ok_or(PngError::Truncated)?;
        let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        if len > i32::MAX as usize {
            return Err(PngError::Truncated);
        }
        let end = pos.checked_add(12 + len).ok_or(PngError::Truncated)?;
        let chunk = data.get(pos + 4..end).ok_or(PngError::Truncated)?;
        let (kind_body, crc) = chunk.split_at(4 + len);
        // Under the fuzzer the checksums are not checked, so mutations reach
        // the parsers behind them instead of stopping here.
        if !cfg!(fuzzing) && crc32(kind_body) != u32::from_be_bytes([crc[0], crc[1], crc[2], crc[3]]) {
            return Err(PngError::Crc);
        }
        let kind: [u8; 4] = [kind_body[0], kind_body[1], kind_body[2], kind_body[3]];
        let body = &kind_body[4..];
        pos = end;
        if header.is_none() && &kind != b"IHDR" {
            return Err(PngError::Order);
        }
        if idat_state == 1 && &kind != b"IDAT" {
            idat_state = 2;
        }
        match &kind {
            b"IHDR" => {
                if header.is_some() {
                    return Err(PngError::Order);
                }
                header = Some(parse_header(body)?);
            }
            b"PLTE" => {
                if idat_state != 0 || !palette.is_empty() {
                    return Err(PngError::Order);
                }
                if body.is_empty() || body.len() % 3 != 0 || body.len() > 256 * 3 {
                    return Err(PngError::Palette);
                }
                palette = body;
            }
            b"tRNS" => {
                if idat_state != 0 {
                    return Err(PngError::Order);
                }
                trns = Some(body);
            }
            b"IDAT" => {
                if idat_state == 2 {
                    return Err(PngError::Order);
                }
                idat_state = 1;
                idat.extend_from_slice(body);
            }
            b"IEND" => ended = true,
            _ if kind[0] & 0x20 == 0 => return Err(PngError::UnknownCritical(kind)),
            _ => {}
        }
    }
    let h = header.ok_or(PngError::Order)?;
    if idat_state == 0 || (h.color == 3 && palette.is_empty()) {
        return Err(PngError::Order);
    }
    let pixels = h.width.checked_mul(h.height).ok_or(PngError::TooLarge)?;
    if pixels > max_pixels {
        return Err(PngError::TooLarge);
    }

    let mut colors = Colors { palette, palette_alpha: &[], key: None };
    if let Some(t) = trns {
        match h.color {
            0 if t.len() == 2 => colors.key = Some([u16::from_be_bytes([t[0], t[1]]), 0, 0]),
            2 if t.len() == 6 => {
                colors.key = Some([u16::from_be_bytes([t[0], t[1]]), u16::from_be_bytes([t[2], t[3]]), u16::from_be_bytes([t[4], t[5]])])
            }
            3 if t.len() <= palette.len() / 3 => colors.palette_alpha = t,
            _ => return Err(PngError::Palette),
        }
    }

    let bpp = h.filter_bpp();
    let mut out = vec![0u32; pixels];
    if h.interlaced {
        let expected: usize = ADAM7
            .iter()
            .map(|&(xs, ys, dx, dy)| {
                let (pw, ph) = (pass_size(h.width, xs, dx), pass_size(h.height, ys, dy));
                if pw == 0 || ph == 0 { 0 } else { (h.row_bytes(pw) + 1) * ph }
            })
            .sum();
        let raw = inflate::zlib_decompress(&idat, expected).map_err(PngError::Compressed)?;
        if raw.len() != expected {
            return Err(PngError::Data);
        }
        let mut off = 0;
        for &(xs, ys, dx, dy) in &ADAM7 {
            let (pw, ph) = (pass_size(h.width, xs, dx), pass_size(h.height, ys, dy));
            if pw == 0 || ph == 0 {
                continue;
            }
            let rb = h.row_bytes(pw);
            let len = (rb + 1) * ph;
            let rows = unfilter(&raw[off..off + len], rb, ph, bpp)?;
            off += len;
            for py in 0..ph {
                let y = ys + py * dy;
                row_pixels(&h, &colors, &rows[py * rb..(py + 1) * rb], pw, |px, v| out[y * h.width + xs + px * dx] = v)?;
            }
        }
    } else {
        let rb = h.row_bytes(h.width);
        let expected = (rb + 1) * h.height;
        let raw = inflate::zlib_decompress(&idat, expected).map_err(PngError::Compressed)?;
        if raw.len() != expected {
            return Err(PngError::Data);
        }
        let rows = unfilter(&raw, rb, h.height, bpp)?;
        for y in 0..h.height {
            row_pixels(&h, &colors, &rows[y * rb..(y + 1) * rb], h.width, |x, v| out[y * h.width + x] = v)?;
        }
    }
    Ok(Image { width: h.width as u32, height: h.height as u32, pixels: out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient(w: u32, h: u32, alpha: bool) -> Vec<u32> {
        (0..w * h)
            .map(|i| {
                let (x, y) = (i % w, i / w);
                let a = if alpha { (x * 255 / w.max(1)) as u8 } else { 255 };
                argb((x * 7) as u8, (y * 3) as u8, ((x ^ y) * 5) as u8, a)
            })
            .collect()
    }

    #[test]
    fn round_trips_opaque_and_translucent_images() {
        for &(w, h) in &[(1u32, 1u32), (3, 7), (64, 48), (257, 5)] {
            for alpha in [false, true] {
                let px = gradient(w, h, alpha);
                let png = encode_bgra_png(w, h, &px);
                let img = decode(&png, usize::MAX).expect("decode own output");
                assert_eq!((img.width, img.height), (w, h));
                assert_eq!(img.pixels, px, "{w}x{h} alpha={alpha}");
            }
        }
    }

    #[test]
    fn compresses_flat_ui_images() {
        let px = vec![0xFFF0_F0F0u32; 640 * 400];
        let png = encode_bgra_png(640, 400, &px);
        assert!(png.len() < 4096, "a flat 640x400 image took {} bytes", png.len());
        assert_eq!(decode(&png, usize::MAX).expect("decode").pixels, px);
    }

    #[test]
    fn round_trips_streams_of_many_blocks() {
        // Pseudo-random bytes with some repeats: well over one block of symbols.
        let mut x = 0x1234_5678u32;
        let data: Vec<u8> = (0..400_000)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                if i % 7 < 3 { (i / 64) as u8 } else { x as u8 }
            })
            .collect();
        let z = deflate::zlib_compress(&data);
        assert_eq!(inflate::zlib_decompress(&z, data.len()).expect("inflate"), data);
    }

    #[test]
    fn encoding_is_deterministic() {
        let px = gradient(100, 30, true);
        assert_eq!(encode_bgra_png(100, 30, &px), encode_bgra_png(100, 30, &px));
    }

    #[test]
    fn refuses_bad_input_without_panicking() {
        let png = encode_bgra_png(16, 16, &gradient(16, 16, false));
        assert_eq!(decode(&png[..20], usize::MAX), Err(PngError::Truncated));
        assert_eq!(decode(b"GIF89a..", usize::MAX), Err(PngError::Signature));
        assert_eq!(decode(&png, 255), Err(PngError::TooLarge));
        let mut bad = png.clone();
        let last_idat_byte = bad.len() - 12 - 5;
        bad[last_idat_byte] ^= 0x40;
        assert_eq!(decode(&bad, usize::MAX), Err(PngError::Crc));
        // Every truncation and every single-byte corruption is refused or
        // decoded, never a panic.
        for cut in 0..png.len() {
            let _ = decode(&png[..cut], usize::MAX);
        }
        for i in 8..png.len() {
            let mut c = png.clone();
            c[i] = c[i].wrapping_add(0x55);
            let _ = decode(&c, usize::MAX);
        }
    }

    /// Build a PNG from raw (already filtered) scanlines with the given header.
    fn handmade(w: u32, h: u32, depth: u8, color: u8, interlace: u8, extra: &[(&[u8; 4], &[u8])], raw: &[u8]) -> Vec<u8> {
        let mut png = Vec::new();
        png.extend_from_slice(SIGNATURE);
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&w.to_be_bytes());
        ihdr[4..8].copy_from_slice(&h.to_be_bytes());
        ihdr[8] = depth;
        ihdr[9] = color;
        ihdr[12] = interlace;
        push_chunk(&mut png, b"IHDR", &ihdr);
        for (k, b) in extra {
            push_chunk(&mut png, k, b);
        }
        push_chunk(&mut png, b"IDAT", &deflate::zlib_compress(raw));
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    #[test]
    fn decodes_palette_grey_and_sixteen_bit_images() {
        // 2-bit palette, 4 pixels in one byte, with tRNS on index 1.
        let png =
            handmade(4, 1, 2, 3, 0, &[(b"PLTE", &[255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 9, 9]), (b"tRNS", &[255, 0])], &[0, 0b00_01_10_11]);
        let img = decode(&png, 16).expect("palette");
        assert_eq!(img.pixels, vec![argb(255, 0, 0, 255), argb(0, 255, 0, 0), argb(0, 0, 255, 255), argb(9, 9, 9, 255)]);
        // 1-bit grey: black, white.
        let img = decode(&handmade(2, 1, 1, 0, 0, &[], &[0, 0b0100_0000]), 4).expect("grey1");
        assert_eq!(img.pixels, vec![argb(0, 0, 0, 255), argb(255, 255, 255, 255)]);
        // 16-bit grey + alpha.
        let img = decode(&handmade(1, 1, 16, 4, 0, &[], &[0, 0x80, 0x00, 0xFF, 0xFF]), 1).expect("ga16");
        assert_eq!(img.pixels, vec![argb(128, 128, 128, 255)]);
        // An index past the palette is refused.
        let bad = handmade(1, 1, 8, 3, 0, &[(b"PLTE", &[1, 2, 3])], &[0, 5]);
        assert_eq!(decode(&bad, 1), Err(PngError::Palette));
        // An unknown critical chunk is refused; an unknown ancillary one is not.
        let crit = handmade(1, 1, 8, 0, 0, &[(b"ABCD", &[])], &[0, 7]);
        assert_eq!(decode(&crit, 1), Err(PngError::UnknownCritical(*b"ABCD")));
        let anc = handmade(1, 1, 8, 0, 0, &[(b"tEXt", b"k\0v")], &[0, 7]);
        assert!(decode(&anc, 1).is_ok());
    }

    #[test]
    fn decodes_adam7_interlaced_images() {
        // A 3x3 8-bit grey image whose pixel values are their index; Adam7
        // passes of a 3x3 image: 1 (0,0); 4 none; 3 none... compute generally.
        let (w, h) = (3usize, 3usize);
        let mut raw = Vec::new();
        for &(xs, ys, dx, dy) in &ADAM7 {
            let (pw, ph) = (pass_size(w, xs, dx), pass_size(h, ys, dy));
            if pw == 0 || ph == 0 {
                continue;
            }
            for py in 0..ph {
                raw.push(0);
                for px in 0..pw {
                    raw.push(((ys + py * dy) * w + xs + px * dx) as u8 * 20);
                }
            }
        }
        let img = decode(&handmade(3, 3, 8, 0, 1, &[], &raw), 9).expect("adam7");
        let want: Vec<u32> = (0..9u8).map(|i| argb(i * 20, i * 20, i * 20, 255)).collect();
        assert_eq!(img.pixels, want);
    }

    #[test]
    fn inflate_refuses_hostile_streams() {
        use inflate::{InflateError, inflate, zlib_decompress};
        // Reserved block type.
        assert_eq!(inflate(&[0b111], 10).map(|_| ()), Err(InflateError::BadBlockType));
        // Stored block with mismatched complement.
        assert_eq!(inflate(&[1, 2, 0, 0, 0], 10).map(|_| ()), Err(InflateError::BadStoredLength));
        // Output bound.
        let z = deflate::zlib_compress(&[7u8; 1000]);
        assert_eq!(zlib_decompress(&z, 999), Err(InflateError::TooLong));
        assert_eq!(zlib_decompress(&z, 1000).map(|v| v.len()), Ok(1000));
        // Checksum.
        let mut bad = z.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(zlib_decompress(&bad, 1000), Err(InflateError::BadChecksum));
        // Distance before the start: fixed block, match len 3 dist 1 at output 0.
        // bits: BFINAL=1, BTYPE=01, then length code 257 (7 bits 0000001), dist code 0 (5 bits).
        let mut w = 0u32;
        let mut n = 0;
        let mut put = |v: u32, bits: u32| {
            w |= v << n;
            n += bits;
        };
        put(1, 1);
        put(1, 2);
        put(0b1000000, 7); // 257 = code 0000001, sent MSB first
        put(0, 5);
        assert_eq!(inflate(&w.to_le_bytes(), 10).map(|_| ()), Err(InflateError::BadDistance));
    }

    #[test]
    fn deflate_clamped_huffman_trees_are_kraft_complete() {
        // Fibonacci-like skewed frequencies force Huffman depths > 7 (code-length table
        // limit) and > 15 (lit/len table limit). RFC 1951 §3.2.7 requires complete trees
        // (`sum(2^(max_len - l)) == 2^max_len`) so zlib/flate decoders accept every block.
        let mut fib = [0u32; 19];
        fib[0] = 1;
        fib[1] = 1;
        for i in 2..19 {
            fib[i] = fib[i - 1].saturating_add(fib[i - 2]);
        }
        let cl = deflate::code_lengths_for_test(&fib, 7);
        let kraft7: u64 = cl.iter().filter(|&&l| l > 0).map(|&l| 1u64 << (7 - u32::from(l))).sum();
        assert_eq!(kraft7, 1u64 << 7, "7-bit code-length Huffman tree must be Kraft-complete: {cl:?}");

        let mut skew = [0u32; 40];
        let mut v = 1u32;
        for s in &mut skew {
            *s = v;
            v = v.saturating_mul(2).min(1_000_000);
        }
        let ll = deflate::code_lengths_for_test(&skew, 15);
        let kraft15: u64 = ll.iter().filter(|&&l| l > 0).map(|&l| 1u64 << (15 - u32::from(l))).sum();
        assert_eq!(kraft15, 1u64 << 15, "15-bit lit/len Huffman tree must be Kraft-complete: {ll:?}");
    }
}
