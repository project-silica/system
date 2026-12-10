//! Tiny pure-Rust `#![no_std]` PNG encoder (uncompressed zlib stored blocks) and
//! deterministic FNV-1a framebuffer hasher for renderer self-regression verification.

use alloc::vec::Vec;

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

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(payload);
    let c = crc32(&out[crc_start..]);
    out.extend_from_slice(&c.to_be_bytes());
}

/// Encode a `BGRA8888` framebuffer slice into a valid standard RGBA PNG image.
///
/// Uses uncompressed zlib stored DEFLATE blocks so the encoder is `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero-dependency, and strictly deterministic.
pub fn encode_bgra_png(width: u32, height: u32, bgra: &[u32]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = 1 + w * 4;
    let raw_len = row_bytes.saturating_mul(h);

    // Build raw filtered RGBA scanlines + Adler-32 in one pass.
    let mut raw = Vec::with_capacity(raw_len);
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    const MOD_ADLER: u32 = 65521;

    for y in 0..h {
        raw.push(0u8); // Filter type 0 (None)
        s2 = (s2 + s1) % MOD_ADLER;
        let row_off = y * w;
        for x in 0..w {
            let px = bgra.get(row_off + x).copied().unwrap_or(0xFF00_0000);
            let b = (px & 0xFF) as u8;
            let g = ((px >> 8) & 0xFF) as u8;
            let r = ((px >> 16) & 0xFF) as u8;
            let a = ((px >> 24) & 0xFF) as u8;
            let rgba = [r, g, b, a];
            raw.extend_from_slice(&rgba);
            for byte in rgba {
                s1 += byte as u32;
                if s1 >= MOD_ADLER {
                    s1 -= MOD_ADLER;
                }
                s2 += s1;
                if s2 >= MOD_ADLER {
                    s2 -= MOD_ADLER;
                }
            }
        }
    }
    let adler = (s2 << 16) | s1;

    // Wrap raw scanlines in a zlib stream of stored DEFLATE blocks (<= 65535 bytes each).
    const MAX_BLOCK: usize = 65535;
    let num_blocks = raw.len().div_ceil(MAX_BLOCK).max(1);
    let mut zlib = Vec::with_capacity(2 + raw.len() + num_blocks * 5 + 4);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: no dict, check bits make (0x7801 % 31 == 0)

    if raw.is_empty() {
        zlib.push(0x01); // BFINAL=1, BTYPE=00
        zlib.extend_from_slice(&0u16.to_le_bytes());
        zlib.extend_from_slice(&0xFFFFu16.to_le_bytes());
    } else {
        let mut off = 0;
        while off < raw.len() {
            let rem = raw.len() - off;
            let len = rem.min(MAX_BLOCK);
            let is_last = off + len >= raw.len();
            zlib.push(if is_last { 0x01 } else { 0x00 });
            let l16 = len as u16;
            zlib.extend_from_slice(&l16.to_le_bytes());
            zlib.extend_from_slice(&(!l16).to_le_bytes());
            zlib.extend_from_slice(&raw[off..off + len]);
            off += len;
        }
    }
    zlib.extend_from_slice(&adler.to_be_bytes());

    let mut png = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    png
}
