//! DEFLATE (RFC 1951) and zlib (RFC 1950) encoding: LZ77 over a 32 KiB window
//! with hash chains and one-step lazy matching, coded with per-block dynamic
//! Huffman codes. Deterministic: the same input always gives the same bytes.

use alloc::vec;
use alloc::vec::Vec;

use super::inflate::{DIST_BASE, DIST_EXTRA, LEN_BASE, LEN_EXTRA, adler32};

const WINDOW: usize = 1 << 15;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const HASH_BITS: u32 = 15;
/// How many earlier positions with the same 3-byte hash are tried per match:
/// the encoder's time bound per input byte.
const MAX_CHAIN: usize = 128;
/// Matches at least this long are taken without looking one byte further.
const GOOD_ENOUGH: usize = 64;
/// Symbols per block: long enough to amortize a dynamic header, short enough
/// for the codes to follow changes in the data.
const BLOCK_SYMBOLS: usize = 1 << 16;
const END_OF_BLOCK: usize = 256;

#[derive(Clone, Copy)]
enum Token {
    Literal(u8),
    Match { len: u16, dist: u16 },
}

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    count: u32,
}

impl BitWriter {
    fn put(&mut self, value: u32, n: u32) {
        self.buf |= u64::from(value) << self.count;
        self.count += n;
        while self.count >= 8 {
            self.out.push(self.buf as u8);
            self.buf >>= 8;
            self.count -= 8;
        }
    }

    /// A prefix code is sent most significant bit first.
    fn put_code(&mut self, code: u16, len: u8) {
        let reversed = code.reverse_bits() >> (16 - u32::from(len));
        self.put(u32::from(reversed), u32::from(len));
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.out.push(self.buf as u8);
        }
        self.out
    }
}

fn hash3(data: &[u8], i: usize) -> usize {
    let v = u32::from(data[i]) << 16 | u32::from(data[i + 1]) << 8 | u32::from(data[i + 2]);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

struct Matcher {
    head: Vec<i32>,
    prev: Vec<i32>,
}

impl Matcher {
    fn new() -> Self {
        Matcher { head: vec![-1; 1 << HASH_BITS], prev: vec![-1; WINDOW] }
    }

    fn insert(&mut self, data: &[u8], i: usize) {
        if i + MIN_MATCH <= data.len() {
            let h = hash3(data, i);
            self.prev[i % WINDOW] = self.head[h];
            self.head[h] = i as i32;
        }
    }

    /// The longest earlier match for position `i`: (length, distance).
    fn longest(&self, data: &[u8], i: usize) -> (usize, usize) {
        if i + MIN_MATCH > data.len() {
            return (0, 0);
        }
        let max = (data.len() - i).min(MAX_MATCH);
        let mut best = (0, 0);
        let mut cand = self.head[hash3(data, i)];
        let mut chain = 0;
        while cand >= 0 && chain < MAX_CHAIN {
            let c = cand as usize;
            if i - c > WINDOW - 1 {
                break;
            }
            if data[c + best.0.min(max - 1)] == data[i + best.0.min(max - 1)] {
                let len = data[c..c + max].iter().zip(&data[i..i + max]).take_while(|(a, b)| a == b).count();
                if len > best.0 {
                    best = (len, i - c);
                    if len == max {
                        break;
                    }
                }
            }
            let next = self.prev[c % WINDOW];
            if next >= cand {
                break;
            }
            cand = next;
            chain += 1;
        }
        if best.0 >= MIN_MATCH { best } else { (0, 0) }
    }
}

/// Find matches across the whole input, handing tokens to `emit` a block at a
/// time (at most `BLOCK_SYMBOLS` held at once).
fn tokenize(data: &[u8], mut emit: impl FnMut(&[Token], bool)) {
    let mut tokens = Vec::with_capacity(BLOCK_SYMBOLS);
    let mut m = Matcher::new();
    let mut i = 0;
    while i < data.len() {
        if tokens.len() >= BLOCK_SYMBOLS {
            emit(&tokens, false);
            tokens.clear();
        }
        let (len, dist) = m.longest(data, i);
        if len >= MIN_MATCH {
            // Lazy step: a longer match one byte on wins over this one.
            if len < GOOD_ENOUGH && i + 1 < data.len() {
                m.insert(data, i);
                let (next_len, _) = m.longest(data, i + 1);
                if next_len > len {
                    tokens.push(Token::Literal(data[i]));
                    i += 1;
                    continue;
                }
                for k in i + 1..i + len {
                    m.insert(data, k);
                }
            } else {
                for k in i..i + len {
                    m.insert(data, k);
                }
            }
            tokens.push(Token::Match { len: len as u16, dist: dist as u16 });
            i += len;
        } else {
            m.insert(data, i);
            tokens.push(Token::Literal(data[i]));
            i += 1;
        }
    }
    emit(&tokens, true);
}

/// Index of the last base not above `v`.
fn bucket(bases: &[u16], v: u16) -> usize {
    bases.iter().rposition(|&b| b <= v).unwrap_or(0)
}

/// Code lengths (at most `max_len` bits) for the given symbol frequencies.
fn code_lengths(freq: &[u32], max_len: u8) -> Vec<u8> {
    let mut lengths = vec![0u8; freq.len()];
    let mut used: Vec<usize> = (0..freq.len()).filter(|&s| freq[s] > 0).collect();
    // A prefix code needs two symbols; a lone one gets a partner of length 1.
    while used.len() < 2 {
        let extra = (0..freq.len()).find(|s| !used.contains(s)).unwrap_or(0);
        used.push(extra);
    }
    // Huffman's construction over (weight, member symbols); n <= 286.
    let mut nodes: Vec<(u64, Vec<usize>)> = used.iter().map(|&s| (u64::from(freq[s]).max(1), vec![s])).collect();
    while nodes.len() > 1 {
        nodes.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1[0].cmp(&a.1[0])));
        let (wa, sa) = nodes.pop().unwrap_or((0, Vec::new()));
        let (wb, sb) = nodes.pop().unwrap_or((0, Vec::new()));
        for &s in sa.iter().chain(&sb) {
            lengths[s] += 1;
        }
        let mut members = sa;
        members.extend(sb);
        members.sort_unstable();
        nodes.push((wa + wb, members));
    }
    // Limit the depth, then lengthen the deepest short codes until the Kraft
    // sum fits again (the code stays decodable, at a small cost in size).
    let limit = u32::from(max_len);
    let mut kraft: u64 = 0;
    for l in lengths.iter_mut().filter(|l| **l > 0) {
        *l = (*l).min(max_len);
        kraft += 1u64 << (limit - u32::from(*l));
    }
    while kraft > 1u64 << limit {
        let deepest = (0..lengths.len())
            .filter(|&s| lengths[s] > 0 && lengths[s] < max_len)
            .max_by_key(|&s| (lengths[s], core::cmp::Reverse(freq[s])))
            .unwrap_or(0);
        kraft -= 1u64 << (limit - u32::from(lengths[deepest]) - 1);
        lengths[deepest] += 1;
    }
    // Restore exact Kraft completeness (`kraft == 1 << limit`): RFC 1951 §3.2.7
    // and standard decoders (zlib, Go `compress/flate`) reject under-subscribed
    // dynamic code-length Huffman trees.
    let target = 1u64 << limit;
    while kraft < target {
        let deficit = target - kraft;
        let Some(s) = (0..lengths.len())
            .filter(|&s| lengths[s] > 1 && (1u64 << (limit - u32::from(lengths[s]))) <= deficit)
            .max_by_key(|&s| (1u64 << (limit - u32::from(lengths[s])), freq[s]))
        else {
            break;
        };
        kraft += 1u64 << (limit - u32::from(lengths[s]));
        lengths[s] -= 1;
    }
    lengths
}

/// Canonical codes (RFC 1951 §3.2.2) for the given lengths.
fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let mut bl_count = [0u16; 16];
    for &l in lengths {
        bl_count[usize::from(l)] += 1;
    }
    bl_count[0] = 0;
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for bits in 1..16 {
        code = (code + bl_count[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                0
            } else {
                let c = next[usize::from(l)];
                next[usize::from(l)] += 1;
                c
            }
        })
        .collect()
}

/// The code-length sequence run-length coded with symbols 16, 17 and 18:
/// (symbol, extra bits value).
fn rle_lengths(lengths: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lengths.len() {
        let l = lengths[i];
        let run = lengths[i..].iter().take_while(|&&x| x == l).count();
        if l == 0 && run >= 3 {
            let n = run.min(138);
            out.push(if n >= 11 { (18, (n - 11) as u8) } else { (17, (n - 3) as u8) });
            i += n;
        } else if l != 0 && run >= 4 {
            out.push((l, 0));
            let n = (run - 1).min(6);
            out.push((16, (n - 3) as u8));
            i += 1 + n;
        } else {
            out.push((l, 0));
            i += 1;
        }
    }
    out
}

const CLEN_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn write_block(w: &mut BitWriter, tokens: &[Token], last: bool) {
    let mut lit_freq = [0u32; 286];
    let mut dist_freq = [0u32; 30];
    for t in tokens {
        match *t {
            Token::Literal(b) => lit_freq[usize::from(b)] += 1,
            Token::Match { len, dist } => {
                lit_freq[257 + bucket(&LEN_BASE, len)] += 1;
                dist_freq[bucket(&DIST_BASE, dist)] += 1;
            }
        }
    }
    lit_freq[END_OF_BLOCK] += 1;
    let lit_len = code_lengths(&lit_freq, 15);
    let dist_len = code_lengths(&dist_freq, 15);
    let lit_code = canonical_codes(&lit_len);
    let dist_code = canonical_codes(&dist_len);

    let hlit = lit_len.iter().rposition(|&l| l > 0).map_or(257, |p| (p + 1).max(257));
    let hdist = dist_len.iter().rposition(|&l| l > 0).map_or(1, |p| p + 1);
    let mut all = lit_len[..hlit].to_vec();
    all.extend_from_slice(&dist_len[..hdist]);
    let rle = rle_lengths(&all);
    let mut cl_freq = [0u32; 19];
    for &(s, _) in &rle {
        cl_freq[usize::from(s)] += 1;
    }
    let cl_len = code_lengths(&cl_freq, 7);
    let cl_code = canonical_codes(&cl_len);
    let hclen = CLEN_ORDER.iter().rposition(|&s| cl_len[s] > 0).map_or(4, |p| (p + 1).max(4));

    w.put(u32::from(last), 1);
    w.put(2, 2);
    w.put((hlit - 257) as u32, 5);
    w.put((hdist - 1) as u32, 5);
    w.put((hclen - 4) as u32, 4);
    for &s in &CLEN_ORDER[..hclen] {
        w.put(u32::from(cl_len[s]), 3);
    }
    for &(s, extra) in &rle {
        w.put_code(cl_code[usize::from(s)], cl_len[usize::from(s)]);
        match s {
            16 => w.put(u32::from(extra), 2),
            17 => w.put(u32::from(extra), 3),
            18 => w.put(u32::from(extra), 7),
            _ => {}
        }
    }
    for t in tokens {
        match *t {
            Token::Literal(b) => w.put_code(lit_code[usize::from(b)], lit_len[usize::from(b)]),
            Token::Match { len, dist } => {
                let l = bucket(&LEN_BASE, len);
                w.put_code(lit_code[257 + l], lit_len[257 + l]);
                w.put(u32::from(len - LEN_BASE[l]), u32::from(LEN_EXTRA[l]));
                let d = bucket(&DIST_BASE, dist);
                w.put_code(dist_code[d], dist_len[d]);
                w.put(u32::from(dist - DIST_BASE[d]), u32::from(DIST_EXTRA[d]));
            }
        }
    }
    w.put_code(lit_code[END_OF_BLOCK], lit_len[END_OF_BLOCK]);
}

/// Compress `data` into a raw DEFLATE stream.
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter { out: Vec::with_capacity(data.len() / 8 + 64), buf: 0, count: 0 };
    tokenize(data, |tokens, last| write_block(&mut w, tokens, last));
    w.finish()
}

/// Compress `data` into a zlib stream.
pub fn zlib_compress(data: &[u8]) -> Vec<u8> {
    // CMF: DEFLATE with a 32 KiB window; FLG: default level, no dictionary,
    // check bits making the pair a multiple of 31.
    let mut out = vec![0x78, 0x9C];
    out.extend(deflate(data));
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

#[cfg(test)]
pub(crate) fn code_lengths_for_test(freq: &[u32], max_len: u8) -> Vec<u8> {
    code_lengths(freq, max_len)
}
