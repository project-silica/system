//! Poly1305 (RFC 8439 section 2.5): a one-time authenticator. The 32-byte
//! key must never authenticate two messages; [`crate::aead`] derives a
//! fresh one for each.
//!
//! Three 44-bit limbs and 128-bit products, the shape of
//! poly1305-donna-64 (every machine Silica runs on multiplies 64 by 64 in
//! one instruction): no branch or index depends on the key or the message.

const M44: u64 = 0xfff_ffff_ffff;
const M42: u64 = 0x3ff_ffff_ffff;

/// A Poly1305 computation in progress.
pub struct Poly1305 {
    r: [u64; 3],
    s: [u64; 2],
    h: [u64; 3],
    pad: [u64; 2],
    buf: [u8; 16],
    len: usize,
}

fn le(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3], b[at + 4], b[at + 5], b[at + 6], b[at + 7]])
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        // r, clamped as the RFC says.
        let (t0, t1) = (le(key, 0), le(key, 8));
        let r = [t0 & 0xffc_0fff_ffff, ((t0 >> 44) | (t1 << 20)) & 0xfff_ffc0_ffff, (t1 >> 24) & 0x00f_ffff_fc0f];
        let s = [r[1] * 20, r[2] * 20];
        Poly1305 { r, s, h: [0; 3], pad: [le(key, 16), le(key, 24)], buf: [0; 16], len: 0 }
    }

    /// Whole 16-byte blocks; `hibit` is 2^128 for each (in the top limb),
    /// 0 for the padded last one (whose 1 byte is already in it).
    fn blocks(&mut self, m: &[[u8; 16]], hibit: u64) {
        let [r0, r1, r2] = self.r.map(u128::from);
        let [s1, s2] = self.s.map(u128::from);
        let [mut h0, mut h1, mut h2] = self.h;
        for m in m {
            // No sum here can overflow (limbs are below 2^45 going in, the
            // multipliers below 2^47: each product is below 2^92, three
            // of them below 2^94), so none is checked: this loop is what
            // every sealed block's time is spent in.
            let (t0, t1) = (le(m, 0), le(m, 8));
            h0 = h0.wrapping_add(t0 & M44);
            h1 = h1.wrapping_add(((t0 >> 44) | (t1 << 20)) & M44);
            h2 = h2.wrapping_add(((t1 >> 24) & M42) | hibit);
            let (a0, a1, a2) = (u128::from(h0), u128::from(h1), u128::from(h2));
            let m = |x: u128, y: u128| x.wrapping_mul(y);
            let d0 = m(a0, r0).wrapping_add(m(a1, s2)).wrapping_add(m(a2, s1));
            let mut d1 = m(a0, r1).wrapping_add(m(a1, r0)).wrapping_add(m(a2, s2));
            let mut d2 = m(a0, r2).wrapping_add(m(a1, r1)).wrapping_add(m(a2, r0));
            let mut c = (d0 >> 44) as u64;
            h0 = d0 as u64 & M44;
            d1 = d1.wrapping_add(u128::from(c));
            c = (d1 >> 44) as u64;
            h1 = d1 as u64 & M44;
            d2 = d2.wrapping_add(u128::from(c));
            c = (d2 >> 42) as u64;
            h2 = d2 as u64 & M42;
            h0 = h0.wrapping_add(c.wrapping_mul(5));
            c = h0 >> 44;
            h0 &= M44;
            h1 = h1.wrapping_add(c);
        }
        self.h = [h0, h1, h2];
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.len > 0 {
            let take = (16 - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len < 16 {
                return;
            }
            let b = self.buf;
            self.blocks(&[b], 1 << 40);
            self.len = 0;
        }
        let (blocks, rest) = data.as_chunks::<16>();
        self.blocks(blocks, 1 << 40);
        self.buf[..rest.len()].copy_from_slice(rest);
        self.len = rest.len();
    }

    /// Pad what was given so far with zeros to a multiple of 16 bytes (the
    /// AEAD's layout).
    pub fn pad16(&mut self) {
        if self.len > 0 {
            self.buf[self.len..].fill(0);
            let b = self.buf;
            self.blocks(&[b], 1 << 40);
            self.len = 0;
        }
    }

    pub fn finish(mut self) -> [u8; 16] {
        if self.len > 0 {
            let mut b = [0u8; 16];
            b[..self.len].copy_from_slice(&self.buf[..self.len]);
            b[self.len] = 1;
            self.blocks(&[b], 0);
        }
        let [mut h0, mut h1, mut h2] = self.h;
        // Carry fully.
        let mut c = h1 >> 44;
        h1 &= M44;
        h2 += c;
        c = h2 >> 42;
        h2 &= M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
        c = h1 >> 44;
        h1 &= M44;
        h2 += c;
        c = h2 >> 42;
        h2 &= M42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= M44;
        h1 += c;
        // g = h - p = h + 5 - 2^130; take it when it did not go negative.
        let mut g0 = h0 + 5;
        c = g0 >> 44;
        g0 &= M44;
        let mut g1 = h1 + c;
        c = g1 >> 44;
        g1 &= M44;
        let g2 = (h2 + c).wrapping_sub(1 << 42);
        // All ones when g2 did not borrow (h >= p), else zero.
        let take_g = (g2 >> 63).wrapping_sub(1);
        h0 = (h0 & !take_g) | (g0 & take_g);
        h1 = (h1 & !take_g) | (g1 & take_g);
        h2 = (h2 & !take_g) | (g2 & M42 & take_g);
        // h mod 2^128, then + pad.
        let lo = u128::from(h0 | h1 << 44) + u128::from(self.pad[0]);
        let hi = u128::from(h1 >> 20 | h2 << 24) + u128::from(self.pad[1]) + (lo >> 64);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&(lo as u64).to_le_bytes());
        out[8..].copy_from_slice(&(hi as u64).to_le_bytes());
        self.h = [h0, h1, h2];
        out
    }
}

/// The tag of `message` under the one-time `key`.
pub fn tag(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    p.update(message);
    p.finish()
}

fn wipe_wide(w: &mut [u64]) {
    for x in w.iter_mut() {
        *x = 0;
    }
    core::hint::black_box(w);
}

impl Poly1305 {
    /// Its key (`r`, `s`, `pad`) and what it computed are secret: zeroed,
    /// as dropping it does.
    fn forget(&mut self) {
        wipe_wide(&mut self.r);
        wipe_wide(&mut self.s);
        wipe_wide(&mut self.h);
        wipe_wide(&mut self.pad);
        crate::wipe(&mut self.buf);
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.forget();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    /// What it holds of its one-time key and of the message is gone once it
    /// is done with (`forget`, which its drop runs; `finish` drops it).
    #[test]
    fn its_key_and_state_are_zeroed_when_done_with() {
        let mut p = Poly1305::new(&[0x5a; 32]);
        p.update(b"a message whose tag is secret until sent");
        assert!(p.r.iter().chain(&p.s).chain(&p.pad).any(|w| *w != 0) && p.h.iter().any(|w| *w != 0));
        p.forget();
        assert!(p.r.iter().chain(&p.s).chain(&p.h).chain(&p.pad).all(|w| *w == 0) && p.buf.iter().all(|b| *b == 0));
    }

    #[test]
    fn rfc8439_tag() {
        // Section 2.5.2.
        let key: [u8; 32] = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")[..32].try_into().unwrap();
        let t = tag(&key, b"Cryptographic Forum Research Group");
        assert_eq!(t[..], hex("a8061dc1305136c6c22b8baf0c0127a9")[..16]);
    }

    #[test]
    fn pieces_make_the_whole() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8 * 7 + 3);
        let msg: [u8; 200] = core::array::from_fn(|i| (i * 31) as u8);
        let whole = tag(&key, &msg);
        for split in [0, 1, 15, 16, 17, 33, 100, 199, 200] {
            let mut p = Poly1305::new(&key);
            p.update(&msg[..split]);
            p.update(&msg[split..]);
            assert_eq!(p.finish(), whole, "split at {split}");
        }
    }

    #[test]
    fn rfc8439_appendix_a3_edge_cases() {
        // Test vector #5: h reaches p exactly in the last reduction.
        let mut key = [0u8; 32];
        key[0] = 2;
        let t = tag(&key, &[0xff; 16]);
        assert_eq!(t[..], hex("03000000000000000000000000000000")[..16]);
        // Test vector #6: the pad's carry wraps around 2^128.
        let mut key = [0u8; 32];
        key[0] = 2;
        key[16..].fill(0xff);
        let mut m = [0u8; 16];
        m[0] = 2;
        let t = tag(&key, &m);
        assert_eq!(t[..], hex("03000000000000000000000000000000")[..16]);
        // Test vector #8: h is p exactly before the pad.
        let mut key = [0u8; 32];
        key[0] = 1;
        let m = hex("fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101");
        let t = tag(&key, &m[..48]);
        assert_eq!(t[..], hex("00000000000000000000000000000000")[..16]);
    }
}

#[cfg(test)]
mod against_the_definition {
    use super::*;

    /// The tag by the RFC's own description, with numbers as wide as it
    /// takes and no thought for speed: ((sum of blocks * r^k) mod p) + s.
    fn slow(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
        // 2^130 - 5 fits no integer type: work in 5 limbs of 32 bits, bit
        // by bit (Russian peasant multiplication), reducing as we go.
        type N = [u64; 5];
        const P: N = [0xffff_fffb, 0xffff_ffff, 0xffff_ffff, 0xffff_ffff, 3];
        fn norm(a: &mut N) {
            for i in 0..4 {
                a[i + 1] += a[i] >> 32;
                a[i] &= 0xffff_ffff;
            }
        }
        fn ge(a: &N, b: &N) -> bool {
            for i in (0..5).rev() {
                if a[i] != b[i] {
                    return a[i] > b[i];
                }
            }
            true
        }
        fn sub(a: &mut N, b: &N) {
            let mut borrow = 0i64;
            for i in 0..5 {
                let d = a[i] as i64 - b[i] as i64 - borrow;
                borrow = (d < 0) as i64;
                a[i] = (d + (borrow << 32)) as u64;
            }
        }
        fn add_mod(a: &N, b: &N) -> N {
            let mut r = [0u64; 5];
            for i in 0..5 {
                r[i] = a[i] + b[i];
            }
            norm(&mut r);
            while ge(&r, &P) {
                sub(&mut r, &P);
            }
            r
        }
        fn mul_mod(a: &N, b: &N) -> N {
            let mut r = [0u64; 5];
            for bit in (0..131).rev() {
                r = add_mod(&r, &r);
                if b[bit / 32] >> (bit % 32) & 1 == 1 {
                    r = add_mod(&r, a);
                }
            }
            r
        }
        let word = |b: &[u8], i: usize| u64::from(u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]));
        let mut rk = *key;
        for i in [3, 7, 11, 15] {
            rk[i] &= 15;
        }
        for i in [4, 8, 12] {
            rk[i] &= 252;
        }
        let r: N = [word(&rk, 0), word(&rk, 1), word(&rk, 2), word(&rk, 3), 0];
        let mut h: N = [0; 5];
        for chunk in msg.chunks(16) {
            let mut b = [0u8; 20];
            b[..chunk.len()].copy_from_slice(chunk);
            b[chunk.len()] = 1;
            let n: N = [word(&b, 0), word(&b, 1), word(&b, 2), word(&b, 3), word(&b, 4)];
            h = mul_mod(&add_mod(&h, &n), &r);
        }
        let mut out = [0u8; 16];
        let mut carry = 0u64;
        for i in 0..4 {
            let v = h[i] + word(&key[16..], i) + carry;
            carry = v >> 32;
            out[4 * i..4 * i + 4].copy_from_slice(&(v as u32).to_le_bytes());
        }
        out
    }

    #[test]
    fn every_length_and_the_values_that_carry() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..400 {
            let mut key = [0u8; 32];
            let mut msg = [0u8; 150];
            // Random bytes, and the extremes that make limbs carry: all
            // ones, all zeros, in key and message.
            for b in key.iter_mut().chain(msg.iter_mut()) {
                *b = match round % 4 {
                    0 => next() as u8,
                    1 => 0xff,
                    2 => [0, 0xff][(next() & 1) as usize],
                    _ => [0xff, 0xfe, 0xfb, 0x00][(next() & 3) as usize],
                };
            }
            let len = round % msg.len();
            assert_eq!(tag(&key, &msg[..len]), slow(&key, &msg[..len]), "round {round}");
        }
    }
}
