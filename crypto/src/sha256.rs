//! SHA-256 (FIPS 180-4) and HMAC-SHA-256 (RFC 2104): what a TPM 2.0 and
//! UEFI's measurements speak. Silica's own structures use BLAKE2s; this is
//! here for the peers that do not.

pub const LEN: usize = 32;
const BLOCK: usize = 64;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// A hash under way.
#[derive(Clone)]
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; BLOCK],
    filled: usize,
    bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Sha256 {
        Sha256::new()
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        crate::wipe(&mut self.buf);
        crate::wipe_words(&mut self.h);
    }
}

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256 {
            h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: [0; BLOCK],
            filled: 0,
            bytes: 0,
        }
    }

    fn block(h: &mut [u32; 8], block: &[u8; BLOCK]) {
        let mut w = [0u32; 64];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
        crate::wipe_words(&mut w);
    }

    pub fn update(&mut self, mut data: &[u8]) -> &mut Sha256 {
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        if self.filled > 0 {
            let n = data.len().min(BLOCK - self.filled);
            self.buf[self.filled..self.filled + n].copy_from_slice(&data[..n]);
            self.filled += n;
            data = &data[n..];
            if self.filled < BLOCK {
                return self;
            }
            Sha256::block(&mut self.h, &self.buf);
            self.filled = 0;
        }
        let (blocks, rest) = data.as_chunks::<BLOCK>();
        for b in blocks {
            Sha256::block(&mut self.h, b);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
        self
    }

    pub fn finish(mut self) -> [u8; LEN] {
        let bits = self.bytes.wrapping_mul(8);
        let mut pad = [0u8; BLOCK + 8];
        pad[0] = 0x80;
        // To 56 bytes into a block, then the length.
        let zeros = (BLOCK + 56 - 1 - self.filled) % BLOCK;
        self.update_raw(&pad[..1 + zeros]);
        self.update_raw(&bits.to_be_bytes());
        let mut out = [0u8; LEN];
        for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            *o = w.to_be_bytes();
        }
        out
    }

    fn update_raw(&mut self, data: &[u8]) {
        let bytes = self.bytes;
        self.update(data);
        self.bytes = bytes;
    }
}

/// The hash of `parts`, one after another.
pub fn hash(parts: &[&[u8]]) -> [u8; LEN] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finish()
}

/// HMAC-SHA-256 of `parts` under `key` (any length).
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; LEN] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..LEN].copy_from_slice(&hash(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut pad = [0x36u8; BLOCK];
    for (p, x) in pad.iter_mut().zip(&k) {
        *p ^= x;
    }
    let mut inner = Sha256::new();
    inner.update(&pad);
    for p in parts {
        inner.update(p);
    }
    let mut inner = inner.finish();
    for (p, x) in pad.iter_mut().zip(&k) {
        *p = 0x5c ^ x;
    }
    let out = hash(&[&pad, &inner]);
    crate::wipe(&mut k);
    crate::wipe(&mut pad);
    crate::wipe(&mut inner);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// FIPS 180-4's examples and the lengths around a block's padding.
    #[test]
    fn fips_180_4_vectors() {
        assert_eq!(hash(&[b""])[..], hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        assert_eq!(hash(&[b"abc"])[..], hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(
            hash(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"])[..],
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
        let million = std::vec![b'a'; 1_000_000];
        assert_eq!(hash(&[&million])[..], hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    }

    /// However the input is cut into updates, the hash is the same.
    #[test]
    fn updates_in_any_pieces() {
        let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        for len in 0..data.len() {
            let whole = hash(&[&data[..len]]);
            for cut in [0, 1.min(len), len / 3, len / 2, len.saturating_sub(1), 55.min(len), 56.min(len), 63.min(len), 64.min(len)] {
                assert_eq!(hash(&[&data[..cut], &data[cut..len]]), whole, "{len} cut at {cut}");
            }
        }
    }

    /// RFC 4231, test cases 1, 2, 3, 6 and 7.
    #[test]
    fn rfc_4231_hmac_vectors() {
        assert_eq!(hmac(&[0x0b; 20], &[b"Hi There"])[..], hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
        assert_eq!(
            hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])[..],
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(hmac(&[0xaa; 20], &[&[0xdd; 50]])[..], hex("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"));
        assert_eq!(
            hmac(&[0xaa; 131], &[b"Test Using Larger Than Block-Size Key - Hash Key First"])[..],
            hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
        );
        assert_eq!(
            hmac(
                &[0xaa; 131],
                &[b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."]
            )[..],
            hex("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")
        );
    }
}
