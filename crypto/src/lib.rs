#![no_std]
#![forbid(unsafe_code)]

pub mod aead;
pub mod aes_gcm;
pub mod blake2s;
pub mod chacha20;
pub mod ecdsa;
pub mod hash;
mod modular;
pub mod noise;
pub mod poly1305;
pub mod rsa;
pub mod sha256;
pub mod siphash;
pub mod x25519;

pub fn equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    (u16::from(d).wrapping_sub(1) >> 8) & 1 == 1
}

pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        *x = 0;
    }
    core::hint::black_box(b);
}

pub fn wipe_words(w: &mut [u32]) {
    for x in w.iter_mut() {
        *x = 0;
    }
    core::hint::black_box(w);
}

#[cfg(test)]
pub(crate) fn hex(s: &str) -> [u8; 256] {
    let mut out = [0u8; 256];
    let s: &[u8] = s.as_bytes();
    let digits = s.iter().filter(|c| c.is_ascii_hexdigit()).count();
    assert!(digits % 2 == 0 && digits / 2 <= 256);
    let mut n = 0;
    let mut hi = None;
    for c in s.iter().filter(|c| c.is_ascii_hexdigit()) {
        let v = (*c as char).to_digit(16).unwrap() as u8;
        match hi.take() {
            None => hi = Some(v),
            Some(h) => {
                out[n] = h << 4 | v;
                n += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn equal_is_equality() {
        assert!(super::equal(b"abc", b"abc"));
        assert!(!super::equal(b"abc", b"abd"));
        assert!(!super::equal(b"abc", b"ab"));
        assert!(super::equal(b"", b""));
        for i in 0..=255u8 {
            assert_eq!(super::equal(&[i], &[0x5a]), i == 0x5a);
        }
    }
}
