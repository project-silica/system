//! ChaCha20 (RFC 8439 section 2.4): a 256-bit key, a 96-bit nonce and a
//! 32-bit block counter make a key stream that is added to the data.

use silica_accel::chacha20 as accel;

/// What block `counter` starts from (section 2.3).
fn state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for (w, b) in init[4..12].iter_mut().zip(key.as_chunks().0) {
        *w = u32::from_le_bytes(*b);
    }
    init[12] = counter;
    for (w, b) in init[13..].iter_mut().zip(nonce.as_chunks().0) {
        *w = u32::from_le_bytes(*b);
    }
    init
}

/// The 64-byte block of key stream number `counter`.
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = state(key, counter, nonce);
    let out = accel::block(&init);
    crate::wipe_words(&mut init);
    out
}

/// The key stream's first eight blocks: [`crate::aead`] makes its one-time key
/// of block 0 and encrypts from block 1, so a short message takes one step.
pub(crate) fn front(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; accel::LEN] {
    let mut init = state(key, 0, nonce);
    let mut out = [0; accel::LEN];
    accel::xor(&init, &mut out);
    crate::wipe_words(&mut init);
    out
}

/// Add the key stream from block `counter` on to `data` in place: the same
/// call encrypts and decrypts. The counter does not wrap: `data` may be at
/// most 2^32 - `counter` blocks long, as RFC 8439 requires.
pub fn apply(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let blocks = data.len().div_ceil(64) as u64;
    assert!(blocks == 0 || u64::from(counter) + blocks - 1 <= u64::from(u32::MAX), "ChaCha20's block counter would wrap");
    let mut init = state(key, counter, nonce);
    let (wide, rest) = data.as_chunks_mut::<{ accel::LEN }>();
    for chunk in wide {
        accel::xor(&init, chunk);
        init[12] = init[12].wrapping_add(accel::BLOCKS as u32);
    }
    if rest.len() > 64 {
        let mut ks = [0; accel::LEN];
        accel::xor(&init, &mut ks);
        accel::add(rest, &ks);
        // The keystream is as secret as the key.
        crate::wipe(&mut ks);
    } else if !rest.is_empty() {
        let mut ks = accel::block(&init);
        accel::add(rest, &ks);
        crate::wipe(&mut ks);
    }
    crate::wipe_words(&mut init);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn rfc8439_block() {
        // Section 2.3.2.
        let key: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")[..32].try_into().unwrap();
        let nonce: [u8; 12] = hex("000000090000004a00000000")[..12].try_into().unwrap();
        let want = hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e
                        d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
        assert_eq!(block(&key, 1, &nonce)[..], want[..64]);
    }

    #[test]
    fn rfc8439_encryption() {
        // Section 2.4.2.
        let key: [u8; 32] = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")[..32].try_into().unwrap();
        let nonce: [u8; 12] = hex("000000000000004a00000000")[..12].try_into().unwrap();
        let mut text =
            *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        apply(&key, 1, &nonce, &mut text);
        let want = hex("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b
                        f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8
                        07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736
                        5af90bbf74a35be6b40b8eedf2785e42874d");
        assert_eq!(text[..], want[..text.len()]);
    }
}

#[cfg(test)]
mod wide_tests {
    use super::*;

    #[test]
    fn wide_kernel_is_the_block_function() {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| (i * 31 + 1) as u8);
        // Every length around the wide kernel's 512 bytes, and counters
        // near where the low word carries.
        for len in [0usize, 1, 63, 64, 511, 512, 513, 1024, 1100, 4096] {
            for counter in [0u32, 1, 0xffff_fff0 - 80] {
                let mut data: [u8; 4096] = core::array::from_fn(|i| (i * 13) as u8);
                let mut want = data;
                apply(&key, counter, &nonce, &mut data[..len]);
                for (n, chunk) in want[..len].chunks_mut(64).enumerate() {
                    let ks = block(&key, counter + n as u32, &nonce);
                    for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                        *d ^= k;
                    }
                }
                assert_eq!(data[..], want[..], "len {len} counter {counter}");
            }
        }
    }

    #[test]
    fn counter_reaching_u32_max_exactly_succeeds() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let mut data = [0x33u8; 512];
        let mut want = data;
        apply(&key, 0xFFFF_FFF8, &nonce, &mut data);
        for (n, chunk) in want.chunks_mut(64).enumerate() {
            let ks = block(&key, 0xFFFF_FFF8 + n as u32, &nonce);
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
        }
        assert_eq!(data, want);
    }

    #[test]
    #[should_panic(expected = "ChaCha20's block counter would wrap")]
    fn counter_wrapping_past_u32_max_panics() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let mut data = [0u8; 513];
        apply(&key, 0xFFFF_FFF8, &nonce, &mut data);
    }
}
