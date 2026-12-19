//! SipHash-2-4 (Aumasson and Bernstein, 2012): a pseudorandom function of
//! short inputs under a 128-bit key, made for one job: placing what an
//! adversary names (a hash table's keys, a directory's entries) where the
//! adversary cannot predict, so it cannot pile its names in one place. It
//! is not a hash for integrity or a MAC for long messages (BLAKE2s is);
//! for a name of a few bytes it costs a tenth of a BLAKE2s block.

const C: [u64; 4] = [0x736f_6d65_7073_6575, 0x646f_7261_6e64_6f6d, 0x6c79_6765_6e65_7261, 0x7465_6462_7974_6573];

fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

fn absorb(v: &mut [u64; 4], m: u64) {
    v[3] ^= m;
    round(v);
    round(v);
    v[0] ^= m;
}

/// SipHash-2-4 of `data` under `key`.
pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let mut v = start(key);
    rest(&mut v, data, data.len())
}

/// SipHash-2-4 of `prefix`'s eight bytes (little-endian) and then `data`,
/// under `key`: a number and a name without copying them together.
#[inline(always)]
pub fn siphash24_prefixed(key: &[u8; 16], prefix: u64, data: &[u8]) -> u64 {
    let mut v = start(key);
    absorb(&mut v, prefix);
    rest(&mut v, data, 8 + data.len())
}

fn start(key: &[u8; 16]) -> [u64; 4] {
    let (k0, k1) = (u64::from_le_bytes(key[..8].try_into().unwrap_or([0; 8])), u64::from_le_bytes(key[8..].try_into().unwrap_or([0; 8])));
    [k0 ^ C[0], k1 ^ C[1], k0 ^ C[2], k1 ^ C[3]]
}

/// The words of `data`, then its tail with the whole input's length
/// (`len`), then the finalization.
fn rest(v: &mut [u64; 4], data: &[u8], len: usize) -> u64 {
    let (words, tail) = data.as_chunks::<8>();
    for w in words {
        absorb(v, u64::from_le_bytes(*w));
    }
    let mut last = [0u8; 8];
    last[..tail.len()].copy_from_slice(tail);
    absorb(v, u64::from_le_bytes(last) | (len as u64) << 56);
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::siphash24;
    use std::vec::Vec;

    /// The paper's vectors (its appendix and the reference's
    /// `vectors.h`): key 00 01 .. 0f, input 00 01 .. of each length.
    #[test]
    fn reference_vectors() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let input: Vec<u8> = (0..64).collect();
        let expected = [
            (0, 0x726f_db47_dd0e_0e31),
            (1, 0x74f8_39c5_93dc_67fd),
            (2, 0x0d6c_8009_d9a9_4f5a),
            (3, 0x8567_6696_d7fb_7e2d),
            (7, 0xab02_00f5_8b01_d137),
            (8, 0x93f5_f579_9a93_2462),
            (15, 0xa129_ca61_49be_45e5),
        ];
        for (len, want) in expected {
            assert_eq!(siphash24(&key, &input[..len]), want, "length {len}");
        }
    }

    /// A prefix and the rest hash as the eight bytes and the rest together.
    #[test]
    fn prefixed_is_the_concatenation() {
        let key: [u8; 16] = core::array::from_fn(|i| (i * 13 + 5) as u8);
        let data: Vec<u8> = (0..40u8).collect();
        for len in 0..=data.len() {
            let prefix = 0x0123_4567_89ab_cdefu64.wrapping_mul(len as u64 + 1);
            let mut whole = prefix.to_le_bytes().to_vec();
            whole.extend_from_slice(&data[..len]);
            assert_eq!(super::siphash24_prefixed(&key, prefix, &data[..len]), siphash24(&key, &whole), "length {len}");
        }
    }

    /// Every length up to four words, under many keys, as `core`'s own
    /// SipHash-2-4 (the one its `HashMap` used to use) computes it.
    #[test]
    #[allow(deprecated)]
    fn as_core_computes_it() {
        use core::hash::{Hasher, SipHasher};
        let input: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
        for k in 0..50u64 {
            let key: [u8; 16] = core::array::from_fn(|i| (i as u64 * 31 + k * 7) as u8);
            for len in 0..=input.len() {
                let mut h = SipHasher::new_with_keys(
                    u64::from_le_bytes(key[..8].try_into().unwrap()),
                    u64::from_le_bytes(key[8..].try_into().unwrap()),
                );
                h.write(&input[..len]);
                assert_eq!(siphash24(&key, &input[..len]), h.finish(), "key {k}, length {len}");
            }
        }
    }
}
