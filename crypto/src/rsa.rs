use crate::hash::Hash;
use crate::modular::{Modulus, less, number};

const LIMBS: usize = 64;
const MOST: usize = LIMBS * 8;
const LEAST_BITS: usize = 2048;

pub struct PublicKey {
    n: Modulus<LIMBS>,
    bits: usize,
    exponent: u32,
}

fn algorithm(hash: Hash) -> [u8; 19] {
    let (of, size) = match hash {
        Hash::Sha256 => (1, 32),
        Hash::Sha384 => (2, 48),
        Hash::Sha512 => (3, 64),
    };
    [0x30, 17 + size, 0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, of, 5, 0, 4, size]
}

fn mask(hash: Hash, seed: &[u8], out: &mut [u8]) {
    for (i, chunk) in (0u32..).zip(out.chunks_mut(hash.size())) {
        for (byte, mask) in chunk.iter_mut().zip(hash.of(&[seed, &i.to_be_bytes()]).iter()) {
            *byte ^= mask;
        }
    }
}

impl PublicKey {
    pub fn new(modulus: &[u8], exponent: u32) -> Option<PublicKey> {
        let first = *modulus.first()?;
        let bits = modulus.len() * 8 - first.leading_zeros() as usize;
        if first == 0 || bits < LEAST_BITS || exponent < 3 || exponent.is_multiple_of(2) {
            return None;
        }
        Some(PublicKey { n: Modulus::new(number(modulus)?)?, bits, exponent })
    }

    fn opened<'a>(&self, signature: &[u8], room: &'a mut [u8; MOST]) -> Option<&'a mut [u8]> {
        let size = self.bits.div_ceil(8);
        let s = number::<LIMBS>(signature)?;
        if signature.len() != size || !less(&s, &self.n.n) {
            return None;
        }
        let m = self.n.leave(&self.n.power(&self.n.enter(&s), &[u64::from(self.exponent)]));
        for (bytes, limb) in room.rchunks_mut(8).zip(m) {
            bytes.copy_from_slice(&limb.to_be_bytes());
        }
        Some(&mut room[MOST - size..])
    }

    pub fn verify_pkcs1(&self, hash: Hash, digest: &[u8], signature: &[u8]) -> bool {
        let mut room = [0; MOST];
        let Some(opened) = self.opened(signature, &mut room) else { return false };
        let Some((rest, of)) = opened.len().checked_sub(digest.len()).map(|at| opened.split_at(at)) else { return false };
        let Some((padding, named)) = rest.split_last_chunk::<19>() else { return false };
        let [0, 1, ones @ .., 0] = padding else { return false };
        digest.len() == hash.size() && of == digest && *named == algorithm(hash) && ones.iter().all(|b| *b == 0xff)
    }

    pub fn verify_pss(&self, hash: Hash, digest: &[u8], signature: &[u8]) -> bool {
        let mut room = [0; MOST];
        let Some(mut opened) = self.opened(signature, &mut room) else { return false };
        let bits = self.bits - 1;
        if bits.is_multiple_of(8) {
            let Some((0, rest)) = opened.split_first_mut().map(|(first, rest)| (*first, rest)) else { return false };
            opened = rest;
        }
        let size = hash.size();
        let Some((0xbc, opened)) = opened.split_last_mut().map(|(last, rest)| (*last, rest)) else { return false };
        let Some(at) = opened.len().checked_sub(size) else { return false };
        let (masked, h) = opened.split_at_mut(at);
        let unused = !(0xffu8 >> (masked.len() * 8 + size * 8 + 8 - bits));
        if digest.len() != size || masked.len() < size + 1 || masked[0] & unused != 0 {
            return false;
        }
        mask(hash, h, masked);
        masked[0] &= !unused;
        let (padding, salt) = masked.split_at(masked.len() - size);
        let Some((1, zeros)) = padding.split_last().map(|(last, rest)| (*last, rest)) else { return false };
        zeros.iter().all(|b| *b == 0) && *hash.of(&[&[0; 8], digest, salt]) == *h
    }
}
