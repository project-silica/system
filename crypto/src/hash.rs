use crate::sha256;
use silica_formats::sha512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

pub struct Digest {
    bytes: [u8; sha512::LEN],
    len: usize,
}

impl core::ops::Deref for Digest {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Hash {
    pub fn size(self) -> usize {
        match self {
            Hash::Sha256 => sha256::LEN,
            Hash::Sha384 => sha512::LEN_384,
            Hash::Sha512 => sha512::LEN,
        }
    }

    pub fn of(self, parts: &[&[u8]]) -> Digest {
        let mut digest = Digest { bytes: [0; sha512::LEN], len: self.size() };
        let out = &mut digest.bytes[..self.size()];
        match self {
            Hash::Sha256 => out.copy_from_slice(&sha256::hash(parts)),
            Hash::Sha384 => out.copy_from_slice(&sha512::hash384(parts)),
            Hash::Sha512 => out.copy_from_slice(&sha512::hash(parts)),
        }
        digest
    }
}
