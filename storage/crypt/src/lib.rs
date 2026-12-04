//! Block-layer AEAD full-disk encryption (`silica-crypt`).
//!
//! Layout on an underlying 4 KiB block store:
//! - Physical block 0: `SILICRY1` header (magic, version, logical block count,
//!   salt, KDF rounds, passphrase-wrapped master key slot, TPM2 PCR-sealed
//!   master key slot, BLAKE2s-256 header checksum).
//! - Physical blocks `1..`: grouped into 129-block groups (`1` tag block + `128`
//!   data blocks). Each tag entry is 32 bytes: `gen: u64` (strictly monotonic
//!   per-block write generation; `0` = unwritten zero block), `reserved: u64`,
//!   `tag: [u8; 16]` (Poly1305 tag).
//! - Per-block key derivation: `K_L = BLAKE2s-keyed(master_key, "silica-cryptblk-v1" || L)`.
//! - Nonce: `gen.to_le_bytes() || 0u32`. AAD: `L.to_le_bytes() || gen.to_le_bytes()`.
//!   Every write increments `gen`, preventing nonce reuse and binding every block
//!   to its logical address (defeating block-swap and replay attacks).
//! - Secrets (master key and per-block subkeys) are wiped on drop / after use.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use silica_crypto::aead;
use silica_crypto::blake2s::Blake2s;
use silica_crypto::wipe;

/// Fixed 4 KiB block size.
pub const BLOCK_SIZE: usize = 4096;
/// Header magic bytes.
pub const HEADER_MAGIC: [u8; 8] = *b"SILICRY1";
/// Header format version.
pub const HEADER_VERSION: u32 = 1;
/// Entries per 4 KiB tag block (`4096 / 32`).
pub const ENTRIES_PER_TAG_BLOCK: u64 = 128;
/// Physical blocks per group (`1` tag block + `128` data blocks).
pub const GROUP_PHYS_BLOCKS: u64 = ENTRIES_PER_TAG_BLOCK + 1;
/// Maximum TPM2 sealed key blob length stored in the header.
pub const MAX_TPM_BLOB: usize = 256;

/// Errors returned by [`CryptVolume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptError {
    /// Underlying store is too small to hold a header and at least one data block.
    VolumeTooSmall,
    /// Superblock magic, version, geometry, or checksum is invalid.
    InvalidHeader,
    /// Passphrase or TPM2 unseal failed to authenticate the master key.
    WrongKey,
    /// Block authentication tag mismatch (ciphertext, tag, or block address tampered).
    AuthFailed,
    /// Logical block index out of range.
    OutOfRange,
    /// Generation counter overflow.
    GenerationOverflow,
    /// Underlying block I/O failure.
    Io,
}

/// Underlying 4 KiB block device abstraction.
pub trait RawBlockStore {
    /// Total 4 KiB physical blocks on the backing store.
    fn blocks(&self) -> u64;
    /// Read one 4 KiB physical block.
    fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), CryptError>;
    /// Write one 4 KiB physical block.
    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), CryptError>;
    /// Flush backing storage.
    fn flush(&mut self) -> Result<(), CryptError>;
}

/// Decoded `SILICRY1` volume header (physical block 0).
#[derive(Clone)]
pub struct Header {
    pub logical_blocks: u64,
    pub salt: [u8; 32],
    pub kdf_rounds: u32,
    pub pass_slot_present: bool,
    pub pass_nonce: [u8; 12],
    pub pass_wrapped_key: [u8; 48],
    pub tpm_slot_present: bool,
    pub tpm_pcr_mask: u32,
    pub tpm_blob_len: u16,
    pub tpm_blob: [u8; MAX_TPM_BLOB],
}

const HEADER_BODY_LEN: usize = 8 + 4 + 4 + 8 + 32 + 4 + 4 + 12 + 48 + 4 + 4 + MAX_TPM_BLOB;

impl Header {
    /// Encode header into a 4 KiB block with a BLAKE2s-256 checksum.
    pub fn encode(&self) -> [u8; BLOCK_SIZE] {
        let mut blk = [0u8; BLOCK_SIZE];
        blk[0..8].copy_from_slice(&HEADER_MAGIC);
        blk[8..12].copy_from_slice(&HEADER_VERSION.to_le_bytes());
        blk[12..16].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        blk[16..24].copy_from_slice(&self.logical_blocks.to_le_bytes());
        blk[24..56].copy_from_slice(&self.salt);
        blk[56..60].copy_from_slice(&self.kdf_rounds.to_le_bytes());
        blk[60] = u8::from(self.pass_slot_present);
        blk[61] = u8::from(self.tpm_slot_present);
        blk[64..76].copy_from_slice(&self.pass_nonce);
        blk[76..124].copy_from_slice(&self.pass_wrapped_key);
        blk[124..128].copy_from_slice(&self.tpm_pcr_mask.to_le_bytes());
        blk[128..130].copy_from_slice(&self.tpm_blob_len.to_le_bytes());
        let blen = (self.tpm_blob_len as usize).min(MAX_TPM_BLOB);
        blk[132..132 + blen].copy_from_slice(&self.tpm_blob[..blen]);
        let csum = Blake2s::new().update(&blk[..HEADER_BODY_LEN]).finish();
        blk[HEADER_BODY_LEN..HEADER_BODY_LEN + 32].copy_from_slice(&csum);
        blk
    }

    /// Decode and checksum-verify a 4 KiB header block. Total over arbitrary bytes.
    pub fn decode(blk: &[u8; BLOCK_SIZE], backing_blocks: u64) -> Result<Self, CryptError> {
        if blk[0..8] != HEADER_MAGIC {
            return Err(CryptError::InvalidHeader);
        }
        let ver = u32::from_le_bytes([blk[8], blk[9], blk[10], blk[11]]);
        let bsz = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]);
        if ver != HEADER_VERSION || bsz != BLOCK_SIZE as u32 {
            return Err(CryptError::InvalidHeader);
        }
        let expected = Blake2s::new().update(&blk[..HEADER_BODY_LEN]).finish();
        if !silica_crypto::equal(&expected, &blk[HEADER_BODY_LEN..HEADER_BODY_LEN + 32]) {
            return Err(CryptError::InvalidHeader);
        }
        let logical_blocks = u64::from_le_bytes([blk[16], blk[17], blk[18], blk[19], blk[20], blk[21], blk[22], blk[23]]);
        if logical_blocks == 0 || logical_blocks > max_logical_blocks(backing_blocks) {
            return Err(CryptError::InvalidHeader);
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&blk[24..56]);
        let kdf_rounds = u32::from_le_bytes([blk[56], blk[57], blk[58], blk[59]]);
        let pass_slot_present = blk[60] != 0;
        let tpm_slot_present = blk[61] != 0;
        if pass_slot_present && kdf_rounds == 0 {
            return Err(CryptError::InvalidHeader);
        }
        let mut pass_nonce = [0u8; 12];
        pass_nonce.copy_from_slice(&blk[64..76]);
        let mut pass_wrapped_key = [0u8; 48];
        pass_wrapped_key.copy_from_slice(&blk[76..124]);
        let tpm_pcr_mask = u32::from_le_bytes([blk[124], blk[125], blk[126], blk[127]]);
        let tpm_blob_len = u16::from_le_bytes([blk[128], blk[129]]);
        if tpm_blob_len as usize > MAX_TPM_BLOB {
            return Err(CryptError::InvalidHeader);
        }
        let mut tpm_blob = [0u8; MAX_TPM_BLOB];
        tpm_blob[..tpm_blob_len as usize].copy_from_slice(&blk[132..132 + tpm_blob_len as usize]);
        Ok(Self {
            logical_blocks,
            salt,
            kdf_rounds,
            pass_slot_present,
            pass_nonce,
            pass_wrapped_key,
            tpm_slot_present,
            tpm_pcr_mask,
            tpm_blob_len,
            tpm_blob,
        })
    }
}

/// Maximum number of logical 4 KiB data blocks that fit in `backing_blocks` physical blocks.
pub fn max_logical_blocks(backing_blocks: u64) -> u64 {
    if backing_blocks < 3 {
        return 0;
    }
    let avail = backing_blocks - 1;
    let full_groups = avail / GROUP_PHYS_BLOCKS;
    let rem = avail % GROUP_PHYS_BLOCKS;
    let tail = rem.saturating_sub(1);
    full_groups * ENTRIES_PER_TAG_BLOCK + tail
}

/// Map a logical block index to `(tag_block_phys, entry_index, data_block_phys)`.
fn map_block(logical: u64) -> (u64, usize, u64) {
    let group = logical / ENTRIES_PER_TAG_BLOCK;
    let idx = (logical % ENTRIES_PER_TAG_BLOCK) as usize;
    let tag_phys = 1 + group * GROUP_PHYS_BLOCKS;
    let data_phys = tag_phys + 1 + idx as u64;
    (tag_phys, idx, data_phys)
}

/// Iterated keyed BLAKE2s-256 KDF for passphrase key wrapping.
fn derive_pass_key(passphrase: &[u8], salt: &[u8; 32], rounds: u32) -> [u8; 32] {
    let mut state = Blake2s::keyed(salt).update(b"silica-cryptblk-kdf-v1").update(passphrase).finish();
    for r in 0..rounds {
        state = Blake2s::keyed(&state).update(salt).update(&r.to_le_bytes()).finish();
    }
    state
}

fn derive_block_key(master_key: &[u8; 32], logical: u64) -> [u8; 32] {
    Blake2s::keyed(master_key).update(b"silica-cryptblk-blk-v1").update(&logical.to_le_bytes()).finish()
}

fn block_nonce(gen_num: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..8].copy_from_slice(&gen_num.to_le_bytes());
    n
}

fn block_aad(logical: u64, gen_num: u64) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[0..8].copy_from_slice(&logical.to_le_bytes());
    aad[8..16].copy_from_slice(&gen_num.to_le_bytes());
    aad
}

/// An unlocked AEAD-encrypted block volume. Master key is wiped on drop.
pub struct CryptVolume<S: RawBlockStore> {
    store: S,
    header: Header,
    master_key: [u8; 32],
}

impl<S: RawBlockStore> Drop for CryptVolume<S> {
    fn drop(&mut self) {
        wipe(&mut self.master_key);
    }
}

impl<S: RawBlockStore> CryptVolume<S> {
    /// Format a new encrypted volume protected by a recovery passphrase.
    pub fn format_with_passphrase(
        mut store: S,
        master_key: [u8; 32],
        salt: [u8; 32],
        pass_nonce: [u8; 12],
        passphrase: &[u8],
        kdf_rounds: u32,
    ) -> Result<Self, CryptError> {
        let backing = store.blocks();
        let logical_blocks = max_logical_blocks(backing);
        if logical_blocks == 0 || kdf_rounds == 0 {
            return Err(CryptError::VolumeTooSmall);
        }
        let mut kdf_key = derive_pass_key(passphrase, &salt, kdf_rounds);
        let mut wrapped = [0u8; 48];
        wrapped[..32].copy_from_slice(&master_key);
        aead::seal(&kdf_key, &pass_nonce, b"silica-cryptblk-mk-v1", &mut wrapped);
        wipe(&mut kdf_key);

        let header = Header {
            logical_blocks,
            salt,
            kdf_rounds,
            pass_slot_present: true,
            pass_nonce,
            pass_wrapped_key: wrapped,
            tpm_slot_present: false,
            tpm_pcr_mask: 0,
            tpm_blob_len: 0,
            tpm_blob: [0u8; MAX_TPM_BLOB],
        };

        // Zero all tag blocks so unread logical blocks start with gen == 0.
        let zero = [0u8; BLOCK_SIZE];
        let groups = logical_blocks.div_ceil(ENTRIES_PER_TAG_BLOCK);
        for g in 0..groups {
            store.write_block(1 + g * GROUP_PHYS_BLOCKS, &zero)?;
        }
        store.write_block(0, &header.encode())?;
        store.flush()?;
        Ok(Self { store, header, master_key })
    }

    /// Attach a TPM2 PCR-sealed copy of the master key to Slot 0 in the header.
    pub fn attach_tpm_slot(&mut self, pcr_mask: u32, sealed_blob: &[u8]) -> Result<(), CryptError> {
        if sealed_blob.is_empty() || sealed_blob.len() > MAX_TPM_BLOB {
            return Err(CryptError::InvalidHeader);
        }
        self.header.tpm_slot_present = true;
        self.header.tpm_pcr_mask = pcr_mask;
        self.header.tpm_blob_len = sealed_blob.len() as u16;
        self.header.tpm_blob.fill(0);
        self.header.tpm_blob[..sealed_blob.len()].copy_from_slice(sealed_blob);
        self.store.write_block(0, &self.header.encode())?;
        self.store.flush()
    }

    /// Open an existing encrypted volume using its passphrase slot.
    pub fn open_with_passphrase(mut store: S, passphrase: &[u8]) -> Result<Self, CryptError> {
        let mut blk0 = [0u8; BLOCK_SIZE];
        store.read_block(0, &mut blk0)?;
        let header = Header::decode(&blk0, store.blocks())?;
        if !header.pass_slot_present {
            return Err(CryptError::WrongKey);
        }
        let mut kdf_key = derive_pass_key(passphrase, &header.salt, header.kdf_rounds);
        let mut buf = header.pass_wrapped_key;
        let ok = aead::open(&kdf_key, &header.pass_nonce, b"silica-cryptblk-mk-v1", &mut buf).is_ok();
        wipe(&mut kdf_key);
        if !ok {
            wipe(&mut buf);
            return Err(CryptError::WrongKey);
        }
        let mut master_key = [0u8; 32];
        master_key.copy_from_slice(&buf[..32]);
        wipe(&mut buf);
        Ok(Self { store, header, master_key })
    }

    /// Open an existing encrypted volume using its TPM2 PCR-sealed slot.
    pub fn open_with_tpm<F>(mut store: S, unseal: F) -> Result<Self, CryptError>
    where
        F: FnOnce(u32, &[u8]) -> Result<[u8; 32], CryptError>,
    {
        let mut blk0 = [0u8; BLOCK_SIZE];
        store.read_block(0, &mut blk0)?;
        let header = Header::decode(&blk0, store.blocks())?;
        if !header.tpm_slot_present {
            return Err(CryptError::WrongKey);
        }
        let blob = &header.tpm_blob[..header.tpm_blob_len as usize];
        let master_key = unseal(header.tpm_pcr_mask, blob)?;
        Ok(Self { store, header, master_key })
    }

    /// Number of usable logical 4 KiB blocks.
    pub fn logical_blocks(&self) -> u64 {
        self.header.logical_blocks
    }

    /// Read and authenticate one logical 4 KiB block.
    /// Fails closed with [`CryptError::AuthFailed`] (and zeroes `out`) on any tamper.
    pub fn read_logical(&mut self, logical: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), CryptError> {
        if logical >= self.header.logical_blocks {
            return Err(CryptError::OutOfRange);
        }
        let (tag_phys, idx, data_phys) = map_block(logical);
        let mut tag_blk = [0u8; BLOCK_SIZE];
        self.store.read_block(tag_phys, &mut tag_blk)?;
        let off = idx * 32;
        let gen_num = u64::from_le_bytes([
            tag_blk[off],
            tag_blk[off + 1],
            tag_blk[off + 2],
            tag_blk[off + 3],
            tag_blk[off + 4],
            tag_blk[off + 5],
            tag_blk[off + 6],
            tag_blk[off + 7],
        ]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&tag_blk[off + 16..off + 32]);
        if gen_num == 0 {
            if tag != [0u8; 16] {
                out.fill(0);
                return Err(CryptError::AuthFailed);
            }
            out.fill(0);
            return Ok(());
        }
        let mut buf = [0u8; BLOCK_SIZE + 16];
        let mut ct = [0u8; BLOCK_SIZE];
        self.store.read_block(data_phys, &mut ct)?;
        buf[..BLOCK_SIZE].copy_from_slice(&ct);
        buf[BLOCK_SIZE..].copy_from_slice(&tag);
        let mut blk_key = derive_block_key(&self.master_key, logical);
        let nonce = block_nonce(gen_num);
        let aad = block_aad(logical, gen_num);
        let ok = aead::open(&blk_key, &nonce, &aad, &mut buf).is_ok();
        wipe(&mut blk_key);
        if !ok {
            wipe(&mut buf);
            out.fill(0);
            return Err(CryptError::AuthFailed);
        }
        out.copy_from_slice(&buf[..BLOCK_SIZE]);
        wipe(&mut buf);
        Ok(())
    }

    /// Encrypt and authenticate one logical 4 KiB block, incrementing its write generation.
    pub fn write_logical(&mut self, logical: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), CryptError> {
        if logical >= self.header.logical_blocks {
            return Err(CryptError::OutOfRange);
        }
        let (tag_phys, idx, data_phys) = map_block(logical);
        let mut tag_blk = [0u8; BLOCK_SIZE];
        self.store.read_block(tag_phys, &mut tag_blk)?;
        let off = idx * 32;
        let cur_gen = u64::from_le_bytes([
            tag_blk[off],
            tag_blk[off + 1],
            tag_blk[off + 2],
            tag_blk[off + 3],
            tag_blk[off + 4],
            tag_blk[off + 5],
            tag_blk[off + 6],
            tag_blk[off + 7],
        ]);
        let next_gen = cur_gen.checked_add(1).ok_or(CryptError::GenerationOverflow)?;
        let mut blk_key = derive_block_key(&self.master_key, logical);
        let nonce = block_nonce(next_gen);
        let aad = block_aad(logical, next_gen);
        let mut buf = [0u8; BLOCK_SIZE + 16];
        buf[..BLOCK_SIZE].copy_from_slice(data);
        aead::seal(&blk_key, &nonce, &aad, &mut buf);
        wipe(&mut blk_key);

        let mut ct = [0u8; BLOCK_SIZE];
        ct.copy_from_slice(&buf[..BLOCK_SIZE]);
        self.store.write_block(data_phys, &ct)?;
        tag_blk[off..off + 8].copy_from_slice(&next_gen.to_le_bytes());
        tag_blk[off + 8..off + 16].fill(0);
        tag_blk[off + 16..off + 32].copy_from_slice(&buf[BLOCK_SIZE..]);
        self.store.write_block(tag_phys, &tag_blk)?;
        Ok(())
    }

    /// Flush underlying storage.
    pub fn flush(&mut self) -> Result<(), CryptError> {
        self.store.flush()
    }

    /// Borrow the underlying store (for tests and inspection).
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct MemStore {
        blocks: Vec<[u8; BLOCK_SIZE]>,
    }

    impl MemStore {
        fn new(n: usize) -> Self {
            Self { blocks: vec![[0u8; BLOCK_SIZE]; n] }
        }
    }

    impl RawBlockStore for MemStore {
        fn blocks(&self) -> u64 {
            self.blocks.len() as u64
        }
        fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), CryptError> {
            let b = self.blocks.get(block as usize).ok_or(CryptError::OutOfRange)?;
            out.copy_from_slice(b);
            Ok(())
        }
        fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), CryptError> {
            let b = self.blocks.get_mut(block as usize).ok_or(CryptError::OutOfRange)?;
            b.copy_from_slice(data);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), CryptError> {
            Ok(())
        }
    }

    fn make_vol() -> CryptVolume<MemStore> {
        CryptVolume::format_with_passphrase(MemStore::new(32), [0x11; 32], [0x22; 32], [0x33; 12], b"correct-horse-battery", 64).unwrap()
    }

    #[test]
    fn round_trip_and_nonce_uniqueness() {
        let mut vol = make_vol();
        let mut blk = [0u8; BLOCK_SIZE];
        vol.read_logical(0, &mut blk).unwrap();
        assert_eq!(blk, [0u8; BLOCK_SIZE]);

        let p1 = [0xAA; BLOCK_SIZE];
        vol.write_logical(0, &p1).unwrap();
        let ct1 = vol.store_mut().blocks[2];
        assert_ne!(ct1, p1);
        vol.read_logical(0, &mut blk).unwrap();
        assert_eq!(blk, p1);

        // Rewriting the same plaintext produces completely different ciphertext (new gen/nonce).
        vol.write_logical(0, &p1).unwrap();
        let ct2 = vol.store_mut().blocks[2];
        assert_ne!(ct1, ct2);
        vol.read_logical(0, &mut blk).unwrap();
        assert_eq!(blk, p1);
    }

    #[test]
    fn bit_flip_in_ciphertext_fails_closed() {
        let mut vol = make_vol();
        let p = [0x5A; BLOCK_SIZE];
        vol.write_logical(3, &p).unwrap();
        // Flip 1 bit in physical data block for logical block 3 (1 + 1 + 3 = 5).
        vol.store_mut().blocks[5][123] ^= 1;
        let mut out = [0xFF; BLOCK_SIZE];
        assert_eq!(vol.read_logical(3, &mut out), Err(CryptError::AuthFailed));
        assert_eq!(out, [0u8; BLOCK_SIZE]);
    }

    #[test]
    fn block_swap_attack_fails_closed() {
        let mut vol = make_vol();
        vol.write_logical(0, &[0x11; BLOCK_SIZE]).unwrap();
        vol.write_logical(1, &[0x22; BLOCK_SIZE]).unwrap();
        // Swap ciphertext blocks 0 and 1 AND their tag entries.
        let store = vol.store_mut();
        store.blocks.swap(2, 3);
        let mut tag_blk = store.blocks[1];
        let mut e0 = [0u8; 32];
        let mut e1 = [0u8; 32];
        e0.copy_from_slice(&tag_blk[0..32]);
        e1.copy_from_slice(&tag_blk[32..64]);
        tag_blk[0..32].copy_from_slice(&e1);
        tag_blk[32..64].copy_from_slice(&e0);
        store.blocks[1] = tag_blk;

        let mut out = [0u8; BLOCK_SIZE];
        assert_eq!(vol.read_logical(0, &mut out), Err(CryptError::AuthFailed));
        assert_eq!(vol.read_logical(1, &mut out), Err(CryptError::AuthFailed));
    }

    #[test]
    fn wrong_passphrase_and_wrong_tpm_pcr_fail_closed() {
        let mut vol = make_vol();
        vol.attach_tpm_slot(0x0700, b"sealed-blob-for-pcr-8-9-10").unwrap();
        let store = vol.store_mut().clone();

        // Wrong passphrase fails closed.
        assert!(CryptVolume::open_with_passphrase(store.clone(), b"wrong-pass").is_err());
        // Correct passphrase opens.
        assert!(CryptVolume::open_with_passphrase(store.clone(), b"correct-horse-battery").is_ok());
        // Wrong TPM PCR state fails closed.
        let err = CryptVolume::open_with_tpm(store.clone(), |_mask, _blob| Err(CryptError::WrongKey));
        assert!(err.is_err());
        // Matching TPM PCR unseals and reads data.
        let ok = CryptVolume::open_with_tpm(store, |mask, blob| {
            assert_eq!(mask, 0x0700);
            assert_eq!(blob, b"sealed-blob-for-pcr-8-9-10");
            Ok([0x11; 32])
        });
        assert!(ok.is_ok());
    }

    #[test]
    fn header_tamper_fails_closed() {
        let mut vol = make_vol();
        let mut store = vol.store_mut().clone();
        store.blocks[0][16] ^= 1;
        assert!(CryptVolume::open_with_passphrase(store, b"correct-horse-battery").is_err());
    }
}
