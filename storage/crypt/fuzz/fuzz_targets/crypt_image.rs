#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_crypt::{BLOCK_SIZE, CryptError, CryptVolume, Header, RawBlockStore};

struct SliceStore<'a> {
    data: &'a [u8],
    blocks: u64,
}

impl RawBlockStore for SliceStore<'_> {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), CryptError> {
        out.fill(0);
        let start = (block as usize).saturating_mul(BLOCK_SIZE);
        if start < self.data.len() {
            let n = (self.data.len() - start).min(BLOCK_SIZE);
            out[..n].copy_from_slice(&self.data[start..start + n]);
        }
        Ok(())
    }
    fn write_block(&mut self, _block: u64, _data: &[u8; BLOCK_SIZE]) -> Result<(), CryptError> {
        Ok(())
    }
    fn flush(&mut self) -> Result<(), CryptError> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let mut blk0 = [0u8; BLOCK_SIZE];
    let n = data.len().min(BLOCK_SIZE);
    blk0[..n].copy_from_slice(&data[..n]);
    let blocks = ((data.len() / BLOCK_SIZE) as u64).max(4);
    let _ = Header::decode(&blk0, blocks);

    let store = SliceStore { data, blocks };
    if let Ok(mut vol) = CryptVolume::open_with_passphrase(store, b"fuzz") {
        let mut out = [0u8; BLOCK_SIZE];
        let _ = vol.read_logical(0, &mut out);
        let _ = vol.read_logical(1, &mut out);
    }
});
