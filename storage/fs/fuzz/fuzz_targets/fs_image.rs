//! Arbitrary bytes as a disk image presented to `silica_fs::Fs::mount`:
//! mounting, listing, statting, and reading must never panic and must reject
//! corrupted checksums cleanly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_fs::{BLOCK_SIZE, BlockStore, Fs, FsError, ROOT_INODE};

struct SliceStore<'a>(&'a [u8]);

impl BlockStore for SliceStore<'_> {
    fn blocks(&self) -> u64 {
        (self.0.len() / BLOCK_SIZE) as u64
    }

    fn read_block(&mut self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FsError> {
        let start = (block as usize).checked_mul(BLOCK_SIZE).ok_or(FsError::Io)?;
        let slice = self.0.get(start..start + BLOCK_SIZE).ok_or(FsError::Io)?;
        out.copy_from_slice(slice);
        Ok(())
    }

    fn write_block(&mut self, _block: u64, _data: &[u8; BLOCK_SIZE]) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    fn flush(&mut self) -> Result<(), FsError> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = silica_fs::validate_name(s);
    }
    if let Ok(mut fs) = Fs::mount(SliceStore(data)) {
        let _ = fs.stats();
        let _ = fs.stat(ROOT_INODE);
        if let Ok(entries) = fs.list(ROOT_INODE) {
            let mut buf = [0u8; 256];
            for e in entries.iter().take(8) {
                let _ = fs.stat(e.id);
                let _ = fs.read(e.id, 0, &mut buf);
            }
        }
    }
});
