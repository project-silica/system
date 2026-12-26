use devtools::guest::Test;
use std::fs;

const BLOCKS: usize = 16384;
const BLOCK: usize = 512;
const LAST_ROUND: u64 = 4 << 40;

fn main() {
    let mut test = Test::begin();
    test.boot("load", &[]).ended();
    let disk = fs::read(test.disk("scratch")).expect("the scratch disk is read back");
    for (block, bytes) in disk.chunks_exact(BLOCK).take(BLOCKS).enumerate() {
        for (at, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
            let want = LAST_ROUND + block as u64 * 65536 + at as u64;
            let found = u64::from_le_bytes(*word);
            assert_eq!(found, want, "block {block}, word {at}: a write that was answered is lost");
        }
    }
    assert!(disk.len() >= BLOCKS * BLOCK, "the disk has {} bytes", disk.len());
    test.passed("recovery.no_write_lost");
}
