//! A medium is whatever whoever held it last wrote. Real volumes of every
//! format (`bases/`: made by the formats' own tools, `tests::fuzz_bases`)
//! with bytes of the input's choosing anywhere in them are mounted,
//! walked, read, and (FAT, exFAT) changed: nothing panics, nothing reads
//! or writes off the medium, and every call returns.
#![no_main]

use std::collections::BTreeMap;

use silica_interop::{Error, Kind, Media, ROOT, Volume, mount};

const BASES: [&[u8]; 8] = [
    include_bytes!("../bases/fat12"),
    include_bytes!("../bases/fat16"),
    include_bytes!("../bases/fat32"),
    include_bytes!("../bases/exfat"),
    include_bytes!("../bases/ext2"),
    include_bytes!("../bases/ext4"),
    include_bytes!("../bases/iso-rr"),
    include_bytes!("../bases/iso-joliet"),
];

/// A medium kept as its sectors that are not zeros.
#[derive(Clone)]
struct Sparse {
    len: u64,
    sectors: BTreeMap<u64, [u8; 512]>,
}

impl Sparse {
    fn of(base: &[u8]) -> Sparse {
        let len = u64::from_le_bytes(base[..8].try_into().unwrap());
        let sectors = base[8..]
            .chunks_exact(516)
            .map(|c| (u64::from(u32::from_le_bytes(c[..4].try_into().unwrap())), c[4..].try_into().unwrap()))
            .collect();
        Sparse { len, sectors }
    }
}

impl Media for Sparse {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<(), Error> {
        assert!(at + out.len() as u64 <= self.len, "a read off the medium");
        let mut done = 0;
        while done < out.len() {
            let (sector, within) = ((at + done as u64) / 512, ((at + done as u64) % 512) as usize);
            let n = (512 - within).min(out.len() - done);
            match self.sectors.get(&sector) {
                Some(s) => out[done..done + n].copy_from_slice(&s[within..within + n]),
                None => out[done..done + n].fill(0),
            }
            done += n;
        }
        Ok(())
    }

    fn write(&mut self, at: u64, data: &[u8]) -> Result<(), Error> {
        assert!(at + data.len() as u64 <= self.len, "a write off the medium");
        // A volume this small has room for what one input writes; one
        // that says otherwise is growing without bound.
        assert!(self.sectors.len() < 1 << 16, "more written than the medium holds");
        let mut done = 0;
        while done < data.len() {
            let (sector, within) = ((at + done as u64) / 512, ((at + done as u64) % 512) as usize);
            let n = (512 - within).min(data.len() - done);
            // Zeros written where zeros are need no sector.
            if self.sectors.contains_key(&sector) || data[done..done + n].iter().any(|b| *b != 0) {
                self.sectors.entry(sector).or_insert([0; 512])[within..within + n].copy_from_slice(&data[done..done + n]);
            }
            done += n;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Walk what can be reached, a bounded number of entries, reading some of
/// each file; the objects seen.
fn walk(v: &mut dyn Volume, dir: u64, depth: usize, seen: &mut Vec<(u64, u64, String, Kind)>) {
    let mut cursor = 0;
    for _ in 0..8 {
        let Ok((entries, next)) = v.list(dir, cursor, 200) else { return };
        for e in entries {
            if seen.len() >= 48 {
                return;
            }
            let _ = v.stat(e.id);
            let _ = v.lookup(dir, &e.name);
            seen.push((dir, e.id, e.name.clone(), e.kind));
            match e.kind {
                Kind::File => {
                    for offset in [0, e.size / 2, e.size.saturating_sub(100)] {
                        let _ = v.read_with(e.id, offset, 5000, &mut |at, piece| assert!(at + piece.len() <= 5000));
                    }
                }
                Kind::Directory if depth < 4 => walk(v, e.id, depth + 1, seen),
                Kind::Directory => {}
            }
        }
        if next == 0 || next <= cursor {
            return;
        }
        cursor = next;
    }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else { return };
    static PARSED: std::sync::OnceLock<Vec<Sparse>> = std::sync::OnceLock::new();
    let bases = PARSED.get_or_init(|| BASES.iter().map(|b| Sparse::of(b)).collect());
    let mut m = bases[usize::from(which) % bases.len()].clone();
    // The first half of the input: bytes changed in the sectors that hold
    // something (where the structures are). The second: what is done.
    let (changes, ops) = data.split_at(data.len() / 2);
    let held: Vec<u64> = m.sectors.keys().copied().collect();
    for c in changes.chunks_exact(4).take(48) {
        let sector = held[usize::from(c[0]) % held.len()];
        m.sectors.get_mut(&sector).unwrap()[(usize::from(c[1]) | usize::from(c[2]) << 8) % 512] = c[3];
    }
    let Ok((_, mut v)) = mount(m, which & 0x80 != 0) else { return };
    let v = &mut *v;
    let mut seen = Vec::new();
    walk(v, ROOT, 0, &mut seen);
    let _ = v.usage();
    let pick = |n: u8, seen: &[(u64, u64, String, Kind)]| seen.get(usize::from(n) % seen.len().max(1)).cloned();
    for op in ops.chunks_exact(4).take(24) {
        let names = ["new", "A long name that needs entries of its own.data", "X.Y", "größe", "sub"];
        let name = names[usize::from(op[3]) % names.len()];
        let dirs: Vec<u64> = std::iter::once(ROOT).chain(seen.iter().filter(|s| s.3 == Kind::Directory).map(|s| s.1)).collect();
        let dir = dirs[usize::from(op[1]) % dirs.len()];
        match op[0] % 6 {
            0 => {
                if let Ok(id) = v.create(dir, name, if op[2] & 1 == 0 { Kind::File } else { Kind::Directory }, 0) {
                    seen.push((dir, id, name.into(), if op[2] & 1 == 0 { Kind::File } else { Kind::Directory }));
                }
            }
            1 => {
                if let Some((_, id, _, _)) = pick(op[1], &seen) {
                    let _ = v.write(id, u64::from(op[2]) * 997, &vec![op[3]; usize::from(op[3]) * 40], 0);
                }
            }
            2 => {
                if let Some((_, id, _, _)) = pick(op[1], &seen) {
                    let _ = v.truncate(id, u64::from(op[2]) * 613, 0);
                }
            }
            3 => {
                if let Some((from, _, old, _)) = pick(op[1], &seen) {
                    let _ = v.unlink(from, &old, 0);
                }
            }
            4 => {
                if let Some((from, _, old, _)) = pick(op[2], &seen) {
                    let _ = v.rename(from, &old, dir, name, 0);
                }
            }
            _ => {
                let _ = v.sync();
            }
        }
    }
    // What is there after is still walked without harm.
    let mut after = Vec::new();
    walk(v, ROOT, 0, &mut after);
});
