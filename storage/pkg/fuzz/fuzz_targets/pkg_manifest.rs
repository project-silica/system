//! Arbitrary bytes as a bundle's manifest: refused, or a tree in which
//! every file is found exactly once, by the walk and by name, and no
//! made-up directory is one.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_pkg::{Dir, Manifest, Node};

fn walk(m: &Manifest<&[u8]>, dir: Dir, prefix: &str, seen: &mut Vec<usize>, depth: usize) {
    assert!(m.has(dir) && depth <= 1024);
    let mut cursor = 0;
    let mut before: Option<String> = None;
    while let Some((name, node, after)) = m.next(dir, cursor) {
        assert!(after > cursor.max(dir.first) && silica_fs::valid_name(name).is_ok());
        assert!(before.as_deref() != Some(name), "a name twice in one directory");
        before = Some(name.to_string());
        assert_eq!(m.lookup(dir, name), Some(node));
        match node {
            Node::File(i, f) => {
                assert_eq!(f.path, format!("{prefix}{name}"));
                assert_eq!(m.file(i), Some(f));
                seen.push(i);
            }
            Node::Dir(d) => walk(m, d, &format!("{prefix}{name}/"), seen, depth + 1),
        }
        cursor = after;
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = silica_pkg::length(data);
    let Ok(m) = Manifest::parse(data) else { return };
    assert_eq!(silica_pkg::length(data), Some(data.len()));
    let mut seen = Vec::new();
    walk(&m, Dir::ROOT, "", &mut seen, 0);
    assert_eq!(seen, (0..m.len()).collect::<Vec<_>>(), "the tree is not the manifest's files, each once, in order");
    // Directories a badge could name without the store having made it.
    for k in 0..data.len().min(64) {
        let dir = Dir { first: u32::from(data[k]) % (m.len() as u32 + 2), depth: u16::from(data[data.len() - 1 - k] % 6) };
        if m.has(dir) {
            let mut inside = Vec::new();
            walk(&m, dir, &m.file(dir.first as usize).unwrap().path.split_inclusive('/').take(dir.depth as usize).collect::<String>(), &mut inside, 0);
            assert!(!inside.is_empty());
        } else {
            assert_eq!(m.next(dir, 0), None);
        }
    }
    let names: Vec<(&str, u64, [u8; 32])> = m.files().map(|f| (f.path, f.size, *f.digest)).collect();
    assert_eq!(silica_pkg::build(m.name(), &names).as_deref(), Ok(data));
});
