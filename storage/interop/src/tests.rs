//! Against volumes made by the tools of the systems these formats are
//! from (`mkfs.fat` and mtools, `mkfs.exfat`, `mke2fs`, `xorriso`), and
//! checked by their checkers after this code wrote to them.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::string::{String, ToString};
use std::vec::Vec;
use std::{format, fs, vec};

use crate::{Error, Format, Kind, Media, ROOT, Volume, mount};

/// A medium in memory, which can be told to fail.
struct Mem {
    bytes: Vec<u8>,
    path: PathBuf,
}

impl Media for Mem {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> Result<(), Error> {
        out.copy_from_slice(&self.bytes[at as usize..at as usize + out.len()]);
        Ok(())
    }
    fn write(&mut self, at: u64, data: &[u8]) -> Result<(), Error> {
        self.bytes[at as usize..at as usize + data.len()].copy_from_slice(data);
        Ok(())
    }
    /// What is durable is in the file, for the checkers.
    fn flush(&mut self) -> Result<(), Error> {
        fs::write(&self.path, &self.bytes).map_err(|_| Error::Io)
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("interop-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Run a host tool that has to be there (tools/init.sh asks for it).
fn tool(name: &str, args: &[&str]) -> std::process::Output {
    let out = Command::new(name).args(args).output().unwrap_or_else(|e| panic!("{name} cannot be run ({e}): tools/init.sh"));
    assert!(out.status.success(), "{name} {args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    out
}

fn open(path: &Path, read_only: bool) -> (Format, std::boxed::Box<dyn Volume>) {
    mount(Mem { bytes: fs::read(path).unwrap(), path: path.to_path_buf() }, read_only)
        .unwrap_or_else(|e| panic!("{}: {e:?}", path.display()))
}

/// Everything under a directory of a volume: path to content (`None`: a
/// directory), read through the calls a service makes.
fn tree(v: &mut dyn Volume, dir: u64, prefix: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
    let mut cursor = 0;
    let mut seen = 0;
    loop {
        // A small budget, so that paging is what is tested.
        let (entries, next) = v.list(dir, cursor, 40).unwrap();
        for e in entries {
            seen += 1;
            let path = format!("{prefix}{}", e.name);
            assert_eq!(v.lookup(dir, &e.name).unwrap(), (e.id, e.kind), "{path}");
            let stat = v.stat(e.id).unwrap();
            assert_eq!((stat.id, stat.kind), (e.id, e.kind), "{path}");
            match e.kind {
                Kind::File => {
                    assert_eq!(stat.size, e.size, "{path}");
                    let mut data = vec![0u8; e.size as usize];
                    // In pieces of odd sizes, and past the end.
                    let mut at = 0;
                    while at < data.len() {
                        let n = (data.len() - at).min(70_001);
                        let got = v
                            .read_with(e.id, at as u64, n, &mut |off, piece| data[at + off..at + off + piece.len()].copy_from_slice(piece));
                        assert_eq!(got.unwrap(), n, "{path}");
                        at += n;
                    }
                    assert_eq!(v.read_with(e.id, e.size, 10, &mut |_, _| panic!("past the end")).unwrap(), 0);
                    assert!(out.insert(path, Some(data)).is_none());
                }
                Kind::Directory => {
                    assert!(out.insert(path.clone(), None).is_none());
                    tree(v, e.id, &format!("{path}/"), out);
                }
            }
        }
        if next == 0 {
            break;
        }
        cursor = next;
    }
    assert_eq!(v.stat(dir).unwrap().size, seen, "entries of {prefix}");
}

fn whole(v: &mut dyn Volume) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    tree(v, ROOT, "", &mut out);
    out
}

fn host_tree(dir: &Path, prefix: &str, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let path = format!("{prefix}{}", e.file_name().to_str().unwrap());
        if e.file_type().unwrap().is_dir() {
            out.insert(path.clone(), None);
            host_tree(&e.path(), &format!("{path}/"), out);
        } else if e.file_type().unwrap().is_file() {
            out.insert(path, Some(fs::read(e.path()).unwrap()));
        }
    }
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// A tree of the things a volume has to get right: empty and large
/// files, names long and short and not ASCII, directories deep and wide.
fn sample(root: &Path, plain_names: bool) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut files: Vec<(String, usize)> =
        vec![("EMPTY".into(), 0), ("README.TXT".into(), 300), ("BOOT/KERNEL.ELF".into(), 700_000), ("BOOT/A/B/C/D.BIN".into(), 5000)];
    if !plain_names {
        files.extend([
            ("a file with a long name and spaces.text".to_string(), 4097),
            ("lower.txt".into(), 1),
            ("MiXed.Case".into(), 2),
            ("größe-λ-文.dat".into(), 9000),
            ("deep/1/2/3/4/5/6/7/8/9/10/leaf".into(), 12),
            (format!("{}.end", "n".repeat(200)), 33),
        ]);
        files.extend((0..300).map(|i| (format!("wide/entry number {i:04} of many"), i * 7)));
    }
    for (i, (path, len)) in files.iter().enumerate() {
        let p = root.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, pattern(*len, i as u32 + 1)).unwrap();
    }
    fs::create_dir_all(root.join(if plain_names { "NOTHING" } else { "nothing in here" })).unwrap();
    let mut out = BTreeMap::new();
    host_tree(root, "", &mut out);
    out
}

#[test]
fn iso_with_rock_ridge_names_joliet_names_and_neither() {
    let d = dir("iso");
    let want = sample(&d.join("tree"), false);
    let (src, img) = (d.join("tree"), d.join("rr.iso"));
    tool("xorriso", &["-as", "mkisofs", "-quiet", "-R", "-o", img.to_str().unwrap(), src.to_str().unwrap()]);
    let (format, mut v) = open(&img, true);
    assert_eq!(format, Format::Iso);
    assert_eq!(whole(&mut *v), want);
    assert_eq!(v.create(ROOT, "new", Kind::File, 0), Err(Error::ReadOnly));
    assert_eq!(v.lookup(ROOT, "no such"), Err(Error::NotFound));
    assert_eq!(v.lookup(ROOT, ".."), Err(Error::InvalidName));
    // Joliet alone: names of up to 64 units, so the sample's longest are
    // cut by the tool that makes the volume; a tree that fits is read as
    // it was written.
    let (src, img) = (d.join("short"), d.join("joliet.iso"));
    let mut want = sample(&src, true);
    for (name, len) in [("Mixed Case and spaces.txt", 100usize), ("größe-λ-文.dat", 5000)] {
        fs::write(src.join(name), pattern(len, 77)).unwrap();
        want.insert(name.to_string(), Some(pattern(len, 77)));
    }
    tool("xorriso", &["-as", "mkisofs", "-quiet", "-J", "-o", img.to_str().unwrap(), src.to_str().unwrap()]);
    assert_eq!(whole(&mut *open(&img, true).1), want);
    // Neither: the plain names, without their version.
    let (src, img) = (d.join("plain"), d.join("plain.iso"));
    let want = sample(&src, true);
    tool("xorriso", &["-as", "mkisofs", "-quiet", "-o", img.to_str().unwrap(), src.to_str().unwrap()]);
    assert_eq!(whole(&mut *open(&img, true).1), want);
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn ext_volumes_of_every_kind_mke2fs_makes() {
    let d = dir("ext");
    let src = d.join("tree");
    let want = sample(&src, false);
    for (name, args) in [
        ("ext4-4k", &["-t", "ext4", "-b", "4096"][..]),
        ("ext4-1k", &["-t", "ext4", "-b", "1024"]),
        ("ext4-no-journal-no-64bit", &["-t", "ext4", "-O", "^has_journal,^64bit,^metadata_csum"]),
        ("ext4-meta-bg", &["-t", "ext4", "-b", "1024", "-O", "meta_bg,^resize_inode"]),
        ("ext3", &["-t", "ext3"]),
        ("ext2-1k", &["-t", "ext2", "-b", "1024"]),
    ] {
        let img = d.join(name);
        let mut all = vec!["-q", "-F", "-d", src.to_str().unwrap()];
        all.extend_from_slice(args);
        all.extend_from_slice(&[img.to_str().unwrap(), "24M"]);
        tool("mke2fs", &all);
        let (format, mut v) = open(&img, true);
        assert_eq!(format, Format::Ext, "{name}");
        let mut got = whole(&mut *v);
        // The one thing mke2fs adds.
        assert_eq!(got.remove("lost+found"), Some(None), "{name}");
        same(&got, &want, name);
        assert_eq!(v.write(ROOT, 0, b"x", 0), Err(Error::ReadOnly));
        let usage = v.usage();
        assert!(usage.total_blocks == 24 << 8 && usage.free_blocks < usage.total_blocks, "{name}: {usage:?}");
    }
    fs::remove_dir_all(d).unwrap();
}

/// The same changes made to a volume and to a map, compared as they go.
struct Model<'a> {
    v: &'a mut dyn Volume,
    /// Path to content; `None`: a directory.
    want: BTreeMap<String, Option<Vec<u8>>>,
    x: u64,
    now: u64,
}

impl Model<'_> {
    fn random(&mut self, below: usize) -> usize {
        self.x ^= self.x << 13;
        self.x ^= self.x >> 7;
        self.x ^= self.x << 17;
        (self.x % below as u64) as usize
    }

    fn id(&mut self, path: &str) -> u64 {
        path.split('/').filter(|p| !p.is_empty()).fold(ROOT, |dir, name| self.v.lookup(dir, name).unwrap().0)
    }

    fn split(path: &str) -> (&str, &str) {
        path.rsplit_once('/').unwrap_or(("", path))
    }

    /// A directory there is (the root: "").
    fn some_dir(&mut self) -> String {
        let dirs: Vec<String> = self.want.iter().filter(|(_, c)| c.is_none()).map(|(p, _)| p.clone()).collect();
        let n = self.random(dirs.len() + 1);
        dirs.get(n).cloned().unwrap_or_default()
    }

    fn some(&mut self, files: bool) -> Option<String> {
        let all: Vec<String> = self.want.iter().filter(|(_, c)| c.is_some() == files).map(|(p, _)| p.clone()).collect();
        if all.is_empty() {
            return None;
        }
        let n = self.random(all.len());
        Some(all[n].clone())
    }

    /// A name no entry of `dir` has, whatever the case.
    fn new_name(&mut self, dir: &str) -> String {
        const NAMES: [&str; 12] = [
            "a",
            "KERNEL.ELF",
            "boot.sig",
            "Mixed Case.Txt",
            "a name that needs more than one long entry to hold it.data",
            "größe",
            "文書.txt",
            "x.y.z",
            "UPPER",
            "lower.low",
            "_under-score~1",
            "name with ünïcödé and a tail that goes on and on and on.bin",
        ];
        loop {
            let name = format!(
                "{}{}",
                NAMES[self.random(NAMES.len())],
                if self.random(2) == 0 { String::new() } else { self.random(50).to_string() }
            );
            let path = if dir.is_empty() { name.clone() } else { format!("{dir}/{name}") };
            let upper = path.to_uppercase();
            if !self.want.keys().any(|k| k.to_uppercase() == upper) {
                return path;
            }
        }
    }

    fn step(&mut self) {
        self.now += 3_000_000_000;
        match self.random(10) {
            0 | 1 => {
                let dir = self.some_dir();
                let path = self.new_name(&dir);
                let kind = if self.random(3) == 0 { Kind::Directory } else { Kind::File };
                let at = self.id(&dir);
                let id = self.v.create(at, Model::split(&path).1, kind, self.now).unwrap();
                assert_eq!(self.v.lookup(at, Model::split(&path).1).unwrap(), (id, kind));
                assert_eq!(self.v.create(at, &Model::split(&path).1.to_ascii_uppercase(), kind, self.now), Err(Error::AlreadyExists));
                self.want.insert(path, (kind == Kind::File).then(Vec::new));
            }
            2..=4 => {
                let Some(path) = self.some(true) else { return };
                let id = self.id(&path);
                let content = self.want.get_mut(&path).unwrap().as_mut().unwrap();
                // Within, at the end, and beyond it (zeros between).
                let offset = match self.x % 3 {
                    0 => content.len(),
                    1 => (self.x >> 8) as usize % (content.len() + 1),
                    _ => content.len() + (self.x >> 8) as usize % 9000,
                };
                let data = pattern((self.x >> 20) as usize % 20_000, self.x as u32);
                if content.len() < offset + data.len() {
                    content.resize(offset + data.len(), 0);
                }
                content[offset..offset + data.len()].copy_from_slice(&data);
                self.v.write(id, offset as u64, &data, self.now).unwrap();
            }
            5 => {
                let Some(path) = self.some(true) else { return };
                let id = self.id(&path);
                let content = self.want.get_mut(&path).unwrap().as_mut().unwrap();
                let size = (self.x >> 8) as usize % (content.len() * 2 + 2);
                content.resize(size, 0);
                self.v.truncate(id, size as u64, self.now).unwrap();
            }
            6 | 7 => {
                let files = self.random(3) != 0;
                let Some(path) = self.some(files) else { return };
                let (dir, name) = Model::split(&path);
                let at = self.id(dir);
                let inside = format!("{path}/");
                if self.want.keys().any(|k| k.starts_with(&inside)) {
                    assert_eq!(self.v.unlink(at, name, self.now), Err(Error::NotEmpty));
                    return;
                }
                let id = self.id(&path);
                self.v.unlink(at, name, self.now).unwrap();
                assert_eq!(self.v.lookup(at, name), Err(Error::NotFound));
                // A capability to what was removed names nothing.
                assert_eq!(self.v.stat(id).err(), Some(Error::NotFound));
                self.want.remove(&path);
            }
            _ => {
                let files = self.random(2) == 0;
                let Some(path) = self.some(files) else { return };
                let to_dir = self.some_dir();
                let (dir, name) = Model::split(&path);
                let (from, to) = (self.id(dir), self.id(&to_dir));
                // A directory does not move into itself.
                if !files && (to_dir == path || to_dir.starts_with(&format!("{path}/"))) {
                    assert_eq!(self.v.rename(from, name, to, "inside", self.now), Err(Error::InvalidName));
                    return;
                }
                let id = self.id(&path);
                let new = self.new_name(&to_dir);
                self.v.rename(from, name, to, Model::split(&new).1, self.now).unwrap();
                // The object is the one it was, under its new name.
                assert_eq!(self.v.lookup(to, Model::split(&new).1).unwrap().0, id);
                let moved: Vec<(String, Option<Vec<u8>>)> = self
                    .want
                    .iter()
                    .filter(|(k, _)| **k == path || k.starts_with(&format!("{path}/")))
                    .map(|(k, c)| (k.clone(), c.clone()))
                    .collect();
                for (k, c) in moved {
                    self.want.remove(&k);
                    self.want.insert(format!("{new}{}", &k[path.len()..]), c);
                }
            }
        }
    }
}

/// Change a volume a few hundred times, comparing it with what it should
/// hold, a file at a time and then as a whole.
fn exercise(img: &Path, steps: usize, seed: u64) -> BTreeMap<String, Option<Vec<u8>>> {
    let (_, mut v) = open(img, false);
    let want = whole(&mut *v);
    let mut m = Model { v: &mut *v, want, x: seed, now: 1_700_000_000_000_000_000 };
    for i in 0..steps {
        m.step();
        if i % 97 == 0 {
            same(&whole(m.v), &m.want, &format!("after step {i}"));
        }
    }
    let want = m.want;
    assert_eq!(whole(&mut *v), want);
    v.sync().unwrap();
    // Mounted again, from what was made durable.
    assert_eq!(whole(&mut *open(img, true).1), want);
    want
}

#[test]
fn fat_of_each_width_read_written_and_checked_by_its_own_tools() {
    let d = dir("fat");
    let src = d.join("tree");
    let made = sample(&src, false);
    for (bits, kib, extra) in
        [("12", "4096", &[][..]), ("16", "32768", &["-s", "4"]), ("32", "65536", &["-s", "1"]), ("32", "300000", &["-S", "4096"])]
    {
        let img = d.join(format!("fat{bits}-{kib}"));
        let mut args = vec!["-F", bits, "-C"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&[img.to_str().unwrap(), kib]);
        tool("mkfs.fat", &args);
        // What mtools put there is read as it was. The longest names go
        // first: mcopy adds one cluster to a full directory, and here that
        // is 16 entries where the longest name takes 17.
        let mut given: Vec<_> = fs::read_dir(&src).unwrap().map(|e| e.unwrap().path()).collect();
        given.sort_by_key(|p| (std::cmp::Reverse(p.as_os_str().len()), p.clone()));
        for p in given {
            tool("mcopy", &["-s", "-i", img.to_str().unwrap(), p.to_str().unwrap(), "::"]);
        }
        let (format, mut v) = open(&img, false);
        assert_eq!(format, Format::Fat, "FAT{bits}");
        same(&whole(&mut *v), &made, bits);
        // Names are found whatever the case, and by their 8.3 alias.
        let id = v.lookup(ROOT, "readme.txt").unwrap().0;
        assert_eq!(v.lookup(ROOT, "README.TXT").unwrap().0, id);
        assert!(v.lookup(ROOT, "AFILEW~1.TEX").is_ok(), "the alias mtools gave the long name");
        drop(v);
        let want = exercise(&img, 700, 0x9E37_79B9 + bits.len() as u64);
        // Their checker finds nothing wrong, and their reader reads what
        // was written here.
        let check = tool("fsck.fat", &["-n", img.to_str().unwrap()]);
        assert!(!String::from_utf8_lossy(&check.stdout).contains("Free cluster summary wrong"), "FAT{bits}: FSInfo");
        let out = d.join(format!("out{bits}-{kib}"));
        fs::create_dir_all(&out).unwrap();
        if !want.is_empty() {
            tool("mcopy", &["-s", "-n", "-i", img.to_str().unwrap(), "::*", out.to_str().unwrap()]);
        }
        let mut theirs = BTreeMap::new();
        host_tree(&out, "", &mut theirs);
        same(&theirs, &want, "what mtools reads");
    }
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn fat_volume_full_and_directory_full() {
    let d = dir("fatfull");
    let img = d.join("small");
    tool("mkfs.fat", &["-F", "12", "-r", "16", "-C", img.to_str().unwrap(), "256"]);
    let (_, mut v) = open(&img, false);
    // The fixed root has sixteen entries: a long name takes several.
    let mut made = 0;
    let full = loop {
        match v.create(ROOT, &format!("a long name, number {made}"), Kind::File, 0) {
            Ok(_) => made += 1,
            Err(e) => break e,
        }
    };
    assert_eq!((full, made), (Error::NoSpace, 5));
    // The volume fills; the write that does not fit changes nothing.
    let id = v.create(ROOT, "FILL", Kind::File, 0).unwrap();
    let free = v.usage().free_blocks;
    let chunk = pattern(50_000, 3);
    let mut written = 0u64;
    let full = loop {
        match v.write(id, written, &chunk, 0) {
            Ok(()) => written += chunk.len() as u64,
            Err(e) => break e,
        }
    };
    assert_eq!(full, Error::NoSpace);
    assert!(written > 0 && v.stat(id).unwrap().size == written);
    assert!(v.usage().free_blocks < free);
    v.truncate(id, 0, 0).unwrap();
    assert_eq!(v.usage().free_blocks, free);
    v.sync().unwrap();
    tool("fsck.fat", &["-n", img.to_str().unwrap()]);
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn exfat_read_written_and_checked_by_its_own_tools() {
    let d = dir("exfat");
    for (name, mib, cluster) in [("small", 8u64, "4K"), ("larger", 300, "32K"), ("tiny-clusters", 64, "512")] {
        let img = d.join(name);
        fs::write(&img, vec![0u8; (mib << 20) as usize]).unwrap();
        tool("mkfs.exfat", &["-q", "-c", cluster, img.to_str().unwrap()]);
        let (format, mut v) = open(&img, false);
        assert_eq!(format, Format::Exfat);
        assert!(whole(&mut *v).is_empty(), "a new volume has no files");
        let free = v.usage().free_blocks;
        drop(v);
        let want = exercise(&img, 700, 0xC2B2_AE35 + mib);
        // Their checker finds nothing wrong: entry sets, name hashes
        // (by the volume's own up-case table), the bitmap, the chains.
        tool("fsck.exfat", &["-n", img.to_str().unwrap()]);
        // Everything removed: all the space is back.
        let (_, mut v) = open(&img, false);
        let mut paths: Vec<&String> = want.keys().collect();
        paths.sort_by_key(|p| core::cmp::Reverse(p.matches('/').count()));
        for path in paths {
            let (dir, name) = Model::split(path);
            let at = dir.split('/').filter(|p| !p.is_empty()).fold(ROOT, |d, n| v.lookup(d, n).unwrap().0);
            v.unlink(at, name, 0).unwrap();
        }
        v.sync().unwrap();
        // Directories that grew keep their clusters until they go, and
        // the root never gives its own back.
        assert!(v.usage().free_blocks <= free && v.usage().free_blocks + 64 >= free, "{name}: {} of {free}", v.usage().free_blocks);
        tool("fsck.exfat", &["-n", img.to_str().unwrap()]);
    }
    fs::remove_dir_all(d).unwrap();
}

/// What is asked of a volume, given two of its objects.
type Ask<'a> = &'a dyn Fn(&mut dyn Volume, u64, u64) -> Result<(), Error>;

/// Two entries for one directory: a medium can say that an entry's
/// clusters are the root's, or those of the directory it lies in. Such an
/// entry is refused, whatever is asked of it, and nothing else is harmed.
#[test]
fn exfat_entry_that_names_a_directory_which_has_one() {
    let d = dir("exfat-one-entry");
    let img = d.join("base");
    fs::write(&img, vec![0u8; 4 << 20]).unwrap();
    tool("mkfs.exfat", &["-q", "-c", "512", img.to_str().unwrap()]);
    let (_, mut v) = open(&img, false);
    let sub = v.create(ROOT, "sub", Kind::Directory, 0).unwrap();
    for name in ["evil", "other"] {
        v.create(sub, name, Kind::Directory, 0).unwrap();
    }
    v.sync().unwrap();
    drop(v);
    let base = fs::read(&img).unwrap();
    // Where the entry set of a directory is, and its first cluster.
    let set_of = |name: &str| {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let at = (0..base.len() - 96)
            .step_by(32)
            .find(|at| base[*at] == 0x85 && base[at + 64] == 0xC1 && base[at + 66..].starts_with(&units))
            .unwrap();
        (at, u32::from_le_bytes(base[at + 52..at + 56].try_into().unwrap()))
    };
    let root = u32::from_le_bytes(base[96..100].try_into().unwrap());
    let at = set_of("evil").0;
    for (whose, first) in [("the root's", root), ("its own directory's", set_of("sub").1)] {
        for len in [0u64, 512, 1024] {
            let mut bytes = base.clone();
            let set = &mut bytes[at..at + 96];
            set[40..48].copy_from_slice(&len.to_le_bytes());
            set[52..56].copy_from_slice(&first.to_le_bytes());
            set[56..64].copy_from_slice(&len.to_le_bytes());
            let sum = set.iter().enumerate().filter(|(i, _)| !(2..4).contains(i));
            let sum = sum.fold(0u16, |s, (_, b)| s.rotate_right(1).wrapping_add(u16::from(*b)));
            set[2..4].copy_from_slice(&sum.to_le_bytes());
            let ask = |what: &str, ask: Ask| {
                let (_, mut v) = mount(Mem { bytes: bytes.clone(), path: d.join("evil") }, false).unwrap_or_else(|e| panic!("{e:?}"));
                let sub = v.lookup(ROOT, "sub").unwrap().0;
                v.list(sub, 0, 10).unwrap();
                let evil = v.lookup(sub, "evil").unwrap().0;
                assert_eq!(ask(&mut *v, sub, evil), Err(Error::Corrupt), "{what}: {len} bytes, {whose}");
                // The root and the directory are what they were.
                assert_eq!(v.lookup(ROOT, "sub").unwrap().0, sub);
                assert_eq!(v.stat(ROOT).unwrap().size, 1);
                assert_eq!(v.stat(sub).unwrap().size, 2);
                v.rename(sub, "other", ROOT, "moved", 0).unwrap();
                assert_eq!(v.stat(ROOT).unwrap().size, 2);
            };
            ask("opened", &|v, _, evil| v.list(evil, 0, 10).map(|_| ()));
            ask("removed", &|v, sub, _| v.unlink(sub, "evil", 0));
            ask("moved", &|v, sub, _| v.rename(sub, "evil", ROOT, "gone", 0));
            ask("replaced", &|v, sub, _| v.rename(sub, "other", sub, "evil", 0));
        }
    }
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn what_is_not_a_volume_is_not_mounted() {
    for len in [0usize, 100, 512, 4096, 1 << 20] {
        let m = Mem { bytes: pattern(len, 9), path: PathBuf::new() };
        assert!(mount(m, true).is_err());
        let m = Mem { bytes: vec![0; len], path: PathBuf::new() };
        assert!(mount(m, true).is_err());
    }
}

#[test]
fn dates() {
    use crate::{date, days, dos_time, from_dos_time};
    for (y, m, d, n) in [(1970, 1, 1, 0), (1980, 1, 1, 3652), (2000, 2, 29, 11_016), (2026, 12, 4, 20_791), (1969, 12, 31, -1)] {
        assert_eq!(days(y, m, d), n);
        assert_eq!(date(n), (y, m, d));
    }
    let ns = 1_796_428_799_990_000_000;
    let (date, time, tenths) = dos_time(ns);
    assert_eq!(from_dos_time(date, time, tenths), ns);
}

/// Two trees are the same; if not, which paths differ (not megabytes of
/// content).
#[track_caller]
fn same(got: &BTreeMap<String, Option<Vec<u8>>>, want: &BTreeMap<String, Option<Vec<u8>>>, what: &str) {
    let mut wrong: Vec<String> = Vec::new();
    for (path, content) in want {
        match got.get(path) {
            None => wrong.push(format!("missing {path}")),
            Some(c) if c != content => wrong.push(format!(
                "differs {path}: {:?} bytes, want {:?}; first at {:?}",
                c.as_ref().map(Vec::len),
                content.as_ref().map(Vec::len),
                c.as_ref().zip(content.as_ref()).and_then(|(a, b)| a.iter().zip(b).position(|(x, y)| x != y))
            )),
            _ => {}
        }
    }
    wrong.extend(got.keys().filter(|p| !want.contains_key(*p)).map(|p| format!("extra {p}")));
    wrong.truncate(12);
    assert!(wrong.is_empty(), "{what}: {wrong:#?}");
}

/// Make the volumes the fuzz target changes (`fuzz/bases`): small ones of
/// each format with a few entries, kept as the sectors that are not
/// zeros. Run when a format's support changes what is worth starting
/// from: `cargo test -p silica-interop -- --ignored fuzz_bases`.
#[test]
#[ignore = "writes fuzz/bases"]
fn fuzz_bases() {
    let d = dir("bases");
    let src = d.join("tree");
    fs::create_dir_all(src.join("sub/deeper")).unwrap();
    fs::write(src.join("hello.txt"), b"hello, volume\n").unwrap();
    fs::write(src.join("a long name for an entry.text"), pattern(700, 1)).unwrap();
    fs::write(src.join("sub/data.bin"), pattern(9000, 2)).unwrap();
    fs::write(src.join("sub/deeper/EMPTY"), b"").unwrap();
    let (s, p) = (src.to_str().unwrap(), |n: &str| d.join(n).to_str().unwrap().to_string());
    tool("mke2fs", &["-q", "-F", "-t", "ext2", "-b", "1024", "-N", "32", "-d", s, &p("ext2"), "128K"]);
    tool("mke2fs", &["-q", "-F", "-t", "ext4", "-b", "1024", "-N", "32", "-O", "^has_journal,^resize_inode", "-d", s, &p("ext4"), "256K"]);
    tool("xorriso", &["-as", "mkisofs", "-quiet", "-R", "-o", &p("iso-rr"), s]);
    tool("xorriso", &["-as", "mkisofs", "-quiet", "-J", "-o", &p("iso-joliet"), s]);
    for (name, bits, kib, cluster) in [("fat12", "12", "256", "1"), ("fat16", "16", "4400", "1"), ("fat32", "32", "34000", "1")] {
        tool("mkfs.fat", &["-F", bits, "-s", cluster, "-C", &p(name), kib]);
        for e in fs::read_dir(&src).unwrap() {
            tool("mcopy", &["-s", "-i", &p(name), e.unwrap().path().to_str().unwrap(), "::"]);
        }
    }
    fs::write(p("exfat"), vec![0u8; 4 << 20]).unwrap();
    tool("mkfs.exfat", &["-q", "-c", "512", &p("exfat")]);
    // exFAT has no tool that copies files in: this code does, and the
    // format's checker says whether it did.
    let (_, mut v) = open(&d.join("exfat"), false);
    let sub = v.create(ROOT, "sub", Kind::Directory, 0).unwrap();
    for (dir, name, len) in [(ROOT, "hello.txt", 14), (ROOT, "a long name for an entry.text", 700), (sub, "data.bin", 9000)] {
        let id = v.create(dir, name, Kind::File, 0).unwrap();
        v.write(id, 0, &pattern(len, 5), 0).unwrap();
    }
    v.sync().unwrap();
    drop(v);
    tool("fsck.exfat", &["-n", &p("exfat")]);
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/bases");
    fs::create_dir_all(&out).unwrap();
    for name in ["ext2", "ext4", "iso-rr", "iso-joliet", "fat12", "fat16", "fat32", "exfat"] {
        let bytes = fs::read(d.join(name)).unwrap();
        let mut sparse = (bytes.len() as u64).to_le_bytes().to_vec();
        for (i, sector) in bytes.chunks(512).enumerate().filter(|(_, s)| s.iter().any(|b| *b != 0)) {
            sparse.extend_from_slice(&(i as u32).to_le_bytes());
            sparse.extend_from_slice(sector);
            sparse.resize(sparse.len() + 512 - sector.len(), 0);
        }
        fs::write(out.join(name), sparse).unwrap();
    }
    fs::remove_dir_all(d).unwrap();
}

/// The table of numbers holds what was used last and no more; a number
/// that went names nothing and is never given to another object.
#[test]
fn objects_are_numbered_once_and_the_table_is_bounded() {
    let mut o = crate::Objects::new();
    let held = o.of((7, 7)).unwrap();
    let idle = o.of((7, 8)).unwrap();
    let mut seen = std::collections::BTreeSet::from([held, idle]);
    for n in 0..5 * crate::Objects::MAX as u32 {
        assert!(seen.insert(o.of((100 + n / 1000, n)).unwrap()), "a number was given twice");
        // One object is used all along, as a directory walked through is.
        assert_eq!(o.at(held), Ok((7, 7)));
    }
    assert_eq!(o.at(idle), Err(Error::NotFound));
    assert_eq!(o.of((7, 7)), Ok(held));
    assert!(seen.insert(o.of((7, 8)).unwrap()), "an object whose number went was given a number from before");
    // Moves keep the number; what was at the target, and a directory's
    // entries, go.
    let (a, b) = (o.of((1, 1)).unwrap(), o.of((1, 2)).unwrap());
    o.moved((1, 1), (2, 5));
    assert_eq!((o.at(a), o.of((2, 5))), (Ok((2, 5)), Ok(a)));
    o.moved((1, 2), (2, 5));
    assert_eq!((o.at(a), o.at(b)), (Err(Error::NotFound), Ok((2, 5))));
    let c = o.of((2, 9)).unwrap();
    o.forget_dir(2);
    assert_eq!((o.at(b), o.at(c)), (Err(Error::NotFound), Err(Error::NotFound)));
    assert_eq!(o.at(held), Ok((7, 7)));
}
