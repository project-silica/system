//! The engine against a device that records every write, loses power at
//! any of them, and lies.

extern crate std;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use std::format;

use crate::{Access, BLOCK, Config, Disk, Error, FETCH_MOST, Fs, Kind, ROOT};

#[derive(Clone)]
enum Event {
    Write(u64, Rc<[u8; BLOCK]>),
    Flush,
}

/// What the tests share with the device the volume is on.
#[derive(Default)]
struct Shared {
    /// The device as it is when every write so far has landed.
    now: Vec<Rc<[u8; BLOCK]>>,
    /// Everything done to it since `base`.
    events: Vec<Event>,
    base: Vec<Rc<[u8; BLOCK]>>,
    /// Blocks read, and trips to the device for them.
    reads: u64,
    trips: u64,
    /// Seals made (`crypt::nonces`) when each event happened.
    sealed: Vec<usize>,
    /// Fail every write from this many events on.
    fail_at: Option<usize>,
}

#[derive(Clone)]
struct Ram(Rc<RefCell<Shared>>);

impl Ram {
    fn new(blocks: u64) -> Ram {
        let zero = Rc::new([0u8; BLOCK]);
        let now = vec![zero; blocks as usize];
        Ram(Rc::new(RefCell::new(Shared { base: now.clone(), now, ..Shared::default() })))
    }

    /// A device holding `image`.
    fn of(image: Vec<Rc<[u8; BLOCK]>>) -> Ram {
        Ram(Rc::new(RefCell::new(Shared { base: image.clone(), now: image, ..Shared::default() })))
    }

    fn image(&self) -> Vec<Rc<[u8; BLOCK]>> {
        self.0.borrow().now.clone()
    }

    fn events(&self) -> usize {
        self.0.borrow().events.len()
    }

    /// (writes, flushes) since event `from`.
    fn io(&self, from: usize) -> (usize, usize) {
        let s = self.0.borrow();
        let writes = s.events[from..].iter().filter(|e| matches!(e, Event::Write(..))).count();
        (writes, s.events.len() - from - writes)
    }

    /// The device after power was cut when `at` events had happened:
    /// everything flushed is there; of the writes after the last flush,
    /// those `keep` says (by their number since the flush).
    fn cut(&self, at: usize, keep: &mut dyn FnMut(usize) -> bool) -> Vec<Rc<[u8; BLOCK]>> {
        let s = self.0.borrow();
        let mut image = s.base.clone();
        let flushed = s.events[..at].iter().rposition(|e| matches!(e, Event::Flush)).map_or(0, |i| i + 1);
        for (i, e) in s.events[..at].iter().enumerate() {
            if let Event::Write(block, data) = e
                && (i < flushed || keep(i - flushed))
            {
                image[*block as usize] = data.clone();
            }
        }
        image
    }
}

impl Disk for Ram {
    fn blocks(&self) -> u64 {
        self.0.borrow().now.len() as u64
    }

    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        let mut s = self.0.borrow_mut();
        s.reads += 1;
        s.trips += 1;
        *out = **s.now.get(block as usize).ok_or(Error::Io)?;
        Ok(())
    }

    fn read_many(&mut self, blocks: &[u64], out: &mut [Box<[u8; BLOCK]>]) -> Result<(), Error> {
        assert!(blocks.len() == out.len() && blocks.len() as u64 <= FETCH_MOST);
        for (block, out) in blocks.iter().zip(out) {
            self.read(*block, out)?;
            self.0.borrow_mut().trips -= 1;
        }
        self.0.borrow_mut().trips += 1;
        Ok(())
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error> {
        let mut s = self.0.borrow_mut();
        if s.fail_at.is_some_and(|at| s.events.len() >= at) {
            return Err(Error::Io);
        }
        let data = Rc::new(*data);
        *s.now.get_mut(block as usize).ok_or(Error::Io)? = data.clone();
        s.events.push(Event::Write(block, data));
        s.sealed.push(crate::crypt::nonces::seals());
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        let mut s = self.0.borrow_mut();
        if s.fail_at.is_some_and(|at| s.events.len() >= at) {
            return Err(Error::Io);
        }
        s.events.push(Event::Flush);
        s.sealed.push(crate::crypt::nonces::seals());
        Ok(())
    }
}

const KEY: [u8; 32] = [7; 32];

fn small() -> Config {
    Config { nodes: 64, pages: 64, dirty_pages: 16, dirty_nodes: 64 }
}

fn format(blocks: u64) -> (Ram, Fs<Ram>) {
    crate::crypt::nonces::reset();
    let ram = Ram::new(blocks);
    let fs = Fs::format(ram.clone(), [1; 16], KEY, Access::Clear, small()).expect("format");
    (ram, fs)
}

fn mount(ram: &Ram) -> Result<Fs<Ram>, Error> {
    Fs::mount(ram.clone(), Access::Clear, small())
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Everything in the volume: each path, and a file's bytes.
type Model = BTreeMap<String, Option<Vec<u8>>>;

fn contents(fs: &mut Fs<Ram>) -> Result<Model, Error> {
    fn walk(fs: &mut Fs<Ram>, dir: u64, path: &str, out: &mut Model) -> Result<(), Error> {
        let mut cursor = 0;
        let mut count = 0;
        loop {
            let (entries, next) = fs.list(dir, cursor, 600)?;
            for e in entries {
                count += 1;
                let full = format!("{path}/{}", e.name);
                assert_eq!(fs.lookup(dir, &e.name)?, (e.id, e.kind));
                match e.kind {
                    Kind::Directory => {
                        assert!(out.insert(full.clone(), None).is_none(), "{full} listed twice");
                        walk(fs, e.id, &full, out)?;
                    }
                    Kind::File => {
                        let mut data = vec![0u8; e.size as usize + 5];
                        let n = fs.read(e.id, 0, &mut data)?;
                        assert_eq!(n as u64, e.size);
                        data.truncate(n);
                        assert!(out.insert(full.clone(), Some(data)).is_none(), "{full} listed twice");
                    }
                }
            }
            if next == 0 {
                break;
            }
            assert!(next > cursor);
            cursor = next;
        }
        assert_eq!(fs.stat(dir)?.size, count);
        Ok(())
    }
    let mut out = Model::new();
    walk(fs, ROOT, "", &mut out)?;
    Ok(out)
}

/// Resolve a path of the model.
fn resolve(fs: &mut Fs<Ram>, path: &str) -> u64 {
    path.split('/').filter(|c| !c.is_empty()).fold(ROOT, |dir, name| fs.lookup(dir, name).expect("a path of the model resolves").0)
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').expect("a model path has a slash")
}

/// A random walk over the operations, kept in step with a model. Returns
/// the model as of each commit, with the number of device events when the
/// commit was known to be durable.
fn churn(fs: &mut Fs<Ram>, ram: &Ram, rng: &mut Rng, model: &mut Model, steps: usize, commits: &mut Vec<(usize, Model)>) -> bool {
    let mut now = 1;
    for _ in 0..steps {
        let before = model.clone();
        let generation = fs.usage().generation;
        now += 1;
        let dirs: Vec<String> =
            core::iter::once(String::new()).chain(model.iter().filter(|(_, v)| v.is_none()).map(|(k, _)| k.clone())).collect();
        let files: Vec<String> = model.iter().filter(|(_, v)| v.is_some()).map(|(k, _)| k.clone()).collect();
        let all: Vec<String> = model.keys().cloned().collect();
        let dir = dirs[rng.below(dirs.len() as u64) as usize].clone();
        let name = format!("{}{}", ["a", "b", "c", "d", "long-name-to-fill-the-log-"][rng.below(5) as usize], rng.below(6));
        let path = format!("{dir}/{name}");
        let r = match rng.below(100) {
            0..18 => {
                let kind = if rng.below(4) == 0 { Kind::Directory } else { Kind::File };
                let at = resolve(fs, &dir);
                let r = fs.create(at, &name, kind, now);
                if r.is_ok() {
                    model.insert(path, (kind == Kind::File).then(Vec::new));
                } else {
                    assert!(matches!(r, Err(Error::AlreadyExists | Error::NoSpace | Error::Io)), "{r:?}");
                    assert!(r != Err(Error::AlreadyExists) || model.contains_key(&path));
                }
                r.map(|_| ())
            }
            18..55 if !files.is_empty() => {
                let path = &files[rng.below(files.len() as u64) as usize];
                let id = resolve(fs, path);
                let old = model.get_mut(path).and_then(Option::as_mut).expect("a file");
                let offset = match rng.below(4) {
                    0 => old.len() as u64,
                    1 => rng.below(40_000),
                    _ => rng.below(old.len() as u64 + 1),
                };
                let len = [1, 100, 4096, 5000, 20_000][rng.below(5) as usize];
                let len = rng.below(len) as usize + 1;
                let data = rng.bytes(len);
                let r = fs.write(id, offset, &data, now);
                if r.is_ok() {
                    let end = offset as usize + data.len();
                    if old.len() < end {
                        old.resize(end, 0);
                    }
                    old[offset as usize..end].copy_from_slice(&data);
                } else {
                    assert!(matches!(r, Err(Error::NoSpace | Error::Io)), "{r:?}");
                }
                r
            }
            55..65 if !files.is_empty() => {
                let path = &files[rng.below(files.len() as u64) as usize];
                let id = resolve(fs, path);
                let old = model.get_mut(path).and_then(Option::as_mut).expect("a file");
                let size = rng.below(old.len() as u64 + 3000);
                let r = fs.truncate(id, size, now);
                if r.is_ok() {
                    old.resize(size as usize, 0);
                } else {
                    assert!(matches!(r, Err(Error::NoSpace | Error::Io)), "{r:?}");
                }
                r
            }
            65..77 if !all.is_empty() => {
                let path = &all[rng.below(all.len() as u64) as usize];
                let (dir, name) = split(path);
                let at = resolve(fs, dir);
                let r = fs.unlink(at, name, now);
                let prefix = format!("{path}/");
                let empty = !model.keys().any(|k| k.starts_with(&prefix));
                if r.is_ok() {
                    assert!(empty);
                    model.remove(path);
                } else {
                    assert!(matches!(r, Err(Error::NotEmpty | Error::Io)), "{r:?}");
                    assert!(!empty || r == Err(Error::Io));
                }
                r
            }
            77..90 if !all.is_empty() => {
                let from = all[rng.below(all.len() as u64) as usize].clone();
                let (fdir, fname) = split(&from);
                let (a, b) = (resolve(fs, fdir), resolve(fs, &dir));
                let r = fs.rename(a, fname, b, &name, now);
                if r.is_ok() && from != path {
                    model.remove(&path);
                    let moved: Vec<String> = model.keys().filter(|k| **k == from || k.starts_with(&format!("{from}/"))).cloned().collect();
                    for k in moved {
                        let v = model.remove(&k).expect("just listed");
                        model.insert(format!("{path}{}", &k[from.len()..]), v);
                    }
                } else if r.is_err() {
                    assert!(
                        matches!(
                            r,
                            Err(Error::NotEmpty
                                | Error::NotAFile
                                | Error::NotADirectory
                                | Error::InvalidName
                                | Error::Invalid
                                | Error::NoSpace
                                | Error::Io)
                        ),
                        "{r:?}"
                    );
                }
                r
            }
            90..98 => fs.sync(),
            _ => fs.checkpoint_now(),
        };
        if fs.usage().generation != generation {
            // Whatever committed did so before the operation changed
            // anything, or the operation was the commit.
            commits.push((ram.events(), before.clone()));
        }
        if r.is_err() {
            *model = before;
        }
        // The device failed: the volume takes no more changes.
        if r == Err(Error::Io) {
            return true;
        }
    }
    false
}

#[test]
fn what_is_written_is_read_and_survives_mounting() {
    let (ram, mut fs) = format(512);
    let docs = fs.create(ROOT, "docs", Kind::Directory, 5).unwrap();
    let file = fs.create(docs, "a.txt", Kind::File, 6).unwrap();
    assert_eq!(fs.create(docs, "a.txt", Kind::File, 6), Err(Error::AlreadyExists));
    assert_eq!(fs.lookup(docs, "a.txt"), Ok((file, Kind::File)));
    assert_eq!(fs.lookup(docs, "b.txt"), Err(Error::NotFound));
    assert_eq!(fs.lookup(file, "x"), Err(Error::NotADirectory));
    let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7) as u8).collect();
    fs.write(file, 100, &data, 7).unwrap();
    let mut back = vec![0u8; 20_000];
    assert_eq!(fs.read(file, 0, &mut back), Ok(10_100));
    assert!(back[..100].iter().all(|b| *b == 0));
    assert_eq!(back[100..10_100], data[..]);
    assert_eq!(fs.read(file, 10_100, &mut back), Ok(0));
    assert_eq!(fs.read(docs, 0, &mut back), Err(Error::NotAFile));
    let stat = fs.stat(file).unwrap();
    assert_eq!((stat.kind, stat.size, stat.modified_ns), (Kind::File, 10_100, 7));
    // Not synced: a mount of what is on the device does not have it.
    let mut old = mount(&Ram::of(ram.image())).unwrap();
    assert_eq!(old.lookup(ROOT, "docs"), Err(Error::NotFound));
    fs.sync().unwrap();
    for _ in 0..2 {
        let mut fs = mount(&Ram::of(ram.image())).unwrap();
        let (docs2, _) = fs.lookup(ROOT, "docs").unwrap();
        assert_eq!(docs2, docs);
        let mut back = vec![0u8; 20_000];
        assert_eq!(fs.read(file, 0, &mut back), Ok(10_100));
        assert_eq!(back[100..10_100], data[..]);
        fs.audit(true).unwrap();
    }
    // Truncating, and growing again: what was cut reads as zeros.
    fs.truncate(file, 150, 8).unwrap();
    fs.truncate(file, 9000, 9).unwrap();
    assert_eq!(fs.read(file, 0, &mut back), Ok(9000));
    assert_eq!(back[100..150], data[..50]);
    assert!(back[150..9000].iter().all(|b| *b == 0));
    fs.sync().unwrap();
    fs.audit(true).unwrap();
    // An object that is gone is gone for whoever holds its number.
    fs.unlink(docs, "a.txt", 10).unwrap();
    assert_eq!(fs.stat(file), Err(Error::NotFound));
    assert_eq!(fs.read(file, 0, &mut back), Err(Error::NotFound));
    assert_eq!(fs.write(file, 0, b"x", 11), Err(Error::NotFound));
    fs.checkpoint_now().unwrap();
    let audit = fs.audit(true).unwrap();
    assert_eq!((audit.files, audit.directories, audit.data_blocks), (0, 2, 0));
}

#[test]
fn names_cannot_reach_outside_a_directory() {
    let (_ram, mut fs) = format(256);
    let dir = fs.create(ROOT, "jail", Kind::Directory, 1).unwrap();
    fs.create(ROOT, "secret", Kind::File, 1).unwrap();
    let long = "x".repeat(256);
    for name in ["", ".", "..", "../secret", "a/b", "/", "/secret", "a\0b", "a\nb", "\x7f", long.as_str()] {
        assert_eq!(fs.lookup(dir, name), Err(Error::InvalidName), "{name:?}");
        assert_eq!(fs.create(dir, name, Kind::File, 2), Err(Error::InvalidName), "{name:?}");
        assert_eq!(fs.unlink(dir, name, 2), Err(Error::InvalidName), "{name:?}");
        assert_eq!(fs.rename(dir, name, ROOT, "x", 2), Err(Error::InvalidName), "{name:?}");
        assert_eq!(fs.rename(ROOT, "secret", dir, name, 2), Err(Error::InvalidName), "{name:?}");
    }
    // A directory cannot be moved under itself.
    let inner = fs.create(dir, "inner", Kind::Directory, 3).unwrap();
    assert_eq!(fs.rename(ROOT, "jail", inner, "loop", 4), Err(Error::Invalid));
    assert_eq!(fs.rename(ROOT, "jail", dir, "loop", 4), Err(Error::Invalid));
    fs.audit(true).unwrap();
}

#[test]
fn a_sync_is_the_data_one_superblock_and_one_flush() {
    let (ram, mut fs) = format(4096);
    let file = fs.create(ROOT, "log", Kind::File, 1).unwrap();
    fs.write(file, 0, &[1; BLOCK], 1).unwrap();
    fs.sync().unwrap();
    // Overwriting one block and syncing, as a database does, forever: the
    // log holds each item once however often it changes.
    for round in 0..500u32 {
        let at = ram.events();
        fs.write(file, 0, &[round as u8; BLOCK], 2).unwrap();
        fs.sync().unwrap();
        assert_eq!(ram.io(at), (2, 1), "round {round}");
    }
    // Appending: each sync adds an item to the log; now and then the log
    // moves to a chain block (one more write), rarely a checkpoint.
    let at = ram.events();
    let mut worst = 0;
    let rounds = 2000;
    for round in 0..rounds {
        let before = ram.events();
        fs.write(file, (round + 1) * BLOCK as u64, &[round as u8; BLOCK], 3).unwrap();
        fs.sync().unwrap();
        let (writes, flushes) = ram.io(before);
        assert!(flushes == 1 || flushes == 2, "{flushes}");
        worst = worst.max(writes);
    }
    let (writes, flushes) = ram.io(at);
    assert!(writes < rounds as usize * 2 + rounds as usize / 20, "{writes} writes for {rounds} appends");
    assert!(flushes < rounds as usize + rounds as usize / 500 + 2, "{flushes} flushes for {rounds} appends");
    assert!(worst < 200, "a checkpoint wrote {worst} blocks");
    let mut fs = mount(&Ram::of(ram.image())).unwrap();
    let mut back = [0u8; BLOCK];
    assert_eq!(fs.read(file, 1500 * BLOCK as u64, &mut back), Ok(BLOCK));
    assert_eq!(back, [(1499 % 256) as u8; BLOCK]);
    fs.audit(true).unwrap();
}

/// The oracle: cut the power at every write, with every write since the
/// last flush landed, or none, or all but one, or a random half; mount;
/// what is there is the volume as of the last commit, or the one under
/// way. Then the volume works: it is written, synced, mounted and audited.
fn power_cuts(seed: u64, blocks: u64, steps: usize) {
    let mut rng = Rng(seed);
    let (ram, mut fs) = format(blocks);
    let mut model = Model::new();
    let mut commits = vec![(ram.events(), model.clone())];
    churn(&mut fs, &ram, &mut rng, &mut model, steps, &mut commits);
    fs.sync().unwrap();
    commits.push((ram.events(), model.clone()));
    assert_eq!(contents(&mut fs).unwrap(), model);
    fs.audit(true).unwrap();
    let events = ram.events();
    let first = commits[0].0;
    for at in first..=events {
        // The last commit durable at the cut, and the one after it.
        let last = commits.iter().rposition(|(e, _)| *e <= at).expect("the format is a commit");
        let pending = at - ram.0.borrow().events[..at].iter().rposition(|e| matches!(e, Event::Flush)).map_or(0, |i| i + 1);
        let mut cuts: Vec<Vec<bool>> = vec![vec![true; pending]];
        if pending > 0 {
            cuts.push(vec![false; pending]);
            for lost in 0..pending.min(6) {
                let mut keep = vec![true; pending];
                keep[lost] = false;
                cuts.push(keep.clone());
                // And only the last write landed, of those after `lost`.
                keep.iter_mut().for_each(|k| *k = false);
                keep[pending - 1 - lost] = true;
                cuts.push(keep);
            }
            cuts.push((0..pending).map(|_| rng.below(2) == 0).collect());
        }
        for keep in cuts {
            // Seals after the last event before the cut belong to writes that never happened.
            crate::crypt::nonces::branch(Some(if at == 0 { 0 } else { ram.0.borrow().sealed[at - 1] }));
            let cut = Ram::of(ram.cut(at, &mut |i| keep[i]));
            let mut fs = mount(&cut).unwrap_or_else(|e| panic!("seed {seed}: cut at {at} keeping {keep:?} does not mount: {e:?}"));
            let found = contents(&mut fs).unwrap_or_else(|e| panic!("seed {seed}: cut at {at} keeping {keep:?} does not read: {e:?}"));
            let ok = found == commits[last].1 || commits.get(last + 1).is_some_and(|(_, m)| found == *m);
            assert!(ok, "seed {seed}: cut at {at} keeping {keep:?} is neither commit {last} nor the next");
            fs.audit(true).unwrap_or_else(|e| panic!("seed {seed}: cut at {at} keeping {keep:?} fails its audit: {e:?}"));
            // Only some: the oracle above is what each cut is for.
            if at % 7 == 0 {
                let id = match fs.create(ROOT, "after", Kind::File, 9) {
                    Ok(id) => id,
                    Err(Error::AlreadyExists) => fs.lookup(ROOT, "after").unwrap().0,
                    Err(Error::NoSpace) => continue,
                    Err(e) => panic!("{e:?}"),
                };
                if fs.write(id, 0, b"alive", 9) == Err(Error::NoSpace) {
                    continue;
                }
                fs.sync().unwrap();
                let mut again = mount(&Ram::of(cut.image())).unwrap();
                let mut back = [0u8; 5];
                assert_eq!(again.read(id, 0, &mut back), Ok(5));
                assert_eq!(&back, b"alive");
                again.audit(true).unwrap();
            }
        }
    }
    crate::crypt::nonces::branch(None);
}

#[test]
fn power_cut_at_every_write_leaves_a_commit() {
    for seed in 1..=6 {
        power_cuts(seed * 0x9E37_79B9, 300, 160);
    }
}

#[test]
fn power_cut_at_every_write_on_a_nearly_full_volume() {
    for seed in 1..=4 {
        power_cuts(seed * 0x51_7CC1, 80, 220);
    }
}

#[test]
fn blocks_the_last_checkpoint_points_at_stay_until_the_next() {
    // A small volume and many syncs: the search for a free block comes
    // round to every block given back, again and again. A block of the
    // checkpoint's tree given back when a log commit was durable (rather
    // than the next checkpoint) would be written over here, and the mount
    // that follows would find the tree it starts from broken.
    let (ram, mut fs) = format(120);
    let file = fs.create(ROOT, "f", Kind::File, 1).unwrap();
    fs.write(file, 0, &[0; 3 * BLOCK], 1).unwrap();
    fs.checkpoint_now().unwrap();
    let mut model = vec![0u8; 3 * BLOCK];
    for round in 0..600usize {
        let block = round % 3;
        let fill = [round as u8; BLOCK];
        fs.write(file, (block * BLOCK) as u64, &fill, 2).unwrap();
        model[block * BLOCK..(block + 1) * BLOCK].copy_from_slice(&fill);
        if round % 5 == 0 {
            let name = format!("n{}", round % 7);
            match fs.create(ROOT, &name, Kind::File, 3) {
                Ok(_) | Err(Error::AlreadyExists) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        fs.sync().unwrap();
        let mut seen = mount(&Ram::of(ram.image())).unwrap_or_else(|e| panic!("round {round}: {e:?}"));
        let mut back = vec![0u8; 3 * BLOCK];
        assert_eq!(seen.read(file, 0, &mut back), Ok(3 * BLOCK), "round {round}");
        assert!(back == model, "round {round}");
        seen.audit(true).unwrap_or_else(|e| panic!("round {round}: {e:?}"));
    }
}

/// A volume with something of everything on it: directories, small and
/// large files, a log in the superblock and in the chain.
fn populated(blocks: u64) -> (Ram, Model, Model) {
    let (ram, mut fs) = format(blocks);
    let mut rng = Rng(0xC0FFEE);
    let mut model = Model::new();
    let mut commits = Vec::new();
    churn(&mut fs, &ram, &mut rng, &mut model, 300, &mut commits);
    fs.checkpoint_now().unwrap();
    churn(&mut fs, &ram, &mut rng, &mut model, 40, &mut commits);
    fs.sync().unwrap();
    // One more commit, so the tests know the volume as of the last and
    // as of the one before.
    let before = model.clone();
    let id = fs.create(ROOT, "last-commit", Kind::File, 5).unwrap();
    fs.write(id, 0, &[0x5a; 3 * BLOCK], 5).unwrap();
    fs.sync().unwrap();
    model.insert(String::from("/last-commit"), Some(vec![0x5a; 3 * BLOCK]));
    assert!(model.len() > 8, "the walk made a volume worth attacking");
    (ram, before, model)
}

/// Mount and read everything: `Ok` with what was read, or the error that
/// stopped it.
fn read_all(image: Vec<Rc<[u8; BLOCK]>>) -> Result<Model, Error> {
    let mut fs = mount(&Ram::of(image))?;
    let found = contents(&mut fs)?;
    fs.audit(true)?;
    Ok(found)
}

#[test]
fn a_changed_block_is_never_read_as_data() {
    // The attack: someone with the device (and without the key; with a
    // clear key, a failing device) changes a block. Every block in use is
    // tried, with one bit changed and with all of it changed: what is read
    // afterwards is what was written, or the commit before it, or an
    // error. Never anything else.
    let (ram, before, model) = populated(400);
    let image = ram.image();
    assert_eq!(read_all(image.clone()), Ok(model.clone()));
    let mut rng = Rng(99);
    let mut refused = 0;
    let mut older = 0;
    for block in 0..image.len() {
        if image[block].iter().all(|b| *b == 0) {
            continue;
        }
        for whole in [false, true] {
            let mut bad = *image[block];
            if whole {
                bad.copy_from_slice(&rng.bytes(BLOCK));
            } else {
                bad[rng.below(BLOCK as u64) as usize] ^= 1 << rng.below(8);
            }
            let mut changed = image.clone();
            changed[block] = Rc::new(bad);
            match read_all(changed) {
                Ok(found) if found == model => {}
                // The newest superblock is gone, or a block written with it:
                // as after a cut of power, the commit before it stands.
                Ok(found) if found == before => older += 1,
                Ok(_) => panic!("block {block} changed and something else was read"),
                Err(Error::Corrupt | Error::Locked) => refused += 1,
                Err(e) => panic!("block {block}: {e:?}"),
            }
        }
    }
    assert!(refused > 20 && (2..=10).contains(&older), "{refused} refused, {older} fell back");
}

#[test]
fn a_block_put_back_as_it_was_is_refused() {
    // The attack a checksum beside the data does not see: a block replaced
    // by an older version of itself, which is as well formed as the new.
    let (ram, mut fs) = format(300);
    let file = fs.create(ROOT, "balance", Kind::File, 1).unwrap();
    fs.write(file, 0, &[1; BLOCK], 1).unwrap();
    fs.checkpoint_now().unwrap();
    let old = ram.image();
    // Rewritten until the search for a free block has come round, so the
    // file's block lies where an older one of it did.
    let mut rounds = 0u32;
    let moved = loop {
        rounds += 1;
        fs.write(file, 0, &[(rounds % 200) as u8 + 2; BLOCK], 2).unwrap();
        fs.checkpoint_now().unwrap();
        let new = ram.image();
        let again: Vec<usize> = (2..new.len()).filter(|b| old[*b] != new[*b] && old[*b].iter().any(|x| *x != 0)).collect();
        if !again.is_empty() && rounds > 300 {
            break again;
        }
        assert!(rounds < 5000);
    };
    let new = ram.image();
    let mut refused = 0;
    for block in moved {
        let mut replayed = new.clone();
        replayed[block] = old[block].clone();
        match read_all(replayed) {
            Ok(found) => assert_eq!(found.get("/balance"), Some(&Some(vec![(rounds % 200) as u8 + 2; BLOCK])), "block {block}"),
            Err(Error::Corrupt) => refused += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(refused > 0);
}

#[test]
fn only_the_key_opens_a_volume() {
    let ram = Ram::new(200);
    crate::crypt::nonces::reset();
    let kek = [0x11; 32];
    let mut fs = Fs::format(ram.clone(), [2; 16], [0x77; 32], Access::Kek(&kek, [1; 12]), small()).unwrap();
    let file = fs.create(ROOT, "secret", Kind::File, 1).unwrap();
    let text = b"the plans, in a file whose name is also nobody's business";
    fs.write(file, 0, text, 1).unwrap();
    fs.sync().unwrap();
    let open = |access: Access| Fs::mount(Ram::of(ram.image()), access, small());
    assert!(matches!(open(Access::Clear), Err(Error::Locked)));
    assert!(matches!(open(Access::Kek(&[0x12; 32], [0; 12])), Err(Error::Locked)));
    let mut back = [0u8; 100];
    assert_eq!(open(Access::Kek(&kek, [0; 12])).unwrap().read(file, 0, &mut back), Ok(text.len()));
    // Nothing of the file or its name is on the device in the clear.
    let hay: Vec<u8> = ram.image().iter().flat_map(|b| b.iter().copied()).collect();
    for needle in [&text[..], b"secret", &[0x77; 32]] {
        assert!(!hay.windows(needle.len()).any(|w| w == needle));
    }
    // A second key (a recovery key beside the TPM's), then the first one
    // revoked: it opens nothing any more, not even the superblock before.
    let recovery = [0x33; 32];
    fs.set_slot(1, Some(Access::Kek(&recovery, [2; 12]))).unwrap();
    assert!(open(Access::Kek(&kek, [0; 12])).is_ok());
    assert!(open(Access::Kek(&recovery, [0; 12])).is_ok());
    fs.set_slot(0, None).unwrap();
    assert!(matches!(open(Access::Kek(&kek, [0; 12])), Err(Error::Locked)));
    assert_eq!(open(Access::Kek(&recovery, [0; 12])).unwrap().read(file, 0, &mut back), Ok(text.len()));
    assert_eq!(&back[..text.len()], text);
    // The last slot cannot be emptied: nobody could open the volume.
    assert_eq!(fs.set_slot(1, None), Err(Error::Invalid));
}

#[test]
fn a_full_volume_says_so_and_keeps_working() {
    let (ram, mut fs) = format(1024);
    let mut files = Vec::new();
    let mut written = 0u64;
    // Fill it: files, and blocks in them, until there is no room.
    'fill: for n in 0..10_000 {
        let id = match fs.create(ROOT, &format!("f{n}"), Kind::File, 1) {
            Ok(id) => id,
            Err(Error::NoSpace) => break,
            Err(e) => panic!("{e:?}"),
        };
        files.push((n, id, 0u64));
        for block in 0..12 {
            match fs.write(id, block * BLOCK as u64, &[n as u8; BLOCK], 1) {
                Ok(()) => {
                    written += 1;
                    files.last_mut().unwrap().2 = block + 1;
                }
                Err(Error::NoSpace) => break 'fill,
                Err(e) => panic!("{e:?}"),
            }
        }
        if n % 3 == 0 {
            fs.sync().unwrap();
        }
    }
    assert!(written > 900, "only {written} of 1020 blocks could be filled");
    // Whatever still fits, until nothing does.
    let mut more = 0;
    while fs.create(ROOT, &format!("d{more}"), Kind::Directory, 2) != Err(Error::NoSpace) {
        more += 1;
        assert!(more < 10_000);
    }
    assert_eq!(fs.write(files[0].1, 0, &[0; BLOCK], 2), Err(Error::NoSpace));
    fs.sync().unwrap();
    fs.audit(true).unwrap();
    // Everything that was accepted is there, after a mount too.
    let mut seen = mount(&Ram::of(ram.image())).unwrap();
    for (n, id, blocks) in &files {
        let mut back = vec![0u8; 13 * BLOCK];
        assert_eq!(seen.read(*id, 0, &mut back), Ok(*blocks as usize * BLOCK));
        assert!(back[..*blocks as usize * BLOCK].iter().all(|b| *b == *n as u8));
    }
    seen.audit(true).unwrap();
    // A full volume can still be emptied, and what is freed can be used.
    for d in 0..more {
        fs.unlink(ROOT, &format!("d{d}"), 3).unwrap();
    }
    for (n, _, _) in &files {
        fs.unlink(ROOT, &format!("f{n}"), 3).unwrap();
    }
    fs.sync().unwrap();
    let big = fs.create(ROOT, "big", Kind::File, 4).unwrap();
    for block in 0..written - 8 {
        fs.write(big, block * BLOCK as u64, &[9; BLOCK], 4).unwrap();
    }
    fs.sync().unwrap();
    let audit = fs.audit(true).unwrap();
    assert_eq!((audit.files, audit.data_blocks), (1, written - 8));
    // Filling and emptying leaks nothing: all but the tree is free again.
    fs.unlink(ROOT, "big", 5).unwrap();
    fs.checkpoint_now().unwrap();
    let usage = fs.usage();
    assert_eq!(usage.total_blocks - usage.free_blocks, 4 + 1, "superblocks, bitmap, and a root");
}

#[test]
fn large_directories_and_files() {
    let (ram, mut fs) = Ram::new(20_000).pipe(|ram| {
        crate::crypt::nonces::reset();
        let fs = Fs::format(ram.clone(), [3; 16], KEY, Access::Clear, Config::default()).unwrap();
        (ram, fs)
    });
    let dir = fs.create(ROOT, "many", Kind::Directory, 1).unwrap();
    let count = 6000u64;
    for n in 0..count {
        fs.create(dir, &format!("entry-{n:05}"), if n % 10 == 0 { Kind::Directory } else { Kind::File }, n).unwrap();
    }
    fs.sync().unwrap();
    assert_eq!(fs.stat(dir).unwrap().size, count);
    let mut seen = alloc::collections::BTreeSet::new();
    let mut cursor = 0;
    let mut pages = 0;
    loop {
        let (entries, next) = fs.list(dir, cursor, 3000).unwrap();
        assert!(entries.iter().map(|e| e.name.len() + 10).sum::<usize>() <= 3000 + 1024);
        pages += 1;
        for e in entries {
            assert!(seen.insert(e.name));
        }
        if next == 0 {
            break;
        }
        cursor = next;
    }
    assert_eq!(seen.len() as u64, count);
    assert!(pages > 20);
    // A file of 40 MB with a hole, read back whole.
    let file = fs.create(ROOT, "big", Kind::File, 1).unwrap();
    let chunk: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
    for mb in (0..40u64).filter(|mb| *mb != 17) {
        fs.write(file, mb << 20, &chunk, 2).unwrap();
    }
    fs.sync().unwrap();
    let mut fs = mount(&Ram::of(ram.image())).unwrap();
    let mut back = vec![0u8; 1 << 20];
    for mb in 0..40u64 {
        assert_eq!(fs.read(file, mb << 20, &mut back), Ok(1 << 20));
        assert!(if mb == 17 { back.iter().all(|b| *b == 0) } else { back == chunk }, "megabyte {mb}");
    }
    let audit = fs.audit(false).unwrap();
    assert_eq!(audit.data_blocks, 39 * 256);
    assert!(audit.tree_blocks > 200, "a tree of several levels");
    // Removing every other entry, then all: the tree gives its blocks back.
    for n in (0..count).step_by(2) {
        fs.unlink(dir, &format!("entry-{n:05}"), 3).unwrap();
    }
    fs.sync().unwrap();
    fs.audit(false).unwrap();
    for n in (1..count).step_by(2) {
        fs.unlink(dir, &format!("entry-{n:05}"), 3).unwrap();
    }
    fs.unlink(ROOT, "many", 3).unwrap();
    fs.unlink(ROOT, "big", 3).unwrap();
    fs.checkpoint_now().unwrap();
    let audit = fs.audit(true).unwrap();
    assert_eq!((audit.files, audit.directories, audit.data_blocks, audit.tree_blocks), (0, 1, 0, 1));
}

trait Pipe: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}

impl<T> Pipe for T {}

#[test]
fn a_device_that_fails_loses_nothing_committed() {
    // Fail the device at every point of a run; the volume stops writing
    // (every later change is refused) and the device mounts as a commit.
    let (probe, _, model) = populated(300);
    let events = probe.events();
    drop(model);
    for fail_at in (0..events).step_by(3) {
        let (ram, mut fs) = format(300);
        ram.0.borrow_mut().fail_at = Some(fail_at);
        let mut rng = Rng(0xC0FFEE);
        let mut model = Model::new();
        let mut commits = vec![(0, Model::new())];
        let failed = churn(&mut fs, &ram, &mut rng, &mut model, 300, &mut commits);
        if !failed {
            continue;
        }
        assert_eq!(fs.create(ROOT, "after-failure", Kind::File, 1), Err(Error::Io));
        assert_eq!(fs.sync(), Err(Error::Io));
        let found = read_all(ram.image()).unwrap_or_else(|e| panic!("failing at {fail_at}: {e:?}"));
        let last = commits.len() - 1;
        assert!(found == commits[last].1 || found == model || commits.iter().any(|(_, m)| *m == found), "failing at {fail_at}");
    }
}

/// Not a test: what the engine costs on this machine, device excluded.
/// `cargo test -p silica-fs --release -- --ignored --nocapture cost`
#[test]
#[ignore]
fn cost() {
    use std::time::Instant;
    crate::crypt::nonces::reset();
    crate::crypt::nonces::off();
    let ram = Ram::new(200_000);
    let mut fs = Fs::format(ram.clone(), [3; 16], KEY, Access::Clear, Config::default()).unwrap();
    let per = |what: &str, n: u64, t: Instant| std::eprintln!("{what:28} {:>9.0} ns each", t.elapsed().as_nanos() as f64 / n as f64);
    let file = fs.create(ROOT, "f", Kind::File, 1).unwrap();
    fs.write(file, 0, &[1; BLOCK], 1).unwrap();
    fs.sync().unwrap();
    let t = Instant::now();
    for i in 0..20_000u64 {
        fs.write(file, 0, &[i as u8; BLOCK], 2).unwrap();
        fs.sync().unwrap();
    }
    per("overwrite 4K + sync", 20_000, t);
    let t = Instant::now();
    for i in 0..20_000u64 {
        fs.write(file, (i + 1) * BLOCK as u64, &[i as u8; BLOCK], 2).unwrap();
        fs.sync().unwrap();
    }
    per("append 4K + sync", 20_000, t);
    let chunk = vec![7u8; 1 << 20];
    let big = fs.create(ROOT, "big", Kind::File, 1).unwrap();
    let t = Instant::now();
    for mb in 0..256u64 {
        fs.write(big, mb << 20, &chunk, 2).unwrap();
    }
    fs.sync().unwrap();
    per("write 4K block (256 MB)", 256 * 256, t);
    let mut fs = Fs::mount(ram.clone(), Access::Clear, Config::default()).unwrap();
    let mut back = vec![0u8; 1 << 20];
    let t = Instant::now();
    for mb in 0..256u64 {
        fs.read(big, mb << 20, &mut back).unwrap();
    }
    per("read 4K block (cold)", 256 * 256, t);
    let t = Instant::now();
    for i in 0..200_000u64 {
        fs.read(big, (i % 4000) * BLOCK as u64, &mut back[..BLOCK]).unwrap();
    }
    per("read 4K block (cached)", 200_000, t);
    let dir = fs.create(ROOT, "d", Kind::Directory, 1).unwrap();
    let names: Vec<String> = (0..50_000).map(|n| format!("file-{n}")).collect();
    let t = Instant::now();
    for name in &names {
        fs.create(dir, name, Kind::File, 3).unwrap();
    }
    per("create", 50_000, t);
    let t = Instant::now();
    for name in &names {
        fs.lookup(dir, name).unwrap();
    }
    per("lookup", 50_000, t);
    let t = Instant::now();
    fs.sync().unwrap();
    per("sync of 50000 creates", 1, t);
    let t = Instant::now();
    for name in &names {
        fs.unlink(dir, name, 3).unwrap();
    }
    per("unlink", 50_000, t);
    fs.sync().unwrap();
}

/// What the fuzz targets do with an input, here so that what a fuzzer
/// found stays found: every input of the committed corpus runs as a test,
/// sealed (the fuzzer runs them unsealed).
#[allow(dead_code)]
#[path = "../fuzz/fuzz_targets/common.rs"]
mod fuzzed;

#[test]
fn the_fuzz_corpus_still_passes() {
    for (dir, run) in [("fs_ops", fuzzed::run_ops as fn(&[u8])), ("fs_image", fuzzed::run_image)] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus").join(dir);
        let mut inputs: Vec<_> = std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()).collect();
        inputs.sort();
        for input in inputs {
            crate::crypt::nonces::reset();
            let data = std::fs::read(&input).unwrap();
            let caught = std::panic::catch_unwind(|| run(&data));
            assert!(caught.is_ok(), "{}", input.display());
        }
    }
}

/// A volume of version 2 (whose names are placed by BLAKE2s) mounts, finds
/// every name it has, takes new ones and stays version 2; a new volume is
/// version 3.
#[test]
fn a_version_2_volume_is_mounted_as_it_is() {
    let version = |ram: &Ram| -> Vec<u32> { ram.image()[..2].iter().map(|b| u32::from_le_bytes([b[8], b[9], b[10], b[11]])).collect() };
    let (ram, mut fs) = format(512);
    assert_eq!(version(&ram), [crate::sb::VERSION; 2]);
    // As the engine before version 3 wrote it: names placed by BLAKE2s,
    // and both superblocks saying 2.
    fs.write_as_version(2);
    let names: Vec<String> = (0..200).map(|i| format!("f{i}")).collect();
    let dir = fs.create(ROOT, "d", Kind::Directory, 1).unwrap();
    for name in &names {
        fs.create(dir, name, Kind::File, 2).unwrap();
    }
    fs.checkpoint_now().unwrap();
    fs.create(dir, "last", Kind::File, 2).unwrap();
    fs.sync().unwrap();
    assert_eq!(version(&ram), [2, 2]);
    let key = fs.names_key();
    assert_ne!(crate::name_hash(&key, 2, dir, b"f0"), crate::name_hash(&key, 3, dir, b"f0"));
    drop(fs);
    for round in 0..2 {
        let mut fs = mount(&ram).unwrap();
        for name in &names[round..] {
            assert!(fs.lookup(dir, name).is_ok(), "{name} in round {round}");
        }
        fs.audit(true).unwrap();
        fs.create(dir, &format!("new{round}"), Kind::File, 3).unwrap();
        fs.unlink(dir, &names[round], 3).unwrap();
        fs.checkpoint_now().unwrap();
        fs.audit(true).unwrap();
    }
    assert_eq!(version(&ram), [2, 2]);
    let mut fs = mount(&ram).unwrap();
    assert!(fs.lookup(dir, "new0").is_ok() && fs.lookup(dir, "new1").is_ok());
    assert_eq!(fs.lookup(dir, &names[0]), Err(Error::NotFound));
}

#[test]
fn extent_runs_coalesce_split_and_truncate() {
    let (ram, mut fs) = format(2048);
    let f = fs.create(ROOT, "big", Kind::File, 1).unwrap();
    // Write 100 contiguous blocks (400 KiB) in one transaction -> coalesced into 2 runs (60 + 40).
    let mut expected = vec![0u8; 100 * BLOCK];
    for b in 0..100usize {
        expected[b * BLOCK..(b + 1) * BLOCK].fill((b as u8).wrapping_mul(7).wrapping_add(1));
    }
    fs.write(f, 0, &expected, 2).unwrap();
    fs.checkpoint_now().unwrap();
    let a = fs.audit(true).unwrap();
    assert_eq!(a.data_blocks, 100);
    // 100 blocks as single-block items required 2+ leaves; coalesced into 2 runs fits in 1 leaf.
    assert_eq!(a.tree_blocks, 1, "100 contiguous blocks should fit in one leaf via extent runs");

    // Overwrite 1 block in the middle of the first 60-block run (splits into [0..10), [10..11), [11..60)).
    let mid = [0xEEu8; BLOCK];
    expected[10 * BLOCK..11 * BLOCK].copy_from_slice(&mid);
    fs.write(f, (10 * BLOCK) as u64, &mid, 3).unwrap();
    fs.sync().unwrap();
    fs.audit(true).unwrap();

    // Multi-block overwrite spanning across the split boundary (blocks 8..15).
    let span = vec![0x5Au8; 7 * BLOCK];
    expected[8 * BLOCK..15 * BLOCK].copy_from_slice(&span);
    fs.write(f, (8 * BLOCK) as u64, &span, 4).unwrap();
    fs.sync().unwrap();
    fs.audit(true).unwrap();

    // Remount from disk (replaying log) and verify every byte.
    drop(fs);
    let mut fs = mount(&ram).unwrap();
    fs.audit(true).unwrap();
    let mut got = vec![0u8; expected.len()];
    assert_eq!(fs.read(f, 0, &mut got).unwrap(), expected.len());
    assert_eq!(got, expected);

    // Truncate in the middle of the second run (to 25 blocks + 123 bytes).
    let new_len = 25 * BLOCK + 123;
    fs.truncate(f, new_len as u64, 5).unwrap();
    fs.sync().unwrap();
    fs.audit(true).unwrap();
    drop(fs);

    let mut fs = mount(&ram).unwrap();
    fs.audit(true).unwrap();
    let mut got2 = vec![0u8; new_len];
    assert_eq!(fs.read(f, 0, &mut got2).unwrap(), new_len);
    assert_eq!(got2, expected[..new_len]);

    // Grow back by 1 block and confirm tail of block 25 was zeroed.
    fs.truncate(f, (26 * BLOCK) as u64, 6).unwrap();
    let mut tail = vec![0xFFu8; BLOCK - 123];
    assert_eq!(fs.read(f, new_len as u64, &mut tail).unwrap(), BLOCK - 123);
    assert!(tail.iter().all(|&b| b == 0));
    fs.sync().unwrap();
    fs.audit(true).unwrap();
}

/// Deterministic Simulation Test (DST): 32 reproducible 64-bit seeds driving
/// randomized create/write/truncate/rename/unlink/sync/crash-cut/remount
/// sequences against an in-memory reference model oracle.
#[test]
fn dst_seeded_random_ops_and_crash_cuts() {
    use std::collections::BTreeMap;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
    for seed in 0x511C_A200u64..0x511C_A220u64 {
        let mut rng = Rng(seed);
        let (ram, mut fs) = format(512);
        let mut committed: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut live: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for step in 0..80u64 {
            let name = names[rng.below(names.len() as u64) as usize];
            match rng.below(6) {
                0 => {
                    // Create or write to file.
                    let id = match fs.lookup(ROOT, name) {
                        Ok((id, Kind::File)) => id,
                        Err(Error::NotFound) => {
                            let id = fs.create(ROOT, name, Kind::File, step).unwrap();
                            live.insert(name.into(), Vec::new());
                            id
                        }
                        _ => continue,
                    };
                    let off = rng.below(3 * BLOCK as u64);
                    let len = (rng.below(2 * BLOCK as u64) + 1) as usize;
                    let fill = (rng.next() as u8) | 1;
                    let data = vec![fill; len];
                    if fs.write(id, off, &data, step).is_ok() {
                        let entry = live.entry(name.into()).or_default();
                        let end = off as usize + len;
                        if entry.len() < end {
                            entry.resize(end, 0);
                        }
                        entry[off as usize..end].copy_from_slice(&data);
                    }
                }
                1 => {
                    // Truncate existing file.
                    if let Ok((id, Kind::File)) = fs.lookup(ROOT, name) {
                        let new_len = rng.below(2 * BLOCK as u64);
                        if fs.truncate(id, new_len, step).is_ok() {
                            live.entry(name.into()).or_default().resize(new_len as usize, 0);
                        }
                    }
                }
                2 => {
                    // Rename file.
                    let dst = names[rng.below(names.len() as u64) as usize];
                    if name != dst
                        && fs.rename(ROOT, name, ROOT, dst, step).is_ok()
                        && let Some(v) = live.remove(name)
                    {
                        live.insert(dst.into(), v);
                    }
                }
                3 => {
                    // Unlink file.
                    if fs.unlink(ROOT, name, step).is_ok() {
                        live.remove(name);
                    }
                }
                4 => {
                    // Sync: live state becomes durable.
                    fs.sync().unwrap();
                    committed = live.clone();
                }
                _ => {
                    // Simulated abrupt power-cut: drop uncommitted state, remount, verify oracle!
                    drop(fs);
                    fs = mount(&ram).unwrap();
                    fs.audit(true).unwrap();
                    live = committed.clone();
                    for (k, expected) in &committed {
                        let (id, kind) = fs.lookup(ROOT, k).unwrap_or_else(|e| panic!("seed {seed:#x}: missing {k}: {e:?}"));
                        assert_eq!(kind, Kind::File);
                        let mut got = vec![0u8; expected.len()];
                        assert_eq!(fs.read(id, 0, &mut got).unwrap(), expected.len());
                        assert_eq!(&got, expected, "seed {seed:#x}: data mismatch on {k}");
                    }
                }
            }
        }
        fs.sync().unwrap();
        fs.audit(true).unwrap();
    }
}

#[test]
fn trim_clean_sheds_clean_pages_and_preserves_dirty_data() {
    let (_ram, mut fs) = format(512);
    let committed_id = fs.create(ROOT, "committed", Kind::File, 1).unwrap();
    let committed_data = vec![0xA5u8; BLOCK * 8];
    fs.write(committed_id, 0, &committed_data, 2).unwrap();
    fs.sync().unwrap();

    // Populate clean page cache by reading back.
    let mut readback = vec![0u8; committed_data.len()];
    assert_eq!(fs.read(committed_id, 0, &mut readback).unwrap(), committed_data.len());
    assert_eq!(readback, committed_data);

    // Also create uncommitted dirty pages.
    let dirty_id = fs.create(ROOT, "dirty", Kind::File, 3).unwrap();
    let dirty_data = vec![0x5Au8; BLOCK * 3];
    fs.write(dirty_id, 0, &dirty_data, 4).unwrap();

    let (clean_before, dirty_before, _nodes_before) = fs.cached_counts();
    assert!(clean_before >= 8, "expected >=8 clean cached pages, got {clean_before}");
    assert_eq!(dirty_before, 3);

    // Simulate Pressure::Critical: shed all clean blocks while preserving dirty ones.
    fs.trim_clean(0);
    let (clean_after, dirty_after, nodes_after) = fs.cached_counts();
    assert_eq!(clean_after, 0, "trim_clean(0) must evict all clean cached pages");
    assert_eq!(dirty_after, 3, "trim_clean(0) must never drop dirty pages");
    assert_eq!(nodes_after, 0, "trim_clean(0) must evict all clean cached tree nodes");

    // Both committed and dirty files read back identically.
    readback.fill(0);
    assert_eq!(fs.read(committed_id, 0, &mut readback).unwrap(), committed_data.len());
    assert_eq!(readback, committed_data);
    let mut dirty_back = vec![0u8; dirty_data.len()];
    assert_eq!(fs.read(dirty_id, 0, &mut dirty_back).unwrap(), dirty_data.len());
    assert_eq!(dirty_back, dirty_data);
    fs.sync().unwrap();
    fs.audit(true).unwrap();
}

/// Files of 1000 blocks: read from one end to the other, in one call or in
/// small ones, they take few trips to the device; read here and there, no
/// block nobody asked for. One bad block fails who reads it and nobody else.
#[test]
fn what_is_read_through_is_as_read_and_not_kept() {
    let cfg = Config { nodes: 256, pages: 64, dirty_pages: 32, dirty_nodes: 256 };
    let (ram, mut fs) = format(8192);
    let f = fs.create(ROOT, "f", Kind::File, 1).unwrap();
    let data: Vec<u8> = (0..500 * BLOCK + 77).map(|i| (i / 5 + i / BLOCK) as u8).collect();
    // A hole of ten blocks at 200, and one block at 300 changed in memory.
    let mut want = data.clone();
    want[200 * BLOCK..210 * BLOCK].fill(0);
    fs.write(f, 0, &data[..200 * BLOCK], 1).unwrap();
    fs.write(f, 210 * BLOCK as u64, &data[210 * BLOCK..], 1).unwrap();
    fs.sync().unwrap();
    let mut fs = Fs::mount(ram.clone(), Access::Clear, cfg).unwrap();
    want[300 * BLOCK + 9..][..100].fill(7);
    fs.write(f, (300 * BLOCK + 9) as u64, &[7; 100], 2).unwrap();
    let kept = fs.cached_counts();
    for (at, len) in
        [(0, want.len()), (0, 1), (4095, 2), (199 * BLOCK + 5, 20 * BLOCK), (300 * BLOCK, BLOCK), (500 * BLOCK, 5000), (want.len(), 9)]
    {
        let mut out = vec![0xEE; len];
        let mut next = 0;
        let n = fs
            .read_through(f, at as u64, len, |to, piece| {
                assert_eq!(to, next, "in order");
                out[to..to + piece.len()].copy_from_slice(piece);
                next += piece.len();
            })
            .unwrap();
        assert_eq!(n, len.min(want.len() - at));
        assert!(out[..n] == want[at..at + n], "{len} at {at}");
    }
    assert_eq!((fs.cached_counts().0, fs.cached_counts().1), (kept.0, kept.1));
}

#[test]
fn a_file_is_read_in_runs() {
    const BLOCKS: usize = 1000;
    let cfg = Config { nodes: 256, pages: 512, dirty_pages: 128, dirty_nodes: 256 };
    let (ram, mut fs) = format(8192);
    let data: Vec<u8> = (0..BLOCKS * BLOCK).map(|i| (i / 7 + i / BLOCK) as u8).collect();
    let f = fs.create(ROOT, "f", Kind::File, 1).unwrap();
    fs.write(f, 0, &data, 1).unwrap();
    // Every tenth again, so that the file lies in many pieces.
    let g = fs.create(ROOT, "g", Kind::File, 1).unwrap();
    fs.write(g, 0, &data, 1).unwrap();
    fs.sync().unwrap();
    for i in (0..BLOCKS).step_by(10) {
        fs.write(g, (i * BLOCK) as u64, &data[i * BLOCK..][..BLOCK], 2).unwrap();
    }
    fs.sync().unwrap();
    drop(fs);
    let read = |id: u64, order: &mut dyn Iterator<Item = (usize, usize)>| {
        let mut fs = Fs::mount(ram.clone(), Access::Clear, cfg).unwrap();
        // The tree's own nodes are read by then.
        let mut last = [0];
        fs.read(id, (BLOCKS * BLOCK - 1) as u64, &mut last).unwrap();
        let before = {
            let s = ram.0.borrow();
            (s.reads, s.trips)
        };
        for (at, len) in order {
            let mut out = vec![0; len];
            assert_eq!(fs.read(id, at as u64, &mut out).unwrap(), len);
            assert!(out == data[at..at + len], "{len} bytes at {at}");
        }
        let s = ram.0.borrow();
        (s.reads - before.0, s.trips - before.1)
    };
    for id in [f, g] {
        let whole = read(id, &mut core::iter::once((0, data.len())));
        assert!(whole.0 <= BLOCKS as u64 + 40 && whole.1 <= 40, "whole: {whole:?}");
        for size in [100, 4096, 10_000] {
            let small = read(id, &mut (0..data.len()).step_by(size).map(|at| (at, size.min(data.len() - at))));
            assert!(small.0 <= BLOCKS as u64 + 40 && small.1 <= 48, "{size} at a time: {small:?}");
        }
        // Backwards, two apart: nothing asked for beyond each.
        let apart = read(id, &mut (0..BLOCKS / 3).rev().map(|i| (3 * i * BLOCK, BLOCK)));
        assert!(apart.0 <= BLOCKS as u64 / 3 + 40, "here and there: {apart:?}");
    }

    // One block of `f` damaged on the device: found by what it holds.
    let mut fs = Fs::mount(ram.clone(), Access::Clear, cfg).unwrap();
    let count = |ram: &Ram| ram.0.borrow().reads;
    let from = count(&ram);
    let mut one = [0; BLOCK];
    fs.read(f, 500 * BLOCK as u64, &mut one).unwrap();
    assert!(count(&ram) > from);
    let lies = (0..8192).find(|b| {
        let good = ram.0.borrow().now[*b].clone();
        let mut bad = *good;
        bad[17] ^= 1;
        ram.0.borrow_mut().now[*b] = Rc::new(bad);
        let mut fs = Fs::mount(ram.clone(), Access::Clear, cfg);
        let alone = fs.as_mut().is_ok_and(|fs| {
            fs.read(f, 499 * BLOCK as u64, &mut one).is_ok()
                && fs.read(f, 0, &mut one).is_ok()
                && fs.read(f, 500 * BLOCK as u64, &mut one) == Err(Error::Corrupt)
        });
        if !alone {
            ram.0.borrow_mut().now[*b] = good;
        }
        alone
    });
    assert!(lies.is_some(), "no block is block 500's alone");
    let mut fs = Fs::mount(ram.clone(), Access::Clear, cfg).unwrap();
    let mut out = vec![0; data.len()];
    assert_eq!(fs.read(f, 0, &mut out), Err(Error::Corrupt));
    for i in (0..BLOCKS).filter(|i| *i != 500) {
        assert_eq!(fs.read(f, (i * BLOCK) as u64, &mut one), Ok(BLOCK), "block {i}");
        assert!(one == data[i * BLOCK..][..BLOCK]);
    }
}
