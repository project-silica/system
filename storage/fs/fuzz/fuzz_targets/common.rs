//! What the two targets share: a device in memory that can lose power, and
//! an interpreter that turns the fuzzer's bytes into operations.

// The engine's own tests build this file inside a `no_std` crate.
#[allow(unused_imports)]
use std::{boxed::Box, format, string::String, vec, vec::Vec};

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use silica_fs::{Access, BLOCK, Config, Disk, Error, Fs, Kind, ROOT};

#[derive(Default)]
pub struct Shared {
    pub now: Vec<Box<[u8; BLOCK]>>,
    /// Writes since the last flush: the block, and what it held before.
    pub pending: Vec<(u64, Box<[u8; BLOCK]>)>,
}

#[derive(Clone)]
pub struct Ram(pub Rc<RefCell<Shared>>);

impl Ram {
    pub fn new(blocks: usize) -> Ram {
        Ram(Rc::new(RefCell::new(Shared { now: (0..blocks).map(|_| Box::new([0u8; BLOCK])).collect(), pending: Vec::new() })))
    }

    /// Power is cut: of the writes since the last flush, those `keep` says
    /// stay (by number), the others never happened.
    pub fn cut(&self, keep: u64) {
        let mut s = self.0.borrow_mut();
        let pending = core::mem::take(&mut s.pending);
        for (n, (block, old)) in pending.into_iter().enumerate().rev() {
            if keep >> (n % 64) & 1 == 0 {
                s.now[block as usize] = old;
            }
        }
    }
}

impl Disk for Ram {
    fn blocks(&self) -> u64 {
        self.0.borrow().now.len() as u64
    }

    fn read(&mut self, block: u64, out: &mut [u8; BLOCK]) -> Result<(), Error> {
        *out = **self.0.borrow().now.get(block as usize).ok_or(Error::Io)?;
        Ok(())
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<(), Error> {
        let mut s = self.0.borrow_mut();
        let slot = s.now.get_mut(block as usize).ok_or(Error::Io)?;
        let old = core::mem::replace(slot, Box::new(*data));
        s.pending.push((block, old));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.0.borrow_mut().pending.clear();
        Ok(())
    }
}

pub fn config() -> Config {
    Config { nodes: 48, pages: 24, dirty_pages: 6, dirty_nodes: 24 }
}

pub fn mount(ram: &Ram) -> Result<Fs<Ram>, Error> {
    Fs::mount(ram.clone(), Access::Clear, config())
}

/// Everything in the volume, by path.
pub type Contents = BTreeMap<String, Option<Vec<u8>>>;

/// Walk the volume. On a volume made by this code, every step must work;
/// on one the fuzzer made, any may fail (and none may loop: `budget`).
pub fn contents(fs: &mut Fs<Ram>, budget: &mut u32) -> Result<Contents, Error> {
    fn walk(fs: &mut Fs<Ram>, dir: u64, path: &str, out: &mut Contents, budget: &mut u32, depth: u32) -> Result<(), Error> {
        let mut cursor = 0;
        loop {
            let (entries, next) = fs.list(dir, cursor, 700)?;
            for e in entries {
                *budget = budget.checked_sub(1).ok_or(Error::Corrupt)?;
                let full = format!("{path}/{}", e.name);
                match e.kind {
                    Kind::Directory => {
                        out.insert(full.clone(), None);
                        if depth < 24 {
                            walk(fs, e.id, &full, out, budget, depth + 1)?;
                        }
                    }
                    Kind::File => {
                        let mut data = vec![0u8; (e.size as usize).min(1 << 20)];
                        let n = fs.read(e.id, 0, &mut data)?;
                        data.truncate(n);
                        out.insert(full, Some(data));
                    }
                }
            }
            if next <= cursor {
                return Ok(());
            }
            cursor = next;
        }
    }
    let mut out = Contents::new();
    walk(fs, ROOT, "", &mut out, budget, 0)?;
    Ok(out)
}

pub struct Input<'a>(pub &'a [u8]);

impl Input<'_> {
    pub fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    pub fn word(&mut self) -> Option<u16> {
        Some(u16::from(self.byte()?) | u16::from(self.byte()?) << 8)
    }
}

const NAMES: [&str; 8] = ["a", "b", "c", "dir", "x.txt", "a-longer-name-that-takes-room-in-a-leaf-and-in-the-log", "ü", "z"];

/// What one step did, for the caller that keeps a model.
pub enum Step {
    Changed,
    Synced,
    /// The input asked for a cut of power, keeping these writes.
    Cut(u64),
    End,
}

/// Objects the interpreter has seen: it names them by number, as programs
/// that hold capabilities do, including ones long gone.
pub struct Known {
    pub dirs: Vec<u64>,
    pub files: Vec<u64>,
}

impl Known {
    pub fn new() -> Known {
        Known { dirs: vec![ROOT], files: Vec::new() }
    }
}

/// Run one operation from `input`. `strict`: the volume is one this code
/// made, so the only errors are the ones the operation's arguments earn.
pub fn step(fs: &mut Fs<Ram>, input: &mut Input, known: &mut Known, strict: bool) -> Step {
    let Some(op) = input.byte() else { return Step::End };
    let Some(arg) = input.byte() else { return Step::End };
    let dir = known.dirs[arg as usize % known.dirs.len()];
    let name = NAMES[(arg >> 4) as usize % NAMES.len()];
    let file = known.files.get(arg as usize % known.files.len().max(1)).copied().unwrap_or(ROOT);
    let earned = |e: Error| {
        matches!(
            e,
            Error::NotFound
                | Error::AlreadyExists
                | Error::NotADirectory
                | Error::NotAFile
                | Error::NotEmpty
                | Error::InvalidName
                | Error::NoSpace
                | Error::Invalid
        )
    };
    let r = match op % 10 {
        0 | 1 => {
            let kind = if op % 10 == 0 { Kind::File } else { Kind::Directory };
            fs.create(dir, name, kind, 1).map(|id| match kind {
                Kind::File => known.files.push(id),
                Kind::Directory => known.dirs.push(id),
            })
        }
        2 | 3 => {
            let Some(at) = input.word() else { return Step::End };
            let Some(len) = input.word() else { return Step::End };
            let offset = if op % 10 == 2 { u64::from(at) } else { u64::from(at) * 97 };
            let data = vec![(at ^ len) as u8 | 1; len as usize % 9000];
            fs.write(file, offset, &data, 2)
        }
        4 => {
            let Some(size) = input.word() else { return Step::End };
            fs.truncate(file, u64::from(size) * 3, 3)
        }
        5 => fs.unlink(dir, name, 4),
        6 => {
            let Some(to) = input.byte() else { return Step::End };
            let to_dir = known.dirs[to as usize % known.dirs.len()];
            fs.rename(dir, name, to_dir, NAMES[(to >> 4) as usize % NAMES.len()], 5)
        }
        7 => {
            let r = if arg & 1 == 0 { fs.sync() } else { fs.checkpoint_now() };
            if r.is_ok() {
                return Step::Synced;
            }
            r
        }
        8 => {
            let mut keep = 0u64;
            for _ in 0..8 {
                keep = keep << 8 | u64::from(input.byte().unwrap_or(0xff));
            }
            return Step::Cut(keep);
        }
        _ => {
            let mut buf = [0u8; 5000];
            let _ = fs.lookup(dir, name);
            let _ = fs.stat(file);
            fs.read(file, u64::from(arg) * 100, &mut buf).map(|_| ())
        }
    };
    if let Err(e) = r {
        assert!(!strict || earned(e), "operation {op} failed with {e:?} on a sound volume");
    }
    Step::Changed
}

/// The `fs_ops` target: see `fs_ops.rs`.
pub fn run_ops(data: &[u8]) {
    let mut input = Input(data);
    let blocks = 40 + usize::from(input.byte().unwrap_or(0));
    let ram = Ram::new(blocks);
    let mut fs = Fs::format(ram.clone(), [1; 16], [2; 32], Access::Clear, config()).expect("a device of 40 blocks holds a volume");
    let mut known = Known::new();
    let all = |fs: &mut Fs<Ram>| contents(fs, &mut u32::MAX.clone()).expect("a sound volume reads");
    // What the volume held at each moment since the last sync.
    let mut since_sync = vec![all(&mut fs)];
    loop {
        match step(&mut fs, &mut input, &mut known, true) {
            Step::End => break,
            Step::Changed => since_sync.push(all(&mut fs)),
            Step::Synced => {
                since_sync = vec![all(&mut fs)];
            }
            Step::Cut(keep) => {
                drop(fs);
                ram.cut(keep);
                fs = mount(&ram).expect("a volume mounts after a cut of power");
                fs.audit(true).expect("a volume passes its audit after a cut of power");
                let found = all(&mut fs);
                assert!(since_sync.contains(&found), "after a cut the volume holds what it never held since its last sync");
                since_sync = vec![found];
            }
        }
    }
    fs.audit(true).expect("a volume passes its audit");
    fs.sync().expect("a sound volume syncs");
    let last = all(&mut fs);
    drop(fs);
    let mut again = mount(&ram).expect("a synced volume mounts");
    assert_eq!(all(&mut again), last);
    again.audit(true).expect("a mounted volume passes its audit");
}

/// The `fs_image` target: see `fs_image.rs`.
pub fn run_image(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = silica_fs::valid_name(s);
    }
    let mut input = Input(data);
    let blocks = 40 + usize::from(input.byte().unwrap_or(0) % 64);
    let ram = Ram::new(blocks);
    let mut fs = Fs::format(ram.clone(), [1; 16], [2; 32], Access::Clear, config()).expect("a device of 40 blocks holds a volume");
    let mut known = Known::new();
    let build = usize::from(input.byte().unwrap_or(0) % 48);
    for _ in 0..build {
        if !matches!(step(&mut fs, &mut input, &mut known, true), Step::Changed | Step::Synced) {
            break;
        }
    }
    if fs.sync().is_err() {
        return;
    }
    drop(fs);
    // The damage: (block, offset in it, byte), as many as the input has.
    let damage = usize::from(input.byte().unwrap_or(0) % 32);
    for _ in 0..damage {
        let (Some(block), Some(at), Some(byte)) = (input.byte(), input.word(), input.byte()) else { break };
        ram.0.borrow_mut().now[usize::from(block) % blocks][usize::from(at) % BLOCK] = byte;
    }
    let Ok(mut fs) = mount(&ram) else { return };
    let _ = fs.usage();
    let _ = fs.stat(ROOT);
    let _ = fs.audit(true);
    let _ = contents(&mut fs, &mut 4096);
    for _ in 0..64 {
        if matches!(step(&mut fs, &mut input, &mut known, false), Step::End) {
            break;
        }
    }
    let _ = fs.sync();
    let _ = fs.audit(false);
    let _ = contents(&mut fs, &mut 4096);
}
