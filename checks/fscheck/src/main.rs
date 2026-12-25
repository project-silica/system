#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_protocols::system::manager as system;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Lent, Memory, Object};
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

struct Held<C> {
    client: C,
    cap: Cap,
    _own: Option<Handle>,
}

impl<C> Held<C> {
    fn cap(&self) -> Cap {
        self.cap
    }
}

impl<C> core::ops::Deref for Held<C> {
    type Target = C;
    fn deref(&self) -> &C {
        &self.client
    }
}

impl<C> core::ops::DerefMut for Held<C> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.client
    }
}

type Dir = Held<dir::Client<Channel, Handle>>;
type File = Held<file::Client<Channel, Handle>>;

fn dir_at(cap: Cap) -> Dir {
    Held { client: dir::Client::from(Channel::new(cap)), cap, _own: None }
}

const SECOND: u64 = 1_000_000_000;
const DATE: u64 = 1_234_567_890_123_456_789;
const READ: u32 = 1;
const WRITE: u32 = 2;
const ALL: u32 = 0x1f;
const FRAME_BITS: u8 = 21;
const FRAME: usize = 1 << FRAME_BITS;
const RECORD: usize = 4096;
const RECOVERY_NS: u64 = 250_000_000;

fn grant(n: u64) -> Cap {
    Cap(slots::FIRST_GRANT + n)
}

fn now() -> u64 {
    silica_rt::clock().now()
}

fn pass(name: &str) {
    println!("TEST fs.{name} PASS");
}

fn lend(cap: Cap, rights: Rights) -> Result<Handle, String> {
    let slot = free_slot().ok_or("no free slot")?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, 0) {
        release_slot(slot);
        return Err(format!("a capability cannot be copied: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

fn as_dir(h: Handle) -> Dir {
    Held { client: dir::Client::from(Channel::new(h.cap())), cap: h.cap(), _own: Some(h) }
}

fn as_file(h: Handle) -> File {
    Held { client: file::Client::from(Channel::new(h.cap())), cap: h.cap(), _own: Some(h) }
}

fn word(seed: u64, n: u64) -> u64 {
    (n ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(17) ^ seed
}

struct Mover {
    memory: Memory,
}

impl Mover {
    fn fill(&self, seed: u64, first_word: u64, bytes: usize) {
        let mut chunk = [0u8; 4096];
        for at in (0..bytes).step_by(4096) {
            for (i, w) in chunk.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                w.copy_from_slice(&word(seed, first_word + (at / 8 + i) as u64).to_le_bytes());
            }
            self.memory.shared().write_bytes(at, &chunk[..4096.min(bytes - at)]);
        }
    }

    fn matches(&self, seed: u64, first_word: u64, bytes: usize) -> bool {
        let mut chunk = [0u8; 4096];
        for at in (0..bytes).step_by(4096) {
            let n = 4096.min(bytes - at);
            self.memory.shared().read_bytes(at, &mut chunk[..n]);
            for (i, w) in chunk[..n].as_chunks::<8>().0.iter().enumerate() {
                if *w != word(seed, first_word + (at / 8 + i) as u64).to_le_bytes() {
                    return false;
                }
            }
        }
        true
    }

    fn write(&self, f: &mut File, seed: u64, offset: u64, bytes: usize) -> Result<(), CallError<FileError>> {
        let mut done = 0;
        while done < bytes {
            let n = FRAME.min(bytes - done);
            self.fill(seed, (offset + done as u64) / 8, n);
            let mut sent = 0;
            while sent < n {
                let frame = lend(self.memory.frame(), Rights::READ).map_err(|_| CallError::Error(FileError::NoRoom))?;
                let w = f.write_frame(offset + (done + sent) as u64, frame, sent as u32, (n - sent) as u32)?.written as usize;
                if w == 0 {
                    return Err(CallError::Error(FileError::Io));
                }
                sent += w;
            }
            done += n;
        }
        Ok(())
    }

    fn check(&self, f: &mut File, seed: u64, offset: u64, bytes: usize) -> Result<bool, String> {
        let mut done = 0;
        while done < bytes {
            let n = FRAME.min(bytes - done);
            let mut got = 0;
            while got < n {
                let frame = lend(self.memory.frame(), Rights(Rights::READ.0 | Rights::WRITE.0))?;
                let r = f
                    .read_frame(offset + (done + got) as u64, frame, got as u32, (n - got) as u32)
                    .map_err(|e| format!("read_frame at {}: {e:?}", offset + (done + got) as u64))?
                    .read as usize;
                if r == 0 {
                    return Ok(false);
                }
                got += r;
            }
            if !self.matches(seed, (offset + done as u64) / 8, n) {
                return Ok(false);
            }
            done += n;
        }
        Ok(true)
    }
}

struct Piece {
    from: u64,
    bits: u8,
    object: u64,
    frame: Handle,
}

impl Piece {
    fn at(f: &mut File, offset: u64) -> Result<Piece, String> {
        let r = f.map_ro(offset, u64::MAX).map_err(|e| format!("map_ro at {offset}: {e:?}"))?;
        let Ok(Some(s)) = sys::inspect_slot(slots::SPACE, r.frame.cap().0) else { return Err(String::from("map_ro gave nothing")) };
        if s.rights.0 & Rights::WRITE.0 != 0 {
            return Err(String::from("a file's frame is lent to be written"));
        }
        Ok(Piece { from: offset - u64::from(r.frame_offset), bits: s.bits, object: s.object, frame: r.frame })
    }

    fn there(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.frame.cap().0), Ok(Some(_)))
    }

    fn holds(&self, seed: u64, size: u64) -> Result<bool, String> {
        let lent = Lent::map(self.frame.cap(), self.bits, Rights::READ).map_err(|e| format!("mapping a file's frame: {e:?}"))?;
        let mut page = [0u8; 4096];
        for at in (0..1u64 << self.bits).step_by(4096) {
            lent.region().read_bytes(at as usize, &mut page);
            for (i, w) in page.as_chunks::<8>().0.iter().enumerate() {
                let n = self.from + at + 8 * i as u64;
                if u64::from_le_bytes(*w) != if n < size { word(seed, n / 8) } else { 0 } {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

fn names(d: &mut Dir) -> Result<Vec<String>, String> {
    let mut all = Vec::new();
    let mut cursor = 0;
    let mut pages = 0;
    loop {
        let page = d.entries(cursor).map_err(|e| format!("entries from {cursor:#x}: {e:?}"))?;
        all.extend(page.entries.iter().map(|e| String::from(e.name)));
        pages += 1;
        if page.next == 0 {
            return Ok(all);
        }
        if page.next == cursor || pages > 10_000 {
            return Err(String::from("a directory's listing does not end"));
        }
        cursor = page.next;
    }
}

fn denied<T, E: core::fmt::Debug>(what: &str, r: Result<T, CallError<E>>) -> Result<(), String> {
    match r {
        Err(CallError::Transport(TransportError::PermissionDenied)) => Ok(()),
        Err(e) => Err(format!("{what}: {e:?}, not refused as beyond the capability")),
        Ok(_) => Err(format!("{what}: done through a capability that does not allow it")),
    }
}

fn expect<T>(what: &str, r: Result<T, CallError<DirError>>, want: DirError) -> Result<(), String> {
    match r {
        Err(CallError::Error(e)) if e == want => Ok(()),
        Err(e) => Err(format!("{what}: {e:?}, not {want:?}")),
        Ok(_) => Err(format!("{what}: done, not {want:?}")),
    }
}

fn volume(root: &mut Dir) -> Result<(), String> {
    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    let deadline = now() + 30 * SECOND;
    loop {
        root.watch(lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("watching the root: {e:?}"))?;
        match root.stat() {
            Ok(_) => return Ok(()),
            Err(CallError::Error(DirError::NoVolume)) => {}
            Err(e) => return Err(format!("the root: {e:?}")),
        }
        if sys::recv(note.cap(), Wait::Until(deadline)).is_err() {
            return Err(String::from("no volume after 30 s"));
        }
    }
}

fn files(root: &mut Dir, mover: &Mover) -> Result<(), String> {
    let mut t = as_dir(root.create_dir("t").map_err(|e| format!("create_dir: {e:?}"))?.dir);
    let mut f = as_file(t.create_file("small").map_err(|e| format!("create_file: {e:?}"))?.file);
    let text = b"what was written is what is read";
    f.write(5, text).map_err(|e| format!("write: {e:?}"))?;
    let r = f.read(0, 100).map_err(|e| format!("read: {e:?}"))?;
    if r.data.len() != 5 + text.len() || r.data[..5] != [0; 5] || &r.data[5..] != text {
        return Err(String::from("a small file read back is not what was written after a hole of zeros"));
    }
    let s = f.stat().map_err(|e| format!("stat: {e:?}"))?.stat;
    if s.size != 5 + text.len() as u64 {
        return Err(format!("a file of {} bytes says it has {}", 5 + text.len(), s.size));
    }
    f.set_modified(DATE).map_err(|e| format!("set_modified: {e:?}"))?;
    t.set_modified(DATE).map_err(|e| format!("set_modified of a directory: {e:?}"))?;
    let dated = f.stat().map_err(|e| format!("stat: {e:?}"))?.stat;
    let of_dir = t.stat().map_err(|e| format!("stat: {e:?}"))?.stat;
    if (dated.modified_ns, dated.size, of_dir.modified_ns) != (DATE, s.size, DATE) {
        return Err(format!("dated {DATE}, a file says {} and its directory {}", dated.modified_ns, of_dir.modified_ns));
    }
    expect("creating a name twice", t.create_file("small"), DirError::AlreadyExists)?;
    expect("opening a name that is not there", t.open_file("absent", READ), DirError::NotFound)?;
    expect("opening a file as a directory", t.open_dir("small", ALL), DirError::NotADirectory)?;
    expect("opening a directory as a file", root.open_file("t", READ), DirError::NotAFile)?;
    expect("removing a directory that has entries", root.unlink("t"), DirError::NotEmpty)?;
    pass("files");

    let mut big = as_file(t.create_file("big").map_err(|e| format!("create_file: {e:?}"))?.file);
    let size = 3 * FRAME / 2 + 8;
    mover.write(&mut big, 7, 0, size).map_err(|e| format!("write_frame: {e:?}"))?;
    if big.stat().map_err(|e| format!("stat: {e:?}"))?.stat.size != size as u64 || !mover.check(&mut big, 7, 0, size)? {
        return Err(String::from("3 MiB written through a frame did not read back"));
    }
    big.truncate(4096 + 16).map_err(|e| format!("truncate: {e:?}"))?;
    big.truncate(3 * 4096).map_err(|e| format!("truncate: {e:?}"))?;
    let tail = big.read(4096 + 8, 64).map_err(|e| format!("read: {e:?}"))?;
    if tail.data.len() != 64 || tail.data[..8] != word(7, (4096 + 8) / 8).to_le_bytes() || tail.data[8..].iter().any(|b| *b != 0) {
        return Err(String::from("a file cut and then lengthened shows what was cut off, not zeros"));
    }
    drop(big);
    t.unlink("big").map_err(|e| format!("unlink: {e:?}"))?;
    pass("frames");

    let mut many = as_dir(t.create_dir("many").map_err(|e| format!("create_dir: {e:?}"))?.dir);
    for n in 0..500 {
        many.create_file(&format!("file-with-a-name-of-some-length-{n:04}")).map_err(|e| format!("create_file {n}: {e:?}"))?;
    }
    let mut listed = names(&mut many)?;
    listed.sort();
    listed.dedup();
    if listed.len() != 500 {
        return Err(format!("a directory of 500 files lists {} different names", listed.len()));
    }
    for n in (0..500).step_by(2) {
        many.unlink(&format!("file-with-a-name-of-some-length-{n:04}")).map_err(|e| format!("unlink {n}: {e:?}"))?;
    }
    let listed = names(&mut many)?;
    if listed.len() != 250 || listed.iter().any(|name| name.as_bytes()[name.len() - 1] % 2 == 0) {
        return Err(format!("after removing every second of 500 files, {} are listed", listed.len()));
    }
    pass("listing");

    let mut a = as_dir(t.create_dir("a").map_err(|e| format!("create_dir: {e:?}"))?.dir);
    let mut b = as_dir(a.create_dir("b").map_err(|e| format!("create_dir: {e:?}"))?.dir);
    let mut one = as_file(t.create_file("one").map_err(|e| format!("create_file: {e:?}"))?.file);
    one.write(0, b"one").map_err(|e| format!("write: {e:?}"))?;
    t.create_file("two").map_err(|e| format!("create_file: {e:?}"))?;
    t.rename("one", "two").map_err(|e| format!("rename over a file: {e:?}"))?;
    expect("the old name after a rename", t.open_file("one", READ), DirError::NotFound)?;
    let to = lend(b.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0))?;
    t.rename_to("two", to, "three").map_err(|e| format!("rename_to: {e:?}"))?;
    let mut three = as_file(b.open_file("three", READ).map_err(|e| format!("the file in the directory it was moved to: {e:?}"))?.file);
    if three.read(0, 8).map_err(|e| format!("read: {e:?}"))?.data != b"one" {
        return Err(String::from("a file moved to another directory is not the file"));
    }
    t.create_file("collision").map_err(|e| format!("create collision: {e:?}"))?;
    let to = lend(b.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0))?;
    expect("move must not overwrite a concurrent Trash entry", t.move_new("collision", to, "three"), DirError::AlreadyExists)?;
    t.unlink("collision").map_err(|e| format!("collision source lost: {e:?}"))?;
    let mut shell = shell::Shell::default();
    let mut command = |line: &str| shell.submit(line, 80, 24, t.cap().0, Cap::NONE.0);
    for (line, want) in [
        ("cd a/b", ""),
        ("ls", "three\n"),
        ("cat three", "one"),
        ("cp three 'a copy'", ""),
        ("mv 'a copy' ~/moved", ""),
        ("rm ~/moved", ""),
        ("cat ~/Trash/moved", "one"),
        ("cat ../../../small", "Outside home"),
    ] {
        let result = command(line);
        if result != want {
            return Err(format!("shell {line:?}: got {result:?}, wanted {want:?}"));
        }
    }
    let mut trash = as_dir(t.open_dir("Trash", ALL).map_err(|e| format!("Trash: {e:?}"))?.dir);
    trash.unlink("moved").map_err(|e| format!("Trash cleanup: {e:?}"))?;
    t.unlink("Trash").map_err(|e| format!("Trash cleanup: {e:?}"))?;
    println!("fscheck: native Terminal home commands verified");
    if one.read(0, 8).map_err(|e| format!("read through a capability from before the renames: {e:?}"))?.data != b"one" {
        return Err(String::from("a capability to a file names another after its renames"));
    }
    let to = lend(b.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0))?;
    expect("moving a directory into a directory inside it", t.rename_to("a", to, "loop"), DirError::Invalid)?;
    pass("rename");
    Ok(())
}

fn attacks(root: &mut Dir, mover: &Mover) -> Result<(), String> {
    let mut t = as_dir(root.open_dir("t", ALL).map_err(|e| format!("open_dir: {e:?}"))?.dir);
    let mut inner = as_dir(t.open_dir("a", ALL).map_err(|e| format!("open_dir: {e:?}"))?.dir);
    let long = "x".repeat(256);
    for name in ["..", ".", "", "a/b", "../t", "/", "a\0b", "t/..", long.as_str()] {
        let what = format!("the name {:?}", &name[..name.len().min(12)]);
        expect(&what, inner.open_dir(name, ALL), DirError::InvalidName)?;
        expect(&what, inner.open_file(name, READ), DirError::InvalidName)?;
        expect(&what, inner.create_file(name), DirError::InvalidName)?;
        expect(&what, inner.create_dir(name), DirError::InvalidName)?;
        expect(&what, inner.unlink(name), DirError::InvalidName)?;
        expect(&what, inner.rename("b", name), DirError::InvalidName)?;
        let to = lend(t.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0))?;
        expect(&what, inner.rename_to("b", to, name), DirError::InvalidName)?;
    }
    pass("names_confined");

    let mut reader = dir_at(grant(1));
    reader.stat().map_err(|e| format!("the root, to read: {e:?}"))?;
    denied("create_file with read", reader.create_file("x"))?;
    denied("create_dir with read", reader.create_dir("x"))?;
    denied("unlink with read", reader.unlink("t"))?;
    denied("rename with read", reader.rename("t", "u"))?;
    denied("sync with read", reader.sync())?;
    let mut sub = as_dir(reader.open_dir("t", ALL).map_err(|e| format!("open_dir with read: {e:?}"))?.dir);
    denied("create_file in a directory opened with read, asking for all", sub.create_file("x"))?;
    let mut widened = as_dir(reader.restrict(ALL).map_err(|e| format!("restrict: {e:?}"))?.dir);
    denied("create_file after restrict asked for more", widened.create_file("x"))?;
    let mut f = as_file(sub.open_file("small", READ | WRITE).map_err(|e| format!("open_file with read: {e:?}"))?.file);
    f.read(0, 4).map_err(|e| format!("read with read: {e:?}"))?;
    denied("write to a file opened through read", f.write(0, b"x"))?;
    denied("truncate of a file opened through read", f.truncate(0))?;
    denied("dating a file opened through read", f.set_modified(1))?;
    denied("dating a directory opened through read", sub.set_modified(1))?;
    let frame = lend(mover.memory.frame(), Rights::READ)?;
    denied("write_frame to a file opened through read", f.write_frame(0, frame, 0, 8))?;
    let mut wider = as_file(f.restrict(READ | WRITE).map_err(|e| format!("restrict: {e:?}"))?.file);
    denied("write after a file's restrict asked for more", wider.write(0, b"x"))?;
    let mut narrowed = as_dir(t.restrict(READ).map_err(|e| format!("restrict: {e:?}"))?.dir);
    denied("create_file after restrict to read", narrowed.create_file("x"))?;
    let mut ro = as_file(t.open_file("small", READ).map_err(|e| format!("open_file: {e:?}"))?.file);
    denied("write to a file opened to read", ro.write(0, b"x"))?;
    let mut confused = dir_at(ro.cap());
    if confused.create_file("x").is_ok() || confused.open_dir("t", ALL).is_ok() || confused.unlink("small").is_ok() {
        return Err(String::from("a file's capability was served as a directory"));
    }
    pass("scopes");

    let to = lend(reader.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0))?;
    expect("moving into a directory held to read", t.rename_to("small", to, "stolen"), DirError::Invalid)?;
    let to = lend(ro.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0))?;
    expect("moving into a file", t.rename_to("small", to, "x"), DirError::Invalid)?;
    let to = lend(grant(2), Rights(Rights::WRITE.0 | Rights::GRANT.0))?;
    expect("moving into another service's endpoint", t.rename_to("small", to, "x"), DirError::Invalid)?;
    let own = Object::new(ObjectType::Endpoint, 0).map_err(|_| "no memory for an endpoint")?;
    let slot = free_slot().ok_or("no free slot")?;
    sys::cap_derive(slots::SPACE, slot, own.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0), 1 << 63 | 1 << 6 | 0x1f)
        .map_err(|e| format!("badging an endpoint: {e:?}"))?;
    expect("moving into an endpoint badged as the root", t.rename_to("small", Handle::new(Cap(slot)), "x"), DirError::Invalid)?;
    pass("rename_target_checked");

    let slot = free_slot().ok_or("no free slot")?;
    let small = t.open_file("small", READ).map_err(|e| format!("open_file: {e:?}"))?.file;
    let id = as_file(lend(small.cap(), Rights::ALL)?).stat().map_err(|e| format!("stat: {e:?}"))?.stat.id;
    match sys::cap_derive(slots::SPACE, slot, small.cap(), Rights::ALL, 1 << 63 | 1 << 6 | 0x1f) {
        Err(_) => release_slot(slot),
        Ok(()) => {
            let mut forged = as_file(Handle::new(Cap(slot)));
            let same = forged.stat().is_ok_and(|s| s.stat.id == id);
            if !same || forged.write(0, b"x").is_ok() || dir_at(forged.cap()).create_file("x").is_ok() {
                return Err(String::from("a holder badged its capability into another"));
            }
        }
    }
    pass("badge_unforgeable");

    let mut f = as_file(t.create_file("framed").map_err(|e| format!("create_file: {e:?}"))?.file);
    let outside = |r: Result<u32, CallError<FileError>>, what: &str| match r {
        Err(CallError::Error(FileError::Invalid)) | Err(CallError::Transport(_)) => Ok(()),
        other => Err(format!("{what}: {other:?}")),
    };
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    outside(
        f.write_frame(0, lend(mover.memory.frame(), Rights::READ)?, FRAME as u32 - 8, 16).map(|r| r.written),
        "write_frame past the frame's end",
    )?;
    outside(
        f.write_frame(0, lend(mover.memory.frame(), Rights::READ)?, u32::MAX, 16).map(|r| r.written),
        "write_frame at an offset that wraps",
    )?;
    outside(f.read_frame(0, lend(mover.memory.frame(), rw)?, FRAME as u32, 1).map(|r| r.read), "read_frame past the frame's end")?;
    outside(f.write_frame(0, lend(grant(2), Rights::ALL)?, 0, 16).map(|r| r.written), "write_frame from an endpoint")?;
    f.write(0, b"sixteen bytes ..").map_err(|e| format!("write: {e:?}"))?;
    mover.fill(1, 0, 4096);
    outside(f.read_frame(0, lend(mover.memory.frame(), Rights::READ)?, 0, 16).map(|r| r.read), "read_frame into a frame lent to read")?;
    if !mover.matches(1, 0, 4096) {
        return Err(String::from("read_frame wrote into a frame lent to read"));
    }
    f.stat().map_err(|e| format!("the service after frames it had to refuse: {e:?}"))?;

    let library = Memory::new(12).map_err(|e| format!("Memory::new: {e:?}"))?;
    let kept = lend(library.frame(), rw)?;
    library.take_back().map_err(|e| format!("take_back: {e:?}"))?;
    outside(f.read_frame(0, kept, 0, 16).map(|r| r.read), "read_frame into a frame taken back")?;
    let mut after = [0u8; 16];
    library.shared().read_bytes(0, &mut after);
    if after != [0; 16] {
        return Err(String::from("a frame taken back was written by who it had been lent to"));
    }
    drop(f);
    t.unlink("framed").map_err(|e| format!("unlink: {e:?}"))?;
    pass("frames_confined");

    let lent = lend(inner.cap(), Rights::ALL)?;
    let mut theirs = as_dir(lend(lent.cap(), Rights::ALL)?);
    theirs.stat().map_err(|e| format!("a capability handed on: {e:?}"))?;
    lent.revoke().map_err(|e| format!("revoke: {e:?}"))?;
    if theirs.stat().is_ok() || theirs.create_file("after-revoke").is_ok() {
        return Err(String::from("a revoked capability still reaches the directory"));
    }
    inner.stat().map_err(|e| format!("the capability revoked from, after: {e:?}"))?;
    expect("what a revoked capability tried to create", inner.open_file("after-revoke", READ), DirError::NotFound)?;
    pass("revoked");

    let mut doomed = as_file(t.create_file("doomed").map_err(|e| format!("create_file: {e:?}"))?.file);
    doomed.write(0, b"x").map_err(|e| format!("write: {e:?}"))?;
    t.unlink("doomed").map_err(|e| format!("unlink: {e:?}"))?;
    t.create_file("doomed").map_err(|e| format!("create_file: {e:?}"))?;
    for r in [doomed.stat().map(|_| ()), doomed.write(0, b"y").map(|_| ()), doomed.read(0, 1).map(|_| ())] {
        if !matches!(r, Err(CallError::Error(FileError::Gone))) {
            return Err(format!("a removed file through its old capability: {r:?}, not gone"));
        }
    }
    t.unlink("doomed").map_err(|e| format!("unlink: {e:?}"))?;
    pass("removed_is_gone");

    let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    inner.watch(lend(note.cap(), Rights::WRITE)?).map_err(|e| format!("watch: {e:?}"))?;
    if sys::recv(note.cap(), Wait::Poll).is_ok() {
        return Err(String::from("a watched directory signalled with no change"));
    }
    t.create_file("elsewhere").map_err(|e| format!("create_file: {e:?}"))?;
    if sys::recv(note.cap(), Wait::Poll).is_ok() {
        return Err(String::from("a watched directory signalled a change in another"));
    }
    inner.create_file("here").map_err(|e| format!("create_file: {e:?}"))?;
    if sys::recv(note.cap(), Wait::Poll).is_err() {
        return Err(String::from("a watched directory did not signal its change"));
    }
    pass("watch");
    locks(&mut t, &mover.memory)
}

struct Holder(Handle);

impl Holder {
    fn new() -> Result<Holder, String> {
        let note = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
        lend(note.cap(), Rights::ALL).map(Holder)
    }

    fn lent(&self) -> Result<Handle, String> {
        lend(self.0.cap(), Rights::WRITE)
    }

    fn lock(&self, f: &mut File, shared: bool, wait: bool) -> Result<bool, String> {
        f.lock(shared, self.lent()?, wait).map(|r| r.held).map_err(|e| format!("lock: {e:?}"))
    }

    fn told(&self) -> bool {
        sys::recv(self.0.cap(), Wait::Until(now() + RECOVERY_NS)).is_ok()
    }

    fn told_now(&self) -> bool {
        sys::recv(self.0.cap(), Wait::Poll).is_ok()
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.revoke();
    }
}

fn mapped(t: &mut Dir, mover: &Mover, system: &mut system::Client<Channel, Handle>) -> Result<(), String> {
    let mut f = as_file(t.create_file("mapped").map_err(|e| format!("create_file: {e:?}"))?.file);
    let size = (3 * FRAME / 2 + 5000) as u64;
    mover.write(&mut f, 11, 0, size as usize).map_err(|e| format!("write_frame: {e:?}"))?;
    let mut reader = as_file(t.open_file("mapped", READ).map_err(|e| format!("open_file: {e:?}"))?.file);
    let whole = |f: &mut File, size: u64| -> Result<Vec<Piece>, String> {
        let (mut all, mut at) = (Vec::new(), 0);
        while at < size {
            let piece = Piece::at(f, at)?;
            if piece.from != at {
                return Err(format!("the piece at {at} begins at {}", piece.from));
            }
            at += 1 << piece.bits;
            all.push(piece);
        }
        if at != size.next_multiple_of(4096) {
            return Err(format!("a file of {size} bytes is lent in frames of {at}"));
        }
        Ok(all)
    };
    let mine = whole(&mut f, size)?;
    for piece in &mine {
        let other = Piece::at(&mut reader, piece.from + 4000)?;
        if other.object != piece.object || other.from != piece.from {
            return Err(String::from("two who map a file have a copy each"));
        }
        if !piece.holds(11, size)? {
            return Err(format!("the frame for what is at {} holds something else", piece.from));
        }
    }
    match f.map_ro(size, 1).err() {
        Some(CallError::Error(FileError::Invalid)) => {}
        e => return Err(format!("mapping what is past the end: {e:?}")),
    }

    let changed = &mine[1];
    let at = changed.from + 4096;
    mover.write(&mut f, 12, at, 64).map_err(|e| format!("write_frame: {e:?}"))?;
    if changed.there() {
        return Err(String::from("a frame that holds what a file said before stays"));
    }
    if !mine.iter().all(|p| p.from == changed.from || p.there()) {
        return Err(String::from("a write took back frames it did not change"));
    }
    mover.write(&mut f, 11, at, 64).map_err(|e| format!("write_frame: {e:?}"))?;
    if !Piece::at(&mut reader, at)?.holds(11, size)? {
        return Err(String::from("mapped again after two writes, a file says something else"));
    }
    f.truncate(4096).map_err(|e| format!("truncate: {e:?}"))?;
    if mine.iter().any(Piece::there) {
        return Err(String::from("what was cut off a file can still be read"));
    }
    f.truncate(size).map_err(|e| format!("truncate: {e:?}"))?;
    mover.write(&mut f, 13, 0, size as usize).map_err(|e| format!("write_frame: {e:?}"))?;

    let mine = whole(&mut f, size)?;
    f.sync().map_err(|e| format!("sync: {e:?}"))?;
    restart(system, &mut f)?;
    if mine.iter().any(Piece::there) {
        return Err(String::from("the service ended and its memory stayed"));
    }
    let mine = whole(&mut f, size)?;

    t.unlink("mapped").map_err(|e| format!("unlink: {e:?}"))?;
    for piece in &mine {
        if !piece.there() || !piece.holds(13, size)? {
            return Err(String::from("a file was taken from under who had it mapped, by its removal"));
        }
    }
    pass("mapped");
    Ok(())
}

fn locks(t: &mut Dir, one_frame: &Memory) -> Result<(), String> {
    let mut f = as_file(t.create_file("locked").map_err(|e| format!("create_file: {e:?}"))?.file);
    let mut other = as_file(t.create_file("other").map_err(|e| format!("create_file: {e:?}"))?.file);
    let says = |what: &str, got: bool, want: bool| if got == want { Ok(()) } else { Err(format!("{what}: {got}, not {want}")) };

    let one = Holder::new()?;
    let mut reader = as_file(t.open_file("locked", READ).map_err(|e| format!("open_file: {e:?}"))?.file);
    denied("an exclusive lock with read", reader.lock(false, one.lent()?, false))?;
    denied("a shared lock with read", reader.lock(true, one.lent()?, true))?;
    let bad = |what: &str, r: Result<file::LockReply<Handle>, CallError<FileError>>| match r {
        Err(CallError::Error(FileError::Invalid) | CallError::Transport(TransportError::MalformedRequest)) => Ok(()),
        other => Err(format!("{what}: {other:?}, not invalid")),
    };
    bad("a lock held by an endpoint", f.lock(false, lend(grant(2), Rights::ALL)?, false))?;
    bad("a lock held by a notification lent to wait on", f.lock(false, lend(one.0.cap(), Rights::READ)?, false))?;

    says("an exclusive lock of a file nobody has locked", one.lock(&mut f, false, false)?, true)?;
    bad("a second lock of one file by one holder", f.lock(true, one.lent()?, true))?;
    let two = Holder::new()?;
    says("a shared lock beside an exclusive one", two.lock(&mut f, true, false)?, false)?;
    says("an exclusive lock beside an exclusive one", two.lock(&mut f, false, false)?, false)?;
    says("an exclusive lock of another file", two.lock(&mut other, false, false)?, true)?;
    f.write(0, b"locks stop no write").map_err(|e| format!("write to a locked file: {e:?}"))?;
    drop(one);
    let one = Holder::new()?;
    says("an exclusive lock after its holder went", one.lock(&mut f, false, false)?, true)?;
    if two.told_now() {
        return Err(String::from("a lock refused was kept, and given later"));
    }
    drop((one, two));

    let [a, b, c, d, e] = [Holder::new()?, Holder::new()?, Holder::new()?, Holder::new()?, Holder::new()?];
    says("a shared lock", a.lock(&mut f, true, true)?, true)?;
    says("a second shared lock", b.lock(&mut f, true, true)?, true)?;
    says("an exclusive lock beside shared ones", c.lock(&mut f, false, true)?, false)?;
    says("a shared lock behind an exclusive one that waits", d.lock(&mut f, true, true)?, false)?;
    says("a second one", e.lock(&mut f, true, true)?, false)?;
    drop(a);
    f.stat().map_err(|e| format!("stat: {e:?}"))?;
    if c.told_now() || d.told_now() || e.told_now() {
        return Err(String::from("a lock was given while a shared one before it was held"));
    }
    drop(b);
    if !c.told() {
        return Err(String::from("the first to wait was not told the lock is its own"));
    }
    if d.told_now() || e.told_now() {
        return Err(String::from("a shared lock was given beside an exclusive one"));
    }
    drop(c);
    if !d.told() || !e.told() {
        return Err(String::from("those who waited for a shared lock were not both told"));
    }
    let [g, h] = [Holder::new()?, Holder::new()?];
    says("an exclusive lock beside shared ones", g.lock(&mut f, false, true)?, false)?;
    says("a shared lock behind it", h.lock(&mut f, true, true)?, false)?;
    drop(g);
    if !h.told() {
        return Err(String::from("a lock was kept from who waited by one that had gone"));
    }
    drop((d, e, h));

    let mut many = Vec::new();
    loop {
        let holder = Holder::new()?;
        match f.lock(true, holder.lent()?, true) {
            Ok(r) => says("one more shared lock", r.held, true)?,
            Err(CallError::Error(FileError::NoRoom)) => break,
            Err(e) => return Err(format!("the {}th lock of a file: {e:?}", many.len())),
        }
        many.push(holder);
        if many.len() > 1000 {
            return Err(String::from("there is no end to the locks one file can have"));
        }
    }
    let last = Holder::new()?;
    says("a lock of another file, with one file's locks used up", last.lock(&mut other, false, false)?, true)?;
    drop((many, last));
    let last = Holder::new()?;
    says("an exclusive lock once those were let go", last.lock(&mut f, false, false)?, true)?;

    let all = Holder::new()?;
    let mut locked = 0;
    loop {
        let mut file = as_file(t.create_file(&format!("many-{locked}")).map_err(|e| format!("create_file: {e:?}"))?.file);
        match file.lock(false, all.lent()?, true) {
            Ok(_) => locked += 1,
            Err(CallError::Error(FileError::NoRoom)) => break,
            Err(e) => return Err(format!("the {locked}th lock: {e:?}")),
        }
        if locked > 5000 {
            return Err(String::from("there is no end to the files one program can have locked"));
        }
    }
    let frame = lend(one_frame.frame(), Rights::READ)?;
    f.write_frame(0, frame, 0, 8).map_err(|e| format!("write_frame with every lock taken: {e:?}"))?;
    t.create_dir("made").map_err(|e| format!("create_dir with every lock taken: {e:?}"))?;
    t.unlink("made").map_err(|e| format!("unlink: {e:?}"))?;
    let note = Holder::new()?;
    t.watch(note.lent()?).map_err(|e| format!("watch with every lock taken: {e:?}"))?;
    println!("fscheck: {locked} locks at once");
    drop((all, note));
    for name in names(t)?.iter().filter(|n| n.starts_with("many-")) {
        t.unlink(name).map_err(|e| format!("unlink: {e:?}"))?;
    }

    let [holds, waits] = [Holder::new()?, Holder::new()?];
    let ask = |h: &Holder, f: &mut File| f.lock(false, h.lent()?, true).map_err(|e| format!("lock: {e:?}"));
    let held = ask(&holds, &mut other)?;
    let waited = ask(&waits, &mut other)?;
    if !held.held || waited.held {
        return Err(String::from("two exclusive locks of one file"));
    }
    if sys::signal(held.service.cap()).is_ok() || sys::recv(held.service.cap(), Wait::Poll) != Err(sys::Error::NoRights) {
        return Err(String::from("what says the service is there can be used on it"));
    }
    let notice = Handle::new(Cap(free_slot().ok_or("no free slot")?));
    sys::cap_notice(waited.service.cap(), waits.0.cap(), notice.cap(), 1).map_err(|e| format!("watching the service: {e:?}"))?;
    let mut system = system::Client::<Channel, Handle>::from(Channel::new(grant(2)));
    if waits.told_now() {
        return Err(String::from("the service was said to be gone while it was there"));
    }
    other.sync().map_err(|e| format!("sync: {e:?}"))?;
    restart(&mut system, &mut other)?;
    if !waits.told() || sys::inspect_slot(slots::SPACE, held.service.cap().0).is_ok_and(|s| s.is_some()) {
        return Err(String::from("a lock outlived the service that gave it"));
    }
    says("a lock from the service started again", last.lock(&mut other, false, false)?, true)?;
    drop((holds, waits));

    t.unlink("locked").map_err(|e| format!("unlink: {e:?}"))?;
    if !matches!(f.lock(true, Holder::new()?.lent()?, true), Err(CallError::Error(FileError::Gone))) {
        return Err(String::from("a removed file was locked"));
    }
    t.unlink("other").map_err(|e| format!("unlink: {e:?}"))?;
    pass("locks");
    Ok(())
}

fn scrub(root: &mut Dir) -> Result<(), String> {
    let c = root.check(true).map_err(|e| format!("the volume does not check out: {e:?}"))?;
    println!(
        "fscheck: the volume checks out: {} files, {} directories, {} blocks of data, {} of tree",
        c.files, c.directories, c.data_blocks, c.tree_blocks
    );
    Ok(())
}

fn record(k: u64, out: &mut [u8; RECORD]) {
    for (i, w) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        w.copy_from_slice(&word(k, i as u64).to_le_bytes());
    }
}

fn records(load: &mut File) -> Result<u64, String> {
    let size = load.stat().map_err(|e| format!("the load file: {e:?}"))?.stat.size;
    let mut want = [0u8; RECORD];
    let mut got = [0u8; RECORD];
    let mut k = 0;
    while (k + 1) * RECORD as u64 <= size {
        record(k, &mut want);
        let mut at = 0;
        while at < RECORD {
            let r = load.read(k * RECORD as u64 + at as u64, (RECORD - at) as u32).map_err(|e| format!("record {k}: {e:?}"))?;
            if r.data.is_empty() {
                return Err(format!("record {k} ends early"));
            }
            got[at..at + r.data.len()].copy_from_slice(r.data);
            at += r.data.len();
        }
        if got != want {
            return Ok(k);
        }
        k += 1;
    }
    Ok(k)
}

fn restart(system: &mut system::Client<Channel, Handle>, probe: &mut File) -> Result<u64, String> {
    let start = now();
    system.restart("fsd").map_err(|e| format!("restarting fsd: {e:?}"))?;
    probe.stat().map_err(|e| format!("a file's capability after the service's restart: {e:?}"))?;
    Ok(now() - start)
}

fn load(root: &mut Dir, dir: &mut Dir, system: &mut system::Client<Channel, Handle>) -> Result<(), String> {
    let mut f = as_file(dir.create_file("load").map_err(|e| format!("create_file: {e:?}"))?.file);
    let mut rec = [0u8; RECORD];
    let mut slowest = 0;
    let mut k = 0u64;
    loop {
        record(k, &mut rec);
        let (head, tail) = rec.split_at(RECORD / 2);
        f.write(k * RECORD as u64, head).map_err(|e| format!("record {k}: {e:?}"))?;
        f.write(k * RECORD as u64 + head.len() as u64, tail).map_err(|e| format!("record {k}: {e:?}"))?;
        let name = format!("beside-{}", k % 7);
        match dir.create_file(&name) {
            Ok(_) => {}
            Err(CallError::Error(DirError::AlreadyExists)) => dir.unlink(&name).map(|_| ()).map_err(|e| format!("unlink: {e:?}"))?,
            Err(e) => return Err(format!("create_file beside record {k}: {e:?}")),
        }
        f.sync().map_err(|e| format!("sync of record {k}: {e:?}"))?;
        println!("fscheck: committed {k}");
        k += 1;
        if k.is_multiple_of(40) && k <= 400 {
            record(k, &mut rec);
            f.write(k * RECORD as u64, &rec[..RECORD / 2]).map_err(|e| format!("record {k}: {e:?}"))?;
            let away = restart(system, &mut f)?;
            slowest = slowest.max(away);
            let found = records(&mut f)?;
            if found < k {
                return Err(format!("{k} records were committed when the service was restarted; {found} are there after"));
            }
            scrub(root)?;
            if away > RECOVERY_NS {
                return Err(format!(
                    "the service took {} ms to answer after its restart; the deadline is {} ms",
                    away / 1_000_000,
                    RECOVERY_NS / 1_000_000
                ));
            }
            if k == 400 {
                println!("fscheck: restarted 10 times under load; slowest recovery {} us", slowest / 1000);
                pass("restart_under_load");
            }
        }
    }
}

fn first_boot(root: &mut Dir, mover: &Mover) -> Result<(), String> {
    files(root, mover)?;
    attacks(root, mover)?;
    let mut system = system::Client::<Channel, Handle>::from(Channel::new(grant(2)));
    mapped(&mut as_dir(root.open_dir("t", ALL).map_err(|e| format!("open_dir: {e:?}"))?.dir), mover, &mut system)?;
    let mut keep = as_dir(root.create_dir("fscheck.new").map_err(|e| format!("create_dir: {e:?}"))?.dir);
    let mut a = as_file(keep.create_file("kept").map_err(|e| format!("create_file: {e:?}"))?.file);
    mover.write(&mut a, 42, 0, FRAME + 4096).map_err(|e| format!("write_frame: {e:?}"))?;
    let stats = root.stats().map_err(|e| format!("stats: {e:?}"))?;
    root.rename("fscheck.new", "fscheck").map_err(|e| format!("rename: {e:?}"))?;
    root.sync().map_err(|e| format!("sync: {e:?}"))?;
    println!("fscheck: left for the next boot at commit {}", stats.generation);
    load(root, &mut keep, &mut system)
}

fn second_boot(root: &mut Dir, mover: &Mover) -> Result<(), String> {
    scrub(root)?;
    let mut keep = as_dir(root.open_dir("fscheck", ALL).map_err(|e| format!("open_dir: {e:?}"))?.dir);
    let mut a = as_file(keep.open_file("kept", READ).map_err(|e| format!("the file left by the first boot: {e:?}"))?.file);
    if a.stat().map_err(|e| format!("stat: {e:?}"))?.stat.size != (FRAME + 4096) as u64 || !mover.check(&mut a, 42, 0, FRAME + 4096)? {
        return Err(String::from("the file left by the first boot is not as it was left"));
    }
    let mut t = as_dir(root.open_dir("t", ALL).map_err(|e| format!("open_dir: {e:?}"))?.dir);
    let mut many = as_dir(t.open_dir("many", READ).map_err(|e| format!("open_dir: {e:?}"))?.dir);
    if names(&mut many)?.len() != 250 {
        return Err(String::from("the directory left by the first boot does not list its 250 files"));
    }
    pass("kept_across_boots");

    let mut load = as_file(keep.open_file("load", READ | WRITE).map_err(|e| format!("the load file: {e:?}"))?.file);
    println!("fscheck: found {} records", records(&mut load)?);

    let before = root.stats().map_err(|e| format!("stats: {e:?}"))?;
    let mut fill = as_file(keep.create_file("fill").map_err(|e| format!("create_file: {e:?}"))?.file);
    let mut size = 0u64;
    loop {
        match mover.write(&mut fill, 9, size, FRAME) {
            Ok(()) => size += FRAME as u64,
            Err(CallError::Error(FileError::NoSpace)) => break,
            Err(e) => return Err(format!("filling the volume, at {size}: {e:?}")),
        }
        if size > before.total_blocks * 4096 {
            return Err(String::from("more was written than the volume has"));
        }
    }
    let full = root.stats().map_err(|e| format!("stats of a full volume: {e:?}"))?;
    for n in 0..2000 {
        match keep.create_file(&format!("crumb-{n}")) {
            Ok(_) => {}
            Err(CallError::Error(DirError::NoSpace)) => break,
            Err(e) => return Err(format!("create_file on a full volume: {e:?}")),
        }
    }
    match root.sync() {
        Ok(_) | Err(CallError::Error(DirError::NoSpace)) => {}
        Err(e) => return Err(format!("sync of a full volume: {e:?}")),
    }
    if size < FRAME as u64 || !mover.check(&mut fill, 9, 0, size as usize)? || !mover.check(&mut a, 42, 0, FRAME + 4096)? {
        return Err(String::from("a full volume does not hold what was written before it was full"));
    }
    drop(fill);
    keep.unlink("fill").map_err(|e| format!("unlink on a full volume: {e:?}"))?;
    for name in names(&mut keep)?.iter().filter(|n| n.starts_with("crumb-")) {
        keep.unlink(name).map_err(|e| format!("unlink: {e:?}"))?;
    }
    root.sync().map_err(|e| format!("sync after making room: {e:?}"))?;
    let after = root.stats().map_err(|e| format!("stats: {e:?}"))?;
    println!(
        "fscheck: {} of {} blocks free; {} when full ({} bytes in one file); {} after",
        before.free_blocks, before.total_blocks, full.free_blocks, size, after.free_blocks
    );
    if after.free_blocks + 64 < before.free_blocks {
        return Err(String::from("removing what filled the volume did not give its room back"));
    }
    let mut again = as_file(keep.create_file("after-full").map_err(|e| format!("create_file after making room: {e:?}"))?.file);
    mover.write(&mut again, 11, 0, FRAME).map_err(|e| format!("write after making room: {e:?}"))?;
    root.sync().map_err(|e| format!("sync: {e:?}"))?;
    scrub(root)?;
    denied("check with read", dir_at(grant(1)).check(false))?;
    pass("full_volume");
    Ok(())
}

const WITNESS: &[u8] = b"kept through the loss of the machine it was sealed to";

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::new();
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(format!("not a key in hexadecimal: {s}"));
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| format!("not a key in hexadecimal: {s}"))).collect()
}

fn recovery(root: &mut Dir) -> Result<(), String> {
    let mut f = as_file(root.create_file("recovery-witness").map_err(|e| format!("create_file: {e:?}"))?.file);
    f.write(0, WITNESS).map_err(|e| format!("write: {e:?}"))?;
    root.sync().map_err(|e| format!("sync: {e:?}"))?;
    denied("recovery_key without admin", dir_at(grant(1)).recovery_key())?;
    let first = root.recovery_key().map_err(|e| format!("recovery_key: {e:?}"))?.key.to_vec();
    let second = root.recovery_key().map_err(|e| format!("recovery_key: {e:?}"))?.key.to_vec();
    if first.len() != 32 || second.len() != 32 || first == second || first == [0; 32] {
        return Err(String::from("a recovery key is not 32 new random bytes each time"));
    }
    expect("recover on a volume that is mounted", root.recover(&second), DirError::AlreadyExists)?;
    println!("fscheck: old recovery key {}", hex(&first));
    println!("fscheck: recovery key {}", hex(&second));
    pass("recovery_key");
    Ok(())
}

fn recover(root: &mut Dir, key: &str) -> Result<(), String> {
    let key = unhex(key)?;
    let deadline = now() + 30 * SECOND;
    let pause = Object::new(ObjectType::Notification, 0).map_err(|_| "no memory for a notification")?;
    if key.len() != 32 {
        return Err(String::from("a recovery key is 32 bytes"));
    }
    let mut wrong = key.clone();
    wrong[7] ^= 0x10;
    loop {
        match root.recover(&wrong) {
            Err(CallError::Error(DirError::WrongKey)) => break,
            Err(CallError::Error(DirError::NoVolume)) if now() < deadline => {
                let _ = sys::recv(pause.cap(), Wait::Until(now() + SECOND / 10));
            }
            Ok(_) => return Err(String::from("a key with one bit changed opened the volume")),
            Err(e) => return Err(format!("recover with a wrong key: {e:?}")),
        }
    }
    expect("the root of a volume sealed to another machine", root.stat(), DirError::NoVolume)?;
    expect("recover with a short key", root.recover(&key[..31]), DirError::WrongKey)?;
    expect("recover with no key", root.recover(&[]), DirError::WrongKey)?;
    if let Some(old) = silica_rt::option("old") {
        expect("recover with the recovery key made before the last", root.recover(&unhex(old)?), DirError::WrongKey)?;
    }
    denied("recover without admin", dir_at(grant(1)).recover(&key))?;
    expect("the root after refused keys", root.stat(), DirError::NoVolume)?;
    root.recover(&key).map_err(|e| format!("recover with the volume's recovery key: {e:?}"))?;
    expect("recover on a volume that is mounted", root.recover(&key), DirError::AlreadyExists)?;
    let mut f =
        as_file(root.open_file("recovery-witness", READ).map_err(|e| format!("the file left before the machine was lost: {e:?}"))?.file);
    let r = f.read(0, 200).map_err(|e| format!("read: {e:?}"))?;
    if r.data != WITNESS {
        return Err(String::from("the file left before the machine was lost is not what was written"));
    }
    pass("recovered");
    Ok(())
}

fn run() -> Result<(), String> {
    let mut root = dir_at(grant(0));
    if let Some(key) = silica_rt::option("recover") {
        return recover(&mut root, key);
    }
    volume(&mut root)?;
    pass("volume");
    if silica_rt::option("recovery").is_some() {
        return recovery(&mut root);
    }
    let mover = Mover { memory: Memory::new(FRAME_BITS).map_err(|_| "no memory for a frame")? };
    match root.open_dir("fscheck", ALL) {
        Err(CallError::Error(DirError::NotFound)) => first_boot(&mut root, &mover),
        Ok(_) => second_boot(&mut root, &mover),
        Err(e) => Err(format!("the root: {e:?}")),
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("FSCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: fscheck: {e}");
            1
        }
    }
}
