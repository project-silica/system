//! Checks the package store (`silica.pkg.Store`) with two bundles the
//! test's harness made and signed on the host (`pkgmake`), over two boots
//! of one data disk.
//!
//! `demo-1` holds `bin/tool` ([`TOOL`] bytes of [`tool`]), `empty`,
//! `share/doc/readme.txt` and two files with the same bytes; `demo-2`
//! holds the same `bin/tool` and `notes`. The first boot takes them in as
//! a client and as an attacker would try to (`TEST pkg.<name> PASS` for
//! each), removes `demo-1` and collects; the second (`pkgcheck.again`)
//! finds `demo-2` whole and `demo-1` gone.
//!
//! Grants: 0 the store with every scope, 1 with `read` alone, then the
//! files: the manifests and signatures of the two bundles, and a signature
//! of the first by a signer the machine does not know.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_formats::pkgsig;
use silica_idl_rt::{CallError, TransportError};
use silica_pkg::Manifest;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file;
use silica_protocols::pkg::store::{self, Error};
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::mem::{Lent, Memory};
use silica_rt::sys::{self, Cap, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

type Store = store::Client<Channel, Handle>;
type Dir = dir::Client<Channel, Handle>;
type File = file::Client<Channel, Handle>;

const TOOL: usize = 150_000;
const README: &[u8] = b"a bundle's file\n";
const SAME: &[u8] = b"shared\n";
const NOTES: &[u8] = b"second\n";

fn grant(n: u64) -> Cap {
    Cap(slots::FIRST_GRANT + n)
}

fn pass(name: &str) {
    println!("TEST pkg.{name} PASS");
}

fn tool(i: usize) -> u8 {
    (i.wrapping_mul(31) ^ (i >> 8)) as u8
}

/// What the bundles' files hold, by path.
fn content(path: &str) -> Vec<u8> {
    match path {
        "bin/tool" => (0..TOOL).map(tool).collect(),
        "share/doc/readme.txt" => README.to_vec(),
        "share/same-a" | "share/same-b" => SAME.to_vec(),
        "notes" => NOTES.to_vec(),
        _ => Vec::new(),
    }
}

fn lend(cap: Cap, rights: Rights) -> Result<Handle, String> {
    let slot = free_slot().ok_or("no free slot")?;
    if let Err(e) = sys::cap_derive(slots::SPACE, slot, cap, rights, 0) {
        release_slot(slot);
        return Err(format!("a capability cannot be copied: {e:?}"));
    }
    Ok(Handle::new(Cap(slot)))
}

/// The file the harness provisioned as grant `n`: its frame's bytes.
fn provisioned(n: u64) -> Result<Vec<u8>, String> {
    let info = sys::inspect_slot(slots::SPACE, grant(n).0).ok().flatten().ok_or(format!("grant {n} is empty: the image lacks a file"))?;
    let lent = Lent::map(grant(n), info.bits, Rights::READ).map_err(|e| format!("grant {n}: {e:?}"))?;
    let mut all = vec![0u8; lent.region().len()];
    lent.region().read_bytes(0, &mut all);
    Ok(all)
}

fn denied<T, E: core::fmt::Debug>(what: &str, r: Result<T, CallError<E>>) -> Result<(), String> {
    match r {
        Err(CallError::Transport(TransportError::PermissionDenied)) => Ok(()),
        Err(e) => Err(format!("{what}: {e:?}")),
        Ok(_) => Err(format!("{what} was allowed")),
    }
}

/// Begin an import of `manifest` with `signature`.
fn begin(s: &mut Store, memory: &Memory, manifest: &[u8], signature: &[u8]) -> Result<Vec<u8>, CallError<Error>> {
    memory.shared().write_bytes(0, manifest);
    memory.shared().write_bytes(manifest.len(), signature);
    let frame = lend(memory.frame(), Rights::READ).map_err(|_| CallError::Error(Error::Io))?;
    Ok(s.begin(frame, manifest.len() as u32)?.id.to_vec())
}

/// Put `data` as file `index`, in pieces of at most `piece` bytes.
fn put(s: &mut Store, memory: &Memory, index: u32, data: &[u8], piece: usize) -> Result<(), CallError<Error>> {
    let mut at = 0;
    loop {
        let n = piece.min(data.len() - at);
        memory.shared().write_bytes(0, &data[at..at + n]);
        let frame = lend(memory.frame(), Rights::READ).map_err(|_| CallError::Error(Error::Io))?;
        at += n;
        s.put(index, frame, n as u32, at == data.len())?;
        if at == data.len() {
            return Ok(());
        }
    }
}

fn read_all(d: &mut Dir, name: &str) -> Result<Vec<u8>, String> {
    let mut f = File::from(Channel::owned(d.open_file(name, 1).map_err(|e| format!("opening {name}: {e:?}"))?.file));
    let size = f.stat().map_err(|e| format!("stat of {name}: {e:?}"))?.stat.size as usize;
    let mut all = Vec::with_capacity(size);
    while all.len() < size {
        let r = f.read(all.len() as u64, 3584).map_err(|e| format!("reading {name}: {e:?}"))?;
        if r.data.is_empty() {
            break;
        }
        all.extend_from_slice(r.data);
    }
    Ok(all)
}

fn names(d: &mut Dir) -> Result<Vec<String>, String> {
    let (mut all, mut cursor) = (Vec::new(), 0);
    loop {
        let page = d.entries(cursor).map_err(|e| format!("entries: {e:?}"))?;
        all.extend(page.entries.iter().map(|e| String::from(e.name)));
        if page.next == 0 {
            return Ok(all);
        }
        cursor = page.next;
    }
}

fn sub(d: &mut Dir, name: &str) -> Result<Dir, String> {
    Ok(Dir::from(Channel::owned(d.open_dir(name, 0x1f).map_err(|e| format!("opening {name}: {e:?}"))?.dir)))
}

/// Every file of the bundle with manifest `m`, read through `root`, is
/// what the bundle holds.
fn whole(root: &mut Dir, m: &Manifest<&[u8]>) -> Result<(), String> {
    for f in m.files() {
        let (dirs, name) = f.path.rsplit_once('/').map_or(("", f.path), |(d, n)| (d, n));
        let mut at = sub(root, dirs.split('/').next().unwrap_or("")).ok();
        let read = if dirs.is_empty() {
            read_all(root, name)?
        } else {
            for part in dirs.split('/').skip(1) {
                at = Some(sub(at.as_mut().ok_or(format!("{dirs} is not there"))?, part)?);
            }
            read_all(at.as_mut().ok_or(format!("{dirs} is not there"))?, name)?
        };
        if read != content(f.path) {
            return Err(format!("{} read through the bundle is not the file ({} bytes)", f.path, read.len()));
        }
    }
    Ok(())
}

fn listed(s: &mut Store) -> Result<Vec<(Vec<u8>, String, u32)>, String> {
    let (mut all, mut from) = (Vec::new(), 0);
    loop {
        let page = s.list(from).map_err(|e| format!("list: {e:?}"))?;
        all.extend(page.bundles.iter().map(|b| (b.id.to_vec(), String::from(b.name), b.files)));
        if page.next == 0 {
            return Ok(all);
        }
        from = page.next;
    }
}

fn run() -> Result<(), String> {
    let mut all = Store::from(Channel::new(grant(0)));
    let mut reader = Store::from(Channel::new(grant(1)));
    let files: Vec<Vec<u8>> = (2..7).map(provisioned).collect::<Result<_, _>>()?;
    let cut = |bytes: &[u8]| -> Result<Vec<u8>, String> {
        Ok(bytes[..silica_pkg::length(bytes).ok_or("a provisioned manifest is cut short")?].to_vec())
    };
    let (m1, m2) = (cut(&files[0])?, cut(&files[2])?);
    let (s1, s2, sx) = (&files[1][..pkgsig::LEN], &files[3][..pkgsig::LEN], &files[4][..pkgsig::LEN]);
    let (p1, p2) = (Manifest::parse(&m1[..]).map_err(|e| format!("{e:?}"))?, Manifest::parse(&m2[..]).map_err(|e| format!("{e:?}"))?);
    let (id1, id2) = (p1.id().to_vec(), p2.id().to_vec());
    let memory = Memory::new(21).map_err(|_| "no memory for a frame")?;

    if silica_rt::option("again").is_some() {
        // The second boot: what was committed is there, whole; what was
        // removed is not.
        let found = listed(&mut all)?;
        if found.len() != 1 || found[0] != (id2.clone(), String::from("demo-2"), 2) {
            return Err(format!("the second boot lists {:?}", found.iter().map(|b| &b.1).collect::<Vec<_>>()));
        }
        let mut root = Dir::from(Channel::owned(all.open(&id2).map_err(|e| format!("opening demo-2: {e:?}"))?.root));
        whole(&mut root, &p2)?;
        all.verify(&id2).map_err(|e| format!("verify: {e:?}"))?;
        match all.open(&id1) {
            Err(CallError::Error(Error::NotFound)) => {}
            other => return Err(format!("a removed bundle on the second boot: {:?}", other.map(|_| ()))),
        }
        pass("kept_across_boots");
        return Ok(());
    }

    // Nobody the machine knows signed it; and what was signed is not this.
    match begin(&mut all, &memory, &m1, sx) {
        Err(CallError::Error(Error::Unsigned)) => {}
        other => return Err(format!("a bundle signed by an unknown signer: {other:?}")),
    }
    let mut changed = m1.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    match begin(&mut all, &memory, &changed, s1) {
        Err(CallError::Error(Error::Unsigned)) => {}
        other => return Err(format!("a manifest changed after it was signed: {other:?}")),
    }
    match begin(&mut all, &memory, &m1, s2) {
        Err(CallError::Error(Error::Unsigned)) => {}
        other => return Err(format!("a manifest with another bundle's signature: {other:?}")),
    }
    match all.need(0) {
        Err(CallError::Error(Error::NotReady)) => {}
        other => return Err(format!("need with no import begun: {other:?}")),
    }
    if !listed(&mut all)?.is_empty() {
        return Err("refused bundles are listed".into());
    }
    pass("unsigned_refused");

    // Taken in: each file must be the one the manifest names.
    if begin(&mut all, &memory, &m1, s1).map_err(|e| format!("begin: {e:?}"))? != id1 {
        return Err("begin returned another identity".into());
    }
    match all.commit() {
        Err(CallError::Error(Error::NotReady)) => {}
        other => return Err(format!("commit with every file missing: {:?}", other.map(|_| ()))),
    }
    let tool_at = p1.files().position(|f| f.path == "bin/tool").ok_or("demo-1 has no bin/tool")? as u32;
    let mut wrong = content("bin/tool");
    wrong[TOOL / 2] ^= 0x80;
    for (what, data) in [("one bit changed", &wrong[..]), ("cut short", &content("bin/tool")[..TOOL - 1]), ("another file", README)] {
        match put(&mut all, &memory, tool_at, data, 1 << 16) {
            Err(CallError::Error(Error::WrongFile)) => {}
            other => return Err(format!("bin/tool put with {what}: {other:?}")),
        }
    }
    let mut longer = content("bin/tool");
    longer.push(0);
    match put(&mut all, &memory, tool_at, &longer, 1 << 16) {
        Err(CallError::Error(Error::WrongFile)) => {}
        other => return Err(format!("bin/tool put with a byte more: {other:?}")),
    }
    let need = all.need(0).map_err(|e| format!("need: {e:?}"))?;
    if !need.missing || need.index != 0 {
        return Err(format!("after files that were refused, need says {need:?}"));
    }
    let mut put_count = 0;
    let mut from = 0;
    loop {
        let need = all.need(from).map_err(|e| format!("need: {e:?}"))?;
        if !need.missing {
            break;
        }
        let f = p1.file(need.index as usize).ok_or("need names a file the manifest lacks")?;
        put(&mut all, &memory, need.index, &content(f.path), 40_000).map_err(|e| format!("put {}: {e:?}", f.path))?;
        put_count += 1;
        from = need.index + 1;
    }
    // Two files with the same bytes are one in the store.
    if put_count != p1.len() - 1 {
        return Err(format!("{put_count} files were put for a bundle of {} with two alike", p1.len()));
    }
    if all.commit().map_err(|e| format!("commit: {e:?}"))?.id != id1 {
        return Err("commit returned another identity".into());
    }
    if listed(&mut all)? != [(id1.clone(), String::from("demo-1"), p1.len() as u32)] {
        return Err("the bundle taken in is not listed as it is".into());
    }
    pass("import");

    let mut root = Dir::from(Channel::owned(all.open(&id1).map_err(|e| format!("open: {e:?}"))?.root));
    whole(&mut root, &p1)?;
    if names(&mut root)? != ["bin", "empty", "share"] || names(&mut sub(&mut root, "share")?)? != ["doc", "same-a", "same-b"] {
        return Err(format!("the bundle's root lists {:?}", names(&mut root)?));
    }
    for name in ["no such", "..", "bin/tool", "share/doc"] {
        match root.open_file(name, 1) {
            Err(CallError::Error(DirError::NotFound | DirError::InvalidName | DirError::NotAFile)) => {}
            other => return Err(format!("{name} opened in a bundle's root: {:?}", other.map(|_| ()))),
        }
    }
    all.verify(&id1).map_err(|e| format!("verify: {e:?}"))?;
    pass("read");

    // A bundle never changes, whoever holds its directories and whatever
    // rights they ask for.
    denied("create_file in a bundle", root.create_file("x"))?;
    denied("create_dir in a bundle", root.create_dir("x"))?;
    denied("unlink in a bundle", root.unlink("empty"))?;
    denied("rename in a bundle", root.rename("empty", "full"))?;
    denied("sync of a bundle", root.sync())?;
    let mut wide = Dir::from(Channel::owned(root.restrict(0x1f).map_err(|e| format!("restrict: {e:?}"))?.dir));
    denied("unlink through a directory restricted to everything", wide.unlink("empty"))?;
    let mut share = sub(&mut root, "share")?;
    let mut f = File::from(Channel::owned(share.open_file("same-a", 0x1f).map_err(|e| format!("open_file: {e:?}"))?.file));
    denied("a write to a bundle's file", f.write(0, b"x"))?;
    denied("truncating a bundle's file", f.truncate(0))?;
    let mut wide = File::from(Channel::owned(f.restrict(0x1f).map_err(|e| format!("restrict: {e:?}"))?.file));
    denied("a write through a file restricted to everything", wide.write(0, b"x"))?;
    if read_all(&mut share, "same-a")? != SAME {
        return Err("a bundle's file changed".into());
    }
    pass("immutable");

    // The scopes of the store itself.
    denied("begin with read alone", begin(&mut reader, &memory, &m2, s2))?;
    denied("remove with read alone", reader.remove(&id1))?;
    denied("collect with read alone", reader.collect())?;
    denied("commit with read alone", reader.commit())?;
    let mut theirs = Dir::from(Channel::owned(reader.open(&id1).map_err(|e| format!("open with read: {e:?}"))?.root));
    if !read_all(&mut theirs, "empty")?.is_empty() || listed(&mut reader)?.len() != 1 {
        return Err("the read scope does not read".into());
    }
    pass("scopes");

    // A second bundle shares a file: only what the store lacks is put.
    begin(&mut all, &memory, &m2, s2).map_err(|e| format!("begin demo-2: {e:?}"))?;
    let need = all.need(0).map_err(|e| format!("need: {e:?}"))?;
    let lacking = p2.file(need.index as usize).map(|f| f.path);
    if !need.missing || lacking != Some("notes") {
        return Err(format!("of demo-2 the store says it lacks {lacking:?}"));
    }
    put(&mut all, &memory, need.index, NOTES, 1 << 16).map_err(|e| format!("put notes: {e:?}"))?;
    if all.need(0).map_err(|e| format!("need: {e:?}"))?.missing {
        return Err("a file is still missing after it was put".into());
    }
    all.commit().map_err(|e| format!("commit demo-2: {e:?}"))?;
    let mut second = Dir::from(Channel::owned(all.open(&id2).map_err(|e| format!("open demo-2: {e:?}"))?.root));
    whole(&mut second, &p2)?;
    pass("shared_files");

    // A bundle stays open for whoever was given it, whatever other bundles
    // are opened after it: these three have manifests of a megabyte.
    let mut others = Vec::new();
    for n in 0..3 {
        let (m, s) = (provisioned(7 + 2 * n)?, provisioned(8 + 2 * n)?);
        let len = silica_pkg::length(&m).ok_or("a large bundle's manifest says no length")?;
        let id = begin(&mut all, &memory, &m[..len], &s[..pkgsig::LEN]).map_err(|e| format!("begin of a large bundle: {e:?}"))?;
        let need = all.need(0).map_err(|e| format!("need: {e:?}"))?;
        if need.missing {
            put(&mut all, &memory, need.index, &[], 1 << 16).map_err(|e| format!("put of an empty file: {e:?}"))?;
        }
        all.commit().map_err(|e| format!("commit of a large bundle: {e:?}"))?;
        others.push((Dir::from(Channel::owned(all.open(&id).map_err(|e| format!("open of a large bundle: {e:?}"))?.root)), id));
        whole(&mut second, &p2)?;
        names(&mut share)?;
    }
    for (other, id) in &mut others {
        names(other)?;
        all.remove(id).map_err(|e| format!("remove of a large bundle: {e:?}"))?;
    }
    pass("stays_open");

    // Removal: the bundle's directories name nothing; collecting frees
    // what only it named, and nothing another bundle names.
    let mut held =
        File::from(Channel::owned(sub(&mut share, "doc")?.open_file("readme.txt", 1).map_err(|e| format!("open_file: {e:?}"))?.file));
    all.remove(&id1).map_err(|e| format!("remove: {e:?}"))?;
    for (what, r) in [
        ("stat", root.stat().map(|_| ())),
        ("open_dir", root.open_dir("bin", 1).map(|_| ())),
        ("a subdirectory's stat", share.stat().map(|_| ())),
    ] {
        match r {
            Err(CallError::Error(DirError::NotFound)) => {}
            other => return Err(format!("{what} of a removed bundle: {other:?}")),
        }
    }
    match all.open(&id1) {
        Err(CallError::Error(Error::NotFound)) => {}
        other => return Err(format!("opening a removed bundle: {:?}", other.map(|_| ()))),
    }
    let freed = all.collect().map_err(|e| format!("collect: {e:?}"))?;
    if freed.files != 3 || freed.bytes != (README.len() + SAME.len()) as u64 {
        return Err(format!("collect freed {} files of {} bytes", freed.files, freed.bytes));
    }
    if held.read(0, 16).is_ok() {
        return Err("a file of a removed bundle is read after it was collected".into());
    }
    whole(&mut second, &p2)?;
    all.verify(&id2).map_err(|e| format!("verify demo-2: {e:?}"))?;
    if all.collect().map_err(|e| format!("collect: {e:?}"))?.files != 0 {
        return Err("collect freed files a second time".into());
    }
    pass("remove_collect");
    Ok(())
}

fn main(_info: &'static ProcessInfo) -> i64 {
    match run() {
        Ok(()) => {
            println!("PKGCHECK OK");
            0
        }
        Err(e) => {
            println!("ERROR: pkgcheck: {e}");
            1
        }
    }
}
