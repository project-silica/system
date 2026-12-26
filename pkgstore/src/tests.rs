extern crate std;

use super::*;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use silica_formats::pkgsig::sign;
use silica_pkg::pack::{PackInput, encode_pack};
use std::sync::OnceLock;

const SEED: [u8; 32] = [7; 32];

type Files = BTreeMap<(Place, String), usize>;

#[derive(Default)]
struct Sim {
    held: Vec<Vec<u8>>,
    files: Files,
    steps: usize,
    refuse: Option<usize>,
    refused: Option<&'static str>,
    unreadable: Option<String>,
    left: Vec<(Vec<Vec<u8>>, Files)>,
    at_once: usize,
    unsynced: bool,
    said: Vec<String>,
}

impl Sim {
    fn step(&mut self, what: &'static str) -> Result<(), Fault> {
        self.steps += 1;
        if self.refuse == Some(self.steps - 1) {
            self.refused = Some(what);
            return Err(Fault::Io);
        }
        Ok(())
    }

    fn keep(&mut self) {
        self.left.push((self.held.clone(), self.files.clone()));
    }

    fn after(held: Vec<Vec<u8>>, files: Files) -> Sim {
        Sim { held, files, at_once: MOVE, ..Sim::default() }
    }

    fn damage(&mut self, place: Place, name: &str) {
        let at = self.files[&(place, name.to_string())];
        self.held[at][0] ^= 1;
    }
}

impl Volume for Sim {
    type File = usize;

    fn names(&mut self, place: Place) -> Result<Vec<String>, Fault> {
        self.step("names")?;
        Ok(self.files.keys().filter(|k| k.0 == place).map(|k| k.1.clone()).collect())
    }

    fn open(&mut self, place: Place, name: &str) -> Result<usize, Fault> {
        self.step("open")?;
        if self.unreadable.as_deref() == Some(name) {
            return Err(Fault::Io);
        }
        self.files.get(&(place, name.to_string())).copied().ok_or(Fault::NotFound)
    }

    fn size(&mut self, file: &mut usize) -> Result<u64, Fault> {
        self.step("size")?;
        Ok(self.held[*file].len() as u64)
    }

    fn read(&mut self, file: &mut usize, at: u64, len: usize, each: &mut dyn FnMut(&[u8])) -> Result<usize, Fault> {
        self.step("read")?;
        let all = &self.held[*file][at as usize..];
        let n = all.len().min(len).min(self.at_once);
        all[..n].chunks(5).for_each(each);
        Ok(n)
    }

    fn create(&mut self, place: Place, name: &str) -> Result<usize, Fault> {
        self.step("create")?;
        assert!(!self.files.contains_key(&(place, name.to_string())));
        self.held.push(Vec::new());
        self.files.insert((place, name.to_string()), self.held.len() - 1);
        self.keep();
        Ok(self.held.len() - 1)
    }

    fn write(&mut self, file: &mut usize, at: u64, bytes: &[u8]) -> Result<(), Fault> {
        self.step("write")?;
        self.held[*file].truncate(at as usize);
        self.held[*file].extend_from_slice(bytes);
        self.unsynced |= !self.files.iter().any(|(k, f)| k.0 == Place::Bundles && f == file);
        self.keep();
        Ok(())
    }

    fn unlink(&mut self, place: Place, name: &str) -> Result<(), Fault> {
        self.step("unlink")?;
        self.files.remove(&(place, name.to_string())).ok_or(Fault::NotFound)?;
        self.keep();
        Ok(())
    }

    fn rename(&mut self, place: Place, from: &str, to: &str) -> Result<(), Fault> {
        self.step("rename")?;
        assert!(place == Place::Blobs || !self.unsynced, "a bundle is named before its files are kept");
        let f = self.files.remove(&(place, from.to_string())).ok_or(Fault::NotFound)?;
        self.files.insert((place, to.to_string()), f);
        self.keep();
        Ok(())
    }

    fn sync(&mut self, _: Place) -> Result<(), Fault> {
        self.step("sync")?;
        self.unsynced = false;
        let now = self.left.pop();
        self.left.clear();
        self.left.extend(now);
        Ok(())
    }

    fn tell(&mut self, line: Arguments) {
        self.said.push(line.to_string());
    }
}

#[derive(Clone)]
struct Pack(Vec<u8>);

impl PackReader for Pack {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        self.0.as_slice().read_at(offset, dst)
    }
}

type Tested = Store<Sim, Pack>;

fn store(volume: Sim) -> Tested {
    static KEYS: OnceLock<Vec<Keys>> = OnceLock::new();
    let keys = KEYS.get_or_init(|| vec![sign::keys(&[9; 32]), sign::keys(&SEED)]);
    Store::new(volume, keys.clone(), None, Vec::new())
}

fn fresh() -> Tested {
    store(Sim::after(Vec::new(), Files::new()))
}

struct Made {
    manifest: Vec<u8>,
    signature: [u8; pkgsig::LEN],
    files: Vec<Vec<u8>>,
    id: Id,
}

fn made(name: &str, files: &[(&str, &[u8])]) -> Made {
    let entries: Vec<_> = files.iter().map(|(n, b)| (*n, b.len() as u64, silica_pkg::digest(b))).collect();
    let manifest = silica_pkg::build(name, &entries).unwrap();
    let id = silica_pkg::digest(&manifest);
    let signature = sign::sign(&SEED, &id);
    Made { manifest, signature, files: files.iter().map(|f| f.1.to_vec()).collect(), id }
}

fn import(s: &mut Tested, m: &Made) -> Result<(), Error> {
    s.begin(m.manifest.clone(), &m.signature)?;
    let mut from = 0;
    loop {
        let (index, missing) = s.need(from)?;
        if !missing {
            return s.commit().map(|id| assert_eq!(id, m.id));
        }
        let pieces: Vec<_> = m.files[index as usize].chunks(7).collect();
        for (i, p) in pieces.iter().enumerate() {
            s.put(index, p, i + 1 == pieces.len())?;
        }
        from = index + 1;
    }
}

fn listed(s: &mut Tested) -> Vec<Id> {
    let (mut all, mut from) = (Vec::new(), 0);
    loop {
        let (page, next) = s.list(from).unwrap();
        all.extend(page.iter().map(|b| Id::try_from(b.id).unwrap()));
        if next == 0 {
            return all;
        }
        assert!(next > from && page.len() == PAGE);
        from = next;
    }
}

fn three() -> [Made; 3] {
    [
        made("one", &[("bin/a", b"the first program"), ("shared", b"in both")]),
        made("two", &[("bin/b", b"the second"), ("lib/shared", b"in both")]),
        made("three", &[("c", b"only here")]),
    ]
}

fn sound(s: &mut Tested, must: &[Id], when: &str) {
    let all = listed(s);
    for id in &all {
        assert_eq!(s.verify(id), Ok(()), "{when}: a bundle that is listed is not whole");
    }
    for id in must {
        assert!(all.contains(id), "{when}: a bundle that was committed is gone");
    }
}

#[test]
fn nothing_committed_is_lost_when_the_volume_refuses_once() {
    let made = three();
    for refuse in 0.. {
        let mut s = fresh();
        import(&mut s, &made[0]).unwrap();
        import(&mut s, &made[2]).unwrap();
        s = store(Sim::after(s.volume.held, s.volume.files));
        s.volume.refuse = Some(refuse);
        let mut must = vec![made[0].id, made[2].id];
        let _ = s.list(0);
        let _ = s.collect();
        if import(&mut s, &made[1]).is_ok() {
            must.push(made[1].id);
        }
        let _ = s.collect();
        must.retain(|id| *id != made[0].id);
        let removed = s.remove(&made[0].id);
        let _ = s.collect();
        let when = format!("step {refuse} ({:?})", s.volume.refused);
        s.volume.refuse = None;
        if removed.is_err() {
            s.remove(&made[0].id).unwrap();
        }
        sound(&mut s, &must, &when);
        import(&mut s, &made[1]).unwrap();
        s.collect().unwrap();
        must.push(made[1].id);
        sound(&mut s, &must, &when);
        let mut again = store(Sim::after(s.volume.held, s.volume.files));
        sound(&mut again, &must, &format!("{when}, started again"));
        assert_eq!(listed(&mut again).len(), 2, "{when}");
        if s.volume.refused.is_none() {
            assert!(refuse > 50);
            return;
        }
    }
}

#[test]
fn a_bundle_that_cannot_be_read_for_a_while_keeps_its_files_and_comes_back() {
    let made = three();
    for again in [false, true] {
        let mut s = fresh();
        import(&mut s, &made[0]).unwrap();
        import(&mut s, &made[2]).unwrap();
        let root = s.open(&made[0].id).unwrap();
        let (held, files) = (s.volume.held.clone(), s.volume.files.clone());
        s = store(Sim::after(held, files));
        s.volume.unreadable = Some(hex(&made[0].id));
        for _ in 0..3 {
            assert_eq!(listed(&mut s), [made[2].id]);
            assert!(s.named(root).is_none() && s.open(&made[0].id) == Err(Error::NotFound));
            assert_eq!(s.collect(), Err(Error::Io));
        }
        assert_eq!(s.volume.said.len(), 2, "{:?}", s.volume.said);
        if again {
            import(&mut s, &made[0]).unwrap();
            assert_eq!(listed(&mut s), [made[2].id, made[0].id]);
        }
        s.volume.unreadable = None;
        assert!(s.named(root).is_some());
        assert_eq!(listed(&mut s), [made[2].id, made[0].id]);
        sound(&mut s, &[made[0].id], "readable again");
        assert_eq!(s.collect(), Ok((0, 0)));
    }
}

#[test]
fn a_cut_of_the_power_leaves_whole_bundles() {
    let made = three();
    let mut s = fresh();
    import(&mut s, &made[0]).unwrap();
    let mut cuts = 0;
    let mut check = |s: &Tested, must: &[Id]| {
        for (held, files) in &s.volume.left {
            cuts += 1;
            let mut again = store(Sim::after(held.clone(), files.clone()));
            sound(&mut again, must, "after a cut");
            import(&mut again, &made[1]).unwrap();
            again.collect().unwrap();
            sound(&mut again, &[made[1].id], "after a cut");
        }
    };
    s.begin(made[1].manifest.clone(), &made[1].signature).unwrap();
    for (i, bytes) in made[1].files.iter().enumerate() {
        s.put(i as u32, bytes, true).unwrap();
        check(&s, &[made[0].id]);
    }
    s.commit().unwrap();
    check(&s, &[made[0].id, made[1].id]);
    s.remove(&made[0].id).unwrap();
    check(&s, &[made[1].id]);
    s.collect().unwrap();
    check(&s, &[made[1].id]);
    assert!(cuts > 10);
}

#[test]
fn only_what_a_trusted_key_signed_is_taken_in() {
    let m = &three()[0];
    let mut s = fresh();
    let id = silica_pkg::digest(&m.manifest);
    assert_eq!(s.begin(m.manifest.clone(), &sign::sign(&[8; 32], &id)), Err(Error::Unsigned));
    for at in [0, 63, 64, pkgsig::LEN - 1] {
        let mut bad = m.signature;
        bad[at] ^= 1;
        assert_eq!(s.begin(m.manifest.clone(), &bad), Err(Error::Unsigned), "{at}");
    }
    let mut other = m.manifest.clone();
    *other.last_mut().unwrap() ^= 1;
    assert_eq!(s.begin(other, &m.signature), Err(Error::Unsigned));
    let nonsense = b"signed, and no manifest".to_vec();
    let signature = sign::sign(&SEED, &silica_pkg::digest(&nonsense));
    assert_eq!(s.begin(nonsense, &signature), Err(Error::Invalid));
    assert_eq!((s.need(0), s.commit(), s.put(0, b"x", true)), (Err(Error::NotReady), Err(Error::NotReady), Err(Error::NotReady)));
    s.begin(m.manifest.clone(), &sign::sign(&[9; 32], &id)).unwrap();
    s.begin(m.manifest.clone(), &m.signature).unwrap();
    assert!(s.begin(Vec::new(), &m.signature).is_err() && s.need(0) == Err(Error::NotReady));
    let mut keyless = Store::<_, Pack>::new(Sim::default(), Vec::new(), None, Vec::new());
    assert_eq!(keyless.begin(m.manifest.clone(), &m.signature), Err(Error::Unsigned));
}

#[test]
fn a_file_that_is_not_the_one_named_is_refused() {
    let m = &three()[0];
    let mut s = fresh();
    s.begin(m.manifest.clone(), &m.signature).unwrap();
    assert_eq!(s.put(2, b"", true), Err(Error::Invalid));
    assert_eq!(s.put(0, b"the first progra", true), Err(Error::WrongFile));
    assert_eq!(s.put(0, b"the first programs", false), Err(Error::WrongFile));
    assert_eq!(s.put(0, b"the wrong program", true), Err(Error::WrongFile));
    assert_eq!((s.need(0), s.commit()), (Ok((0, true)), Err(Error::NotReady)));
    s.put(0, b"the first", false).unwrap();
    s.put(1, b"in both", true).unwrap();
    assert_eq!(s.put(0, b" program", true), Err(Error::WrongFile));
    assert_eq!(s.need(0), Ok((0, true)));
    s.put(0, b"the first", false).unwrap();
    s.collect().unwrap();
    s.put(0, b" program", true).unwrap();
    assert_eq!((s.need(0), s.need(1)), (Ok((2, false)), Ok((2, false))));
    s.commit().unwrap();
    assert_eq!((s.verify(&m.id), s.commit()), (Ok(()), Err(Error::NotReady)));
    assert_eq!((s.verify(&[1; 32]), s.verify(&m.id[..31])), (Err(Error::NotFound), Err(Error::NotFound)));
}

#[test]
fn damage_is_found_and_freeing_takes_only_what_is_not_named() {
    let made = three();
    let mut s = fresh();
    for m in &made {
        import(&mut s, m).unwrap();
    }
    s.volume.at_once = 3;
    sound(&mut s, &made.each_ref().map(|m| m.id), "in small pieces");
    assert_eq!(s.collect(), Ok((0, 0)));
    s.remove(&made[0].id).unwrap();
    assert_eq!(s.collect(), Ok((1, 17)));
    sound(&mut s, &[made[1].id, made[2].id], "one removed");
    s.volume.damage(Place::Blobs, &hex(&silica_pkg::digest(b"in both")));
    assert_eq!((s.verify(&made[1].id), s.verify(&made[2].id)), (Err(Error::Corrupt), Ok(())));
    s.volume.damage(Place::Bundles, &hex(&made[2].id));
    let of = |m: &Made| (Place::Bundles, hex(&m.id));
    let two = s.volume.files[&of(&made[1])];
    s.volume.files.insert(of(&made[0]), two);
    let mut s = store(Sim::after(s.volume.held, s.volume.files));
    assert_eq!(listed(&mut s), [made[1].id]);
    assert!(s.volume.said[0].contains("is left out"));
}

fn walk(s: &mut Tested, badge: u64, path: &str, out: &mut Vec<String>) {
    let at = s.named(badge).unwrap();
    let mut cursor = 0;
    let mut names = Vec::new();
    loop {
        let (page, next) = s.entries(at, cursor).unwrap();
        assert!(page.iter().map(|e| e.name.len() + 28).sum::<usize>() <= 2400);
        names.extend(page.iter().map(|e| String::from(e.name)));
        if next == 0 {
            break;
        }
        assert!(next > cursor);
        cursor = next;
    }
    for name in names {
        match s.find(at, &name) {
            Ok(Found::Dir(d)) => walk(s, d, &format!("{path}{name}/"), out),
            Ok(Found::Blob(b)) => {
                let f = s.volume.open(Place::Blobs, &b).unwrap();
                assert_eq!(s.volume.held[f], format!("{path}{name}").as_bytes());
                out.push(format!("{path}{name}"));
            }
            _ => panic!("{path}{name}"),
        }
    }
    assert!(matches!(s.find(at, "absent"), Err(DirError::NotFound)));
}

#[test]
fn a_bundle_is_read_as_the_directories_it_names() {
    let mut want: Vec<String> = (0..300).map(|i| format!("lib/{}/{i:03}-{}", i / 100, "n".repeat(i % 60))).collect();
    want.push("app".into());
    want.sort();
    let files: Vec<_> = want.iter().map(|p| (p.as_str(), p.as_bytes())).collect();
    let big = made("big", &files);
    let mut s = fresh();
    import(&mut s, &big).unwrap();
    let root = s.open(&big.id).unwrap();
    let mut got = Vec::new();
    walk(&mut s, root, "", &mut got);
    got.sort();
    assert!(got == want);
    for wrong in [root ^ 1, root ^ 1 << FIRST_SHIFT, root ^ 1 << TAG_SHIFT, root | 0x3ff] {
        assert!(s.named(wrong).is_none(), "{wrong:x}");
    }
    let like = |id: Id| Bundle { id, name: String::new(), files: 0, bytes: 0, manifest: 0 };
    let mut same_tag = big.id;
    same_tag[31] ^= 1;
    s.bundles().unwrap().push(like(same_tag));
    assert!(s.named(root).is_none());
    s.bundles().unwrap().pop();
    assert!(s.named(root).is_some());
    s.remove(&big.id).unwrap();
    assert!(s.views.iter().all(|v| v.manifest.is_none()));
    assert!(s.named(root).is_none() && s.open(&big.id) == Err(Error::NotFound));
}

#[test]
fn many_bundles_are_listed_once_each_and_stay_open() {
    let mut s = fresh();
    let mut ids: Vec<Id> = Vec::new();
    for i in 0..KEPT + 6 {
        let m = made(&format!("b{i}"), &[("f", b"the same file")]);
        import(&mut s, &m).unwrap();
        ids.push(m.id);
    }
    assert_eq!(s.volume.files.keys().filter(|k| k.0 == Place::Blobs).count(), 1);
    assert_eq!(listed(&mut s), ids);
    assert!(s.list(u32::MAX).unwrap().0.is_empty());
    let roots: Vec<u64> = ids.iter().map(|id| s.open(id).unwrap()).collect();
    for _ in 0..2 {
        for (root, id) in roots.iter().zip(&ids) {
            let at = s.named(*root).unwrap();
            assert!(s.views[at.0].id == *id && s.views.len() <= KEPT);
        }
    }
    let m = made("b0", &[("f", b"the same file")]);
    import(&mut s, &m).unwrap();
    assert_eq!(listed(&mut s).len(), ids.len());
}

fn packed(made: &[Made]) -> Pack {
    let files: Vec<Vec<&[u8]>> = made.iter().map(|m| m.files.iter().map(Vec::as_slice).collect()).collect();
    let inputs: Vec<_> = made.iter().zip(&files).map(|(m, files)| PackInput { manifest: &m.manifest, sig: &m.signature, files }).collect();
    Pack(encode_pack(&inputs).unwrap())
}

#[test]
fn the_systems_own_bundles_are_checked_and_cannot_be_removed() {
    let made = three();
    let keys = [sign::keys(&SEED)];
    let pack = packed(&made[..2]);
    let load = |pack: &Pack, keys: &[Keys]| system_bundles(pack, keys, &mut |_| ());
    assert!(load(&pack, &[]).is_empty() && load(&pack, &[sign::keys(&[8; 32])]).is_empty());
    assert!(load(&Pack(pack.0[..pack.0.len() - 1].to_vec()), &keys).is_empty());
    let at = pack.0.windows(9).position(|w| w == b"the first").unwrap();
    let mut bad = pack.clone();
    bad.0[at] ^= 1;
    let left = load(&bad, &keys);
    assert!(left.len() == 1 && left[0].id == made[1].id);

    let system = load(&pack, &keys);
    let mut s = Store::new(Sim::after(Vec::new(), Files::new()), keys.to_vec(), Some(pack), system);
    import(&mut s, &made[0]).unwrap();
    import(&mut s, &made[2]).unwrap();
    assert_eq!(listed(&mut s), made.each_ref().map(|m| m.id));
    assert_eq!((s.trust(&made[0].id), s.trust(&made[2].id), s.trust(&[0; 32])), (Ok(true), Ok(false), Err(Error::NotFound)));
    assert_eq!(s.remove(&made[0].id), Err(Error::Protected));
    sound(&mut s, &[made[0].id, made[1].id, made[2].id], "with the system's");
    let root = s.open(&made[0].id).unwrap();
    let root = s.named(root).unwrap();
    let Ok(Found::Dir(bin)) = s.find(root, "bin") else { panic!() };
    let bin = s.named(bin).unwrap();
    let Ok(Found::SystemFile(badge)) = s.find(bin, "a") else { panic!() };
    let (bundle, file, span) = s.system_file(badge).unwrap();
    assert_eq!((bundle, file, badge & OWN), (0, 0, 0));
    assert_eq!(s.pack.as_ref().unwrap().0[span.offset..][..span.len], *b"the first program");
    for wrong in [badge + 2, badge | 2 << 32, badge | 0xffff_ffff] {
        assert!(s.system_file(wrong).is_none(), "{wrong:x}");
    }
    s.pack = Some(bad);
    assert_eq!(s.verify(&made[0].id), Err(Error::Corrupt));
    s.volume.refuse = Some(s.volume.steps);
    s.bundles = None;
    assert_eq!(s.list(0).unwrap().0.len(), 2);
}
