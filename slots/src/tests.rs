extern crate std;

use super::*;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use core::cell::{Cell, RefCell};
use silica_formats::gpt::Part;
use silica_formats::slots::{COPIES, DATA_GUID, MIB, MIN_DATA, SLOT_GUID, STATE_GUID};
use std::vec::IntoIter;

const SEED: [u8; 32] = [7; 32];
const GUID: [u8; 16] = [3; 16];
const ESP_BYTES: u64 = 3 * PAGE;
const SIZES: [u64; 2] = [512, 4096];

type Image = BTreeMap<u64, Vec<u8>>;

#[derive(Clone)]
enum Done {
    Wrote(u64, Vec<u8>),
    Flushed,
}

#[derive(Default)]
struct Media {
    block: u64,
    blocks: u64,
    image: Image,
    done: Vec<Done>,
    fails_after: Option<usize>,
}

impl Media {
    fn new(block: u64, blocks: u64) -> Media {
        Media { block, blocks, ..Media::default() }
    }

    fn put(&mut self, lba: u64, bytes: &[u8]) {
        put(&mut self.image, self.block, lba, bytes);
    }
}

fn put(image: &mut Image, block: u64, lba: u64, bytes: &[u8]) {
    for (b, lba) in bytes.chunks(block as usize).zip(lba..) {
        let mut whole = vec![0; block as usize];
        whole[..b.len()].copy_from_slice(b);
        if whole.iter().all(|x| *x == 0) {
            image.remove(&lba);
        } else {
            image.insert(lba, whole);
        }
    }
}

fn get(image: &Image, block: u64, lba: u64, len: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for lba in lba..lba + len.div_ceil(block) {
        match image.get(&lba) {
            Some(b) => out.extend_from_slice(b),
            None => out.resize(out.len() + block as usize, 0),
        }
    }
    out.truncate(len as usize);
    out
}

#[derive(Clone)]
struct Bench {
    disks: Rc<RefCell<BTreeMap<u32, Media>>>,
    buf: Rc<RefCell<Vec<u8>>>,
    said: Rc<RefCell<Vec<String>>>,
    random: Rc<Cell<u8>>,
}

struct Drive {
    id: u32,
    bench: Bench,
}

impl Drive {
    fn with<R>(&self, f: impl FnOnce(&mut Media, &mut [u8]) -> Result<R, Error>) -> Result<R, Error> {
        f(self.bench.disks.borrow_mut().get_mut(&self.id).ok_or(Error::Io)?, &mut self.bench.buf.borrow_mut())
    }

    fn change(&self, f: impl FnOnce(&Media, &[u8]) -> Result<Done, Error>) -> Result<(), Error> {
        self.with(|m, buf| {
            if m.fails_after == Some(0) {
                return Err(Error::Io);
            }
            m.fails_after = m.fails_after.map(|n| n - 1);
            let done = f(m, buf)?;
            if let Done::Wrote(lba, bytes) = &done {
                m.put(*lba, bytes);
            }
            m.done.push(done);
            Ok(())
        })
    }
}

impl Disk for Drive {
    fn id(&self) -> u32 {
        self.id
    }

    fn block(&self) -> u64 {
        self.with(|m, _| Ok(m.block)).unwrap()
    }

    fn blocks(&self) -> u64 {
        self.with(|m, _| Ok(m.blocks)).unwrap()
    }

    fn read(&mut self, lba: u64, n: u64) -> Result<(), Error> {
        self.with(|m, buf| {
            if n * m.block > MOVE || lba + n > m.blocks {
                return Err(Error::Io);
            }
            buf[..(n * m.block) as usize].copy_from_slice(&get(&m.image, m.block, lba, n * m.block));
            Ok(())
        })
    }

    fn write(&mut self, lba: u64, n: u64) -> Result<(), Error> {
        self.change(|m, buf| {
            if n * m.block > MOVE || lba + n > m.blocks {
                return Err(Error::Io);
            }
            Ok(Done::Wrote(lba, buf[..(n * m.block) as usize].to_vec()))
        })
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.change(|_, _| Ok(Done::Flushed))
    }
}

impl Machine for Bench {
    type Disk = Drive;

    fn disks(&self) -> Vec<u32> {
        self.disks.borrow().keys().copied().collect()
    }

    fn open(&self, id: u32) -> Option<Drive> {
        self.disks.borrow().contains_key(&id).then(|| Drive { id, bench: self.clone() })
    }

    fn get(&self, at: u64, out: &mut [u8]) {
        out.copy_from_slice(&self.buf.borrow()[at as usize..][..out.len()]);
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        self.buf.borrow_mut()[at as usize..][..bytes.len()].copy_from_slice(bytes);
    }

    fn random(&self, out: &mut [u8]) {
        self.random.set(self.random.get() + 1);
        out.fill(self.random.get());
    }

    fn say(&self, line: core::fmt::Arguments<'_>) {
        self.said.borrow_mut().push(line.to_string());
    }
}

impl Bench {
    fn new(disks: impl IntoIterator<Item = Media>) -> Bench {
        Bench {
            disks: Rc::new(RefCell::new((1..).zip(disks).collect())),
            buf: Rc::new(RefCell::new(vec![0xEE; MOVE as usize])),
            said: Rc::default(),
            random: Rc::default(),
        }
    }

    fn slots(&self, slot: u8, trial: bool) -> Slots<Bench> {
        Slots::new(self.clone(), Some(Booted { slot, trial, disk: GUID }), Some(bootsig::sign::keys(&SEED)))
    }

    fn media<R>(&self, id: u32, f: impl FnOnce(&mut Media) -> R) -> R {
        f(self.disks.borrow_mut().get_mut(&id).unwrap())
    }

    fn done(&self, id: u32) -> Vec<Done> {
        self.media(id, |m| core::mem::take(&mut m.done))
    }

    fn said(&self, what: &str) -> bool {
        self.said.borrow().iter().any(|l| l.contains(what))
    }
}

fn system(epoch: u64, kernel: usize) -> Vec<u8> {
    let kernel: Vec<u8> = (0..kernel).map(|i| (i as u64 * 31 + epoch) as u8 | 1).collect();
    let (archive, cmdline) = (vec![epoch as u8 | 0x80; 9000], b"quiet".to_vec());
    let layout = Layout::new(bootsig::LEN as u64, kernel.len() as u64, archive.len() as u64, cmdline.len() as u64).unwrap();
    let signature = bootsig::sign::sign(&SEED, epoch, &kernel, &archive, &cmdline);
    let mut image = vec![0; layout.total as usize];
    image[..slots::HEADER].copy_from_slice(&layout.header());
    for (at, piece) in
        [(layout.signature.0, &signature[..]), (layout.kernel.0, &kernel), (layout.archive.0, &archive), (layout.cmdline.0, &cmdline)]
    {
        image[at as usize..][..piece.len()].copy_from_slice(piece);
    }
    image
}

fn plan(block: u64) -> (u64, Plan) {
    let blocks = Plan::disk_blocks(block, ESP_BYTES / block, MIB, MIN_DATA);
    (blocks, Plan::new(block, blocks, ESP_BYTES / block, MIB).unwrap())
}

fn installed(block: u64, state: State, systems: [Option<&[u8]>; 2]) -> Media {
    installed_as(GUID, block, state, systems)
}

fn installed_as(disk: [u8; 16], block: u64, state: State, systems: [Option<&[u8]>; 2]) -> Media {
    let (blocks, plan) = plan(block);
    let mut m = Media::new(block, blocks);
    let part = |kind, (first, last)| Part { kind, id: [1; 16], first, last, name: "" };
    let mut table = [0; gpt::TABLE];
    let parts = [
        part(gpt::ESP, plan.esp),
        part(STATE_GUID, plan.state),
        part(SLOT_GUID, plan.slots[0]),
        part(SLOT_GUID, plan.slots[1]),
        part(DATA_GUID, plan.data),
    ];
    gpt::write_entries(&parts, &mut table);
    let mut header = vec![0; block as usize];
    gpt::write_header(&mut header, blocks, &disk, &table, false);
    m.put(1, &header);
    m.put(2, &table);
    gpt::write_header(&mut header, blocks, &disk, &table, true);
    m.put(blocks - 1, &header);
    m.put(blocks - 1 - gpt::table_blocks(block as usize), &table);
    m.put(plan.esp.0, &vec![0xE5; ESP_BYTES as usize]);
    m.put(plan.state.0 + COPIES[0] / block, &state.encode());
    for (slot, system) in plan.slots.iter().zip(systems) {
        m.put(slot.0, system.unwrap_or(&[]));
    }
    m
}

fn whole(image: &Image, block: u64, first: u64) -> Option<u64> {
    let l = Layout::parse(&get(image, block, first, slots::HEADER as u64))?;
    let piece = |(at, n): (u64, u64)| get(image, block, first + at / block, n);
    let s = bootsig::statement(&bootsig::sign::keys(&SEED), &piece(l.signature)).ok()?;
    let same = [(s.kernel, l.kernel), (s.archive, l.archive), (s.cmdline, l.cmdline)]
        .iter()
        .all(|(signed, at)| signed.len == at.1 && signed.hash == Blake2s::new().update(&piece(*at)).finish());
    same.then_some(s.epoch)
}

fn states(image: &Image, block: u64) -> Option<State> {
    let at = plan(block).1.state.0;
    State::pick(COPIES.map(|c| State::decode(&get(image, block, at + c / block, slots::STATE as u64)))).0
}

fn boots(image: &Image, block: u64) -> Option<(u8, u64)> {
    let slot = states(image, block)?.boot().slot;
    whole(image, block, plan(block).1.slots[slot as usize].0).map(|epoch| (slot, epoch))
}

fn after_a_cut(before: &Image, block: u64, done: &[Done], mut look: impl FnMut(&Image)) {
    let mut kept = before.clone();
    let mut lost: Vec<(u64, &[u8])> = Vec::new();
    let mut luck = 1u64;
    for d in done {
        match d {
            Done::Flushed => {
                for (lba, b) in lost.drain(..) {
                    put(&mut kept, block, lba, b);
                }
            }
            Done::Wrote(lba, bytes) => lost.extend(bytes.chunks(block as usize).zip(*lba..).map(|(b, lba)| (lba, b))),
        }
        for round in 0..4u64 {
            let mut image = kept.clone();
            for (lba, b) in &lost {
                luck = luck.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                if round == 0 || round > 1 && luck >> 63 == 0 {
                    put(&mut image, block, *lba, b);
                }
            }
            look(&image);
            if lost.is_empty() {
                break;
            }
        }
    }
}

fn pieces(bytes: &[u8], most: usize) -> IntoIter<(u64, Vec<u8>)> {
    let pieces: std::vec::Vec<_> = bytes.chunks(most).zip((0..).step_by(most)).map(|(b, at)| (at, b.to_vec())).collect();
    pieces.into_iter()
}

fn send(slots: &mut Slots<Bench>, bytes: &[u8]) -> Result<(), Error> {
    slots.begin(bytes.len() as u64)?;
    for (at, piece) in pieces(bytes, 5 * PAGE as usize) {
        slots.write(at, piece.len() as u64, || Ok(|at: u64, out: &mut [u8]| out.copy_from_slice(&piece[at as usize..][..out.len()])))?;
    }
    Ok(())
}

#[test]
fn an_update_cut_off_at_any_moment_leaves_the_system_or_its_whole_successor() {
    let (now, before, next) = (system(5, 30_000), system(4, 20_000), system(6, 40_000));
    for block in SIZES {
        for state in [State::FIRST, State::FIRST.try_other()] {
            let bench = Bench::new([installed(block, state, [Some(&now), Some(&before)])]);
            let image = bench.media(1, |m| m.image.clone());
            let mut slots = bench.slots(0, false);
            send(&mut slots, &next).unwrap();
            let sent = bench.done(1);
            assert_eq!(slots.commit(), Ok(6));
            let committed = bench.done(1);
            let old = if state.trial.is_some() { (1, 4) } else { (0, 5) };
            after_a_cut(&image, block, &sent, |i| {
                let found = boots(i, block);
                assert!(found == Some((0, 5)) || found == Some(old), "{found:?} boots after a cut of the transfer");
            });
            let all = [sent, committed].concat();
            after_a_cut(&image, block, &all, |i| {
                let found = boots(i, block);
                assert!([Some(old), Some((0, 5)), Some((1, 6))].contains(&found), "{found:?} boots after a cut of the commit");
            });
            assert!(matches!(all.last(), Some(Done::Flushed)), "what is answered for is on the disk");
            assert_eq!(bench.media(1, |m| boots(&m.image, block)), Some((1, 6)));
            assert!(bench.said("an update of epoch 6 is in slot 1"));
        }
    }
}

#[test]
fn a_system_that_is_not_signed_is_older_or_is_damaged_is_never_tried() {
    let (now, next) = (system(5, 30_000), system(6, 30_000));
    let l = Layout::parse(&next).unwrap();
    let mut bad: Vec<(Vec<u8>, Error)> = vec![(system(4, 100), Error::TooOld)];
    for (at, why) in [
        (0, Error::Invalid),
        (16, Error::Invalid),
        (l.signature.0, Error::Unsigned),
        (l.signature.0 + l.signature.1 - 1, Error::Unsigned),
        (l.kernel.0, Error::Unsigned),
        (l.kernel.0 + l.kernel.1 - 1, Error::Unsigned),
        (l.archive.0, Error::Unsigned),
        (l.cmdline.0, Error::Unsigned),
        (24, Error::Unsigned),
    ] {
        let mut b = next.clone();
        b[at as usize] ^= 1;
        bad.push((b, why));
    }
    bad.push((next[..l.archive.0 as usize].to_vec(), Error::Invalid));
    for (image, why) in bad {
        let bench = Bench::new([installed(512, State::FIRST, [Some(&now), None])]);
        let mut slots = bench.slots(0, false);
        send(&mut slots, &image).unwrap();
        assert_eq!(slots.commit(), Err(why));
        let first = plan(512).1.slots[1].0;
        bench.media(1, |m| {
            assert_eq!((states(&m.image, 512), boots(&m.image, 512)), (Some(State::FIRST), Some((0, 5))), "{why:?}");
            assert!(!m.image.contains_key(&first), "{why:?}: its header is gone");
        });
        assert_eq!(slots.commit(), Err(Error::NotReady), "a refused update is over");
        assert!(slots.revert().is_err(), "{why:?}: it cannot be reached by going back");
    }
}

#[test]
fn an_update_is_taken_in_order_whole_and_only_as_long_as_was_said() {
    let (now, next) = (system(5, 9000), system(5, 9000));
    let bench = Bench::new([installed(512, State::FIRST, [Some(&now), None])]);
    let mut slots = bench.slots(0, false);
    let zeros = || Ok(|_: u64, out: &mut [u8]| out.fill(0));
    assert_eq!(slots.write(0, PAGE, zeros), Err(Error::NotReady));
    assert_eq!(slots.begin(PAGE - 1), Err(Error::Invalid));
    assert_eq!(slots.begin(MIB + 1), Err(Error::TooLarge));
    assert_eq!(slots.write(0, PAGE, zeros), Err(Error::NotReady), "a refused beginning begins nothing");
    slots.begin(MIB).unwrap();
    slots.begin(PAGE + 10).unwrap();
    bench.done(1);
    for (at, len) in [(PAGE, 10), (0, 0), (0, 10), (0, PAGE + 11), (0, 2 * PAGE), (u64::MAX, PAGE)] {
        assert_eq!(slots.write(at, len, zeros), Err(Error::Invalid), "{len} at {at}");
    }
    let unreadable = || if true { Err(Error::Invalid) } else { zeros() };
    assert_eq!(slots.write(0, PAGE, unreadable), Err(Error::Invalid));
    assert!(bench.done(1).is_empty(), "nothing of it was written");
    slots.write(0, PAGE, zeros).unwrap();
    assert_eq!(slots.commit(), Err(Error::NotReady));
    assert_eq!(slots.write(0, PAGE, zeros), Err(Error::Invalid), "a piece is taken once");
    slots.write(PAGE, 10, zeros).unwrap();
    assert_eq!(slots.commit(), Err(Error::Invalid), "zeros are no system");
    send(&mut slots, &next).unwrap();
    assert_eq!(slots.commit(), Ok(5), "the same epoch again is no step back");
}

#[test]
fn a_write_the_disk_refuses_ends_the_update_and_the_system_still_boots() {
    let (now, next) = (system(5, 9000), system(6, 9000));
    let bench = Bench::new([installed(4096, State::FIRST.try_other(), [Some(&now), Some(&now)])]);
    let mut slots = bench.slots(0, false);
    send(&mut slots, &next).unwrap();
    slots.commit().unwrap();
    let changes = bench.done(1).len();
    assert!(changes > 6);
    for fails in 0..changes {
        let bench = Bench::new([installed(4096, State::FIRST.try_other(), [Some(&now), Some(&now)])]);
        bench.media(1, |m| m.fails_after = Some(fails));
        let mut slots = bench.slots(0, false);
        assert_eq!(send(&mut slots, &next).and_then(|()| slots.commit()), Err(Error::Io), "change {fails} fails");
        assert!(bench.media(1, |m| boots(&m.image, 4096)).is_some(), "change {fails} fails");
        assert_eq!(slots.commit(), Err(Error::NotReady));
        bench.media(1, |m| m.fails_after = None);
        if slots.status().unwrap().state.trial.is_none() {
            assert_eq!(send(&mut slots, &next).and_then(|()| slots.commit()), Ok(6), "the disk is well again");
        }
    }
}

#[test]
fn a_trial_ends_when_the_system_is_up_and_a_cut_leaves_it_on_trial_or_done() {
    let (old, new) = (system(5, 9000), system(6, 9000));
    let trial = State::FIRST.try_other().boot().write.unwrap();
    for block in SIZES {
        let bench = Bench::new([installed(block, trial, [Some(&old), Some(&new)])]);
        let image = bench.media(1, |m| m.image.clone());
        let mut slots = bench.slots(1, true);
        assert_eq!(slots.begin(PAGE), Err(Error::NotReady), "a system on trial replaces nothing");
        assert_eq!(slots.revert(), Err(Error::NotReady));
        assert!(bench.done(1).is_empty());
        slots.settle();
        let done = bench.done(1);
        assert!(bench.said("slot 1 is the system from now on"));
        after_a_cut(&image, block, &done, |i| assert_eq!(boots(i, block), Some((1, 6))));
        let s = bench.media(1, |m| states(&m.image, block)).unwrap();
        assert_eq!((s.active, s.trial), (1, None));
        slots.settle();
        assert!(bench.done(1).is_empty(), "it is settled once");
        assert_eq!(slots.revert(), Err(Error::TooOld), "there is no way back to an older epoch");
        assert!(bench.done(1).is_empty());
    }
}

#[test]
fn going_back_puts_the_other_system_on_trial() {
    let (now, before) = (system(5, 9000), system(5, 20_000));
    let state = State { generation: 8, active: 1, trial: None, tries: 0 };
    for block in SIZES {
        let bench = Bench::new([installed(block, state, [Some(&before), Some(&now)])]);
        let image = bench.media(1, |m| m.image.clone());
        assert_eq!(bench.slots(0, false).revert(), Err(Error::NotReady), "the system that runs is not the one the disk names");
        assert_eq!(bench.slots(0, false).begin(PAGE), Err(Error::NotReady));
        assert!(bench.done(1).is_empty());
        bench.slots(1, false).revert().unwrap();
        let done = bench.done(1);
        after_a_cut(&image, block, &done, |i| assert!(matches!(boots(i, block), Some((0 | 1, 5)))));
        assert!(matches!(done.last(), Some(Done::Flushed)));
        assert_eq!(bench.media(1, |m| states(&m.image, block)), Some(state.try_other()));
        bench.media(1, |m| m.put(plan(block).1.slots[0].0, &[0; 48]));
        assert_eq!(bench.slots(1, false).revert(), Err(Error::NotReady), "there is no system to go back to");
        let long = system(5, MIB as usize);
        let spilt = Bench::new([installed(block, State::FIRST, [Some(&now), Some(&long)])]);
        assert_eq!(spilt.slots(0, false).revert(), Err(Error::Invalid), "it is longer than its slot");
    }
}

#[test]
fn a_system_whose_disk_comes_late_is_settled_when_it_comes() {
    let (old, new) = (system(5, 9000), system(6, 9000));
    let trial = State::FIRST.try_other();
    let bench = Bench::new([]);
    let mut slots = bench.slots(1, true);
    slots.settle();
    assert_eq!(slots.status().err(), Some(Error::NotInstalled));
    let mut disk = installed(512, trial, [Some(&old), Some(&new)]);
    disk.fails_after = Some(0);
    bench.disks.borrow_mut().insert(9, disk);
    slots.settle();
    assert!(bench.said("ERROR: slots: the boot state cannot be written: the trial goes on"));
    assert_eq!(bench.media(9, |m| states(&m.image, 512)), Some(trial));
    bench.media(9, |m| m.fails_after = None);
    slots.settle();
    assert_eq!(bench.media(9, |m| states(&m.image, 512)), trial.healthy());
}

#[test]
fn coming_up_changes_nothing_when_no_trial_is_on() {
    let now = system(5, 9000);
    let bench = Bench::new([installed(512, State::FIRST, [Some(&now), Some(&now)])]);
    bench.slots(0, false).settle();
    assert!(bench.said("the system came up on slot 0"));
    bench.slots(1, true).settle();
    assert!(bench.said("no longer has slot 1 on trial"));
    let mut unknown = Slots::new(bench.clone(), None, None);
    unknown.settle();
    assert_eq!(unknown.status().err(), Some(Error::NotInstalled));
    assert!(bench.done(1).is_empty());
}

#[test]
fn the_state_told_is_that_of_the_disk() {
    let (now, before) = (system(5, 9000), system(4, 20_000));
    let state = State::FIRST.try_other();
    let bench = Bench::new([Media::new(512, 100), installed(512, state, [Some(&now), Some(&before)])]);
    let told = |slots: &mut Slots<Bench>| {
        let s = slots.status().unwrap();
        (s.running, s.state, s.slots.map(|s| (s.system, s.epoch, s.bytes, s.size)))
    };
    let (a, b) = (now.len() as u64, before.len() as u64);
    let mut slots = bench.slots(0, false);
    assert_eq!(told(&mut slots), (0, state, [(true, 5, a, MIB), (true, 4, b, MIB)]));
    slots.begin(PAGE).unwrap();
    assert_eq!(told(&mut slots).2[1], (false, 0, 0, MIB));
    let mut unsigned = Slots::new(bench.clone(), Some(Booted { slot: 0, trial: false, disk: GUID }), None);
    assert!(unsigned.status().is_err(), "without its keys no system can be told from another");
}

#[test]
fn two_disks_that_claim_to_be_the_one_booted_from_are_both_left_alone() {
    let now = system(5, 9000);
    let bench = Bench::new([installed(512, State::FIRST, [Some(&now), None]), installed(512, State::FIRST, [Some(&now), None])]);
    let mut slots = bench.slots(0, false);
    assert_eq!(slots.begin(PAGE), Err(Error::NotInstalled));
    assert_eq!(slots.install(2, true), Err(Error::NotInstalled));
    assert!(bench.said("neither is written"));
    assert!(bench.done(1).is_empty() && bench.done(2).is_empty());
}

fn tables(image: &Image, block: u64, blocks: u64) -> Vec<(u8, Option<u64>)> {
    let mut found = Vec::new();
    for at in [1, blocks - 1] {
        let Ok(Some(header)) = gpt::header_at(&get(image, block, at, block), blocks, at, gpt::crc32_update) else { continue };
        let table = get(image, block, header.entries_at, header.entries_len() as u64);
        let Ok(parts) = gpt::entries(&header, &table, gpt::crc32_update) else { continue };
        let parts: Vec<_> = parts.map(|e| (*e.kind, e.first)).collect();
        assert_eq!(parts.iter().map(|p| p.0).collect::<Vec<_>>(), [gpt::ESP, STATE_GUID, SLOT_GUID, SLOT_GUID, DATA_GUID]);
        assert_eq!(get(image, block, parts[0].1, ESP_BYTES), vec![0xE5; ESP_BYTES as usize]);
        let state = State::pick(COPIES.map(|c| State::decode(&get(image, block, parts[1].1 + c / block, slots::STATE as u64)))).0;
        let slot = state.expect("a table is on the disk only when its state is").boot().slot;
        found.push((slot, whole(image, block, parts[2 + slot as usize].1)));
    }
    found
}

#[test]
fn installing_over_a_system_leaves_the_old_one_nothing_or_the_new_one_at_any_moment() {
    let (now, old) = (system(5, 30_000), system(4, 20_000));
    let last = State { generation: 9, active: 1, trial: None, tries: 0 };
    for block in SIZES {
        let (blocks, plan) = plan(block);
        let mut target = installed_as([8; 16], block, last, [Some(&old), Some(&old)]);
        target.put(plan.data.0, &[0xDA; 4096]);
        target.put(plan.state.0 + COPIES[1] / block, &last.encode());
        let before = target.image.clone();
        assert_eq!(tables(&before, block, blocks), [(1, Some(4)); 2]);
        let bench = Bench::new([installed(block, State::FIRST, [Some(&now), None]), target]);
        let mut slots = bench.slots(0, false);
        slots.install(2, true).unwrap();
        assert!(bench.done(1).is_empty(), "the disk installed from is only read");
        let done = bench.done(2);
        after_a_cut(&before, block, &done, |i| {
            let found = tables(i, block, blocks);
            assert!(found.iter().all(|f| [(1, Some(4)), (0, Some(5))].contains(f)), "{found:?} after a cut");
        });
        assert!(matches!(done.last(), Some(Done::Flushed)));
        bench.media(2, |m| {
            assert_eq!(tables(&m.image, block, blocks), [(0, Some(5)); 2]);
            assert_eq!(states(&m.image, block), Some(State::FIRST));
            assert!(!m.image.contains_key(&plan.slots[1].0), "the second slot is empty");
            assert!(!m.image.contains_key(&plan.data.0), "no volume of before is found");
        });
    }
}

#[test]
fn a_disk_that_holds_something_or_cannot_hold_the_system_is_not_installed_on() {
    let now = system(5, 9000);
    let (blocks, _) = plan(512);
    let mut used = Media::new(512, blocks);
    used.put(LOOKED_AT / 512 - 1, &[1]);
    let bench = Bench::new([
        installed(512, State::FIRST, [Some(&now), None]),
        used,
        Media::new(512, blocks - MIB / 512),
        Media::new(4096, blocks),
        Media::new(512, 1),
        Media::new(512, blocks),
    ]);
    let mut slots = bench.slots(0, false);
    for (id, erase, why) in [
        (1, true, Error::NotBlank),
        (2, false, Error::NotBlank),
        (3, true, Error::TooSmall),
        (4, true, Error::Unlike),
        (5, true, Error::TooSmall),
        (77, true, Error::NotBlank),
    ] {
        assert_eq!(slots.install(id, erase), Err(why), "disk {id}");
        assert!(bench.said(&alloc::format!("disk {id:#x} was not installed: {why:?}")));
    }
    for id in 1..=6 {
        assert!(bench.done(id).is_empty(), "disk {id} was written");
    }
    let mut header = now[..slots::HEADER].to_vec();
    header[32..40].copy_from_slice(&MIB.to_le_bytes());
    let first = plan(512).1.slots[0].0;
    bench.media(1, |m| m.put(first, &header));
    assert_eq!(slots.install(6, true), Err(Error::TooSmall), "it says it is longer than its slot");
    assert!(bench.done(6).is_empty());
    bench.media(1, |m| m.put(first, &now));
    assert_eq!(slots.install(6, false), Ok(()), "a blank disk needs no leave to be erased");
    assert_eq!(slots.install(2, true), Ok(()));
}
