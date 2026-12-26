use super::*;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec;
use core::cell::RefCell;
use silica_fs::{Access, Config, Fs, Kind, ROOT};

type Blocks = BTreeMap<u64, [u8; BLOCK]>;

#[derive(Default)]
struct State {
    size: u32,
    most: u32,
    blocks: u64,
    durable: Blocks,
    cache: Blocks,
    written: Vec<[u8; BLOCK]>,
    reads: Vec<[u8; BLOCK]>,
    queue: Vec<Request>,
    longest: usize,
    writes: Vec<(u64, u32)>,
    flushes: usize,
    refuse: Option<usize>,
    unread: Option<u64>,
    gone: bool,
    lose: usize,
    luck: u64,
}

impl State {
    fn below(&mut self, n: usize) -> usize {
        self.luck = self.luck.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.luck >> 33) as usize % n
    }

    fn now(&self, block: u64) -> [u8; BLOCK] {
        self.cache.get(&block).or(self.durable.get(&block)).copied().unwrap_or([0; BLOCK])
    }

    fn done(&mut self, r: &Request) -> Result<(), Status> {
        let ratio = BLOCK as u32 / self.size;
        let (first, count, buffer) = (r.block / u64::from(ratio), r.blocks / ratio, r.offset as usize / BLOCK);
        assert!(r.block.is_multiple_of(ratio.into()) && r.blocks.is_multiple_of(ratio) && r.offset.is_multiple_of(BLOCK as u32));
        match r.op {
            Op::Flush => {
                self.flushes += 1;
                if self.lose > 0 {
                    self.lose -= 1;
                    self.cache.clear();
                    return Err(Status::Lost);
                }
                let cache = core::mem::take(&mut self.cache);
                self.durable.extend(cache);
            }
            Op::Read => {
                assert_eq!(r.memory, READ);
                if self.unread.is_some_and(|b| (first..first + u64::from(count)).contains(&b)) {
                    return Err(Status::Io);
                }
                for i in 0..count as usize {
                    self.reads[buffer + i] = self.now(first + i as u64);
                }
            }
            Op::Write => {
                assert_eq!(r.memory, WRITTEN);
                self.writes.push((first, count));
                if self.refuse == Some(self.writes.len()) {
                    return Err(Status::Io);
                }
                for i in 0..count as usize {
                    self.cache.insert(first + i as u64, self.written[buffer + i]);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Fake(Rc<RefCell<State>>);

impl Fake {
    fn new(blocks: u64, size: u32, most: u32) -> Fake {
        let (written, reads) = (vec![[0; BLOCK]; BUFFERS], vec![[0; BLOCK]; READS]);
        Fake(Rc::new(RefCell::new(State { size, most, blocks, written, reads, ..State::default() })))
    }

    fn started_again(&self) -> Fake {
        let s = self.0.borrow();
        let new = Fake::new(s.blocks, s.size, s.most);
        new.0.borrow_mut().durable = s.durable.clone();
        new
    }
}

impl Drive for Fake {
    const QUEUE: u32 = 8;

    fn block_size(&self) -> u32 {
        self.0.borrow().size
    }

    fn blocks(&self) -> u64 {
        self.0.borrow().blocks
    }

    fn max_blocks(&self) -> u32 {
        self.0.borrow().most
    }

    fn put(&mut self, buffer: usize, data: &[u8; BLOCK]) {
        let mut s = self.0.borrow_mut();
        let of = |r: &Request| (r.offset as usize / BLOCK..).take((r.blocks * s.size) as usize / BLOCK);
        let busy = s.queue.iter().any(|r| r.op == Op::Write && of(r).any(|b| b == buffer));
        assert!(!busy, "buffer {buffer} is still being written");
        s.written[buffer] = *data;
    }

    fn get(&self, buffer: usize, out: &mut [u8; BLOCK]) {
        *out = self.0.borrow().reads[buffer];
    }

    fn in_progress(&self) -> u32 {
        self.0.borrow().queue.len() as u32
    }

    fn submit(&mut self, request: &Request) -> Result<(), Error> {
        let mut s = self.0.borrow_mut();
        if s.gone {
            return Err(Error::Io);
        }
        assert!(s.queue.len() < Self::QUEUE as usize && request.blocks <= s.most);
        assert!(request.block + u64::from(request.blocks) <= s.blocks);
        assert!(s.queue.iter().all(|r| r.tag != request.tag), "two requests have one tag");
        s.queue.push(*request);
        s.longest = s.longest.max(s.queue.len());
        Ok(())
    }

    fn wait(&mut self) -> Result<Completion, Error> {
        let mut s = self.0.borrow_mut();
        let n = s.queue.len();
        let at = s.below(n);
        let r = s.queue.swap_remove(at);
        Ok(Completion { tag: r.tag, status: s.done(&r) })
    }
}

fn cfg() -> Config {
    Config { nodes: 64, pages: 64, dirty_pages: 16, dirty_nodes: 64 }
}

fn mounted(disk: &Fake) -> Fs<Store<Fake>> {
    Fs::mount(Store::new(disk.clone()).ok().unwrap(), Access::Clear, cfg()).unwrap()
}

#[test]
fn a_write_the_disk_refused_is_never_reported_as_kept() {
    let disk = Fake::new(4096 * 8, 512, 64);
    let mut fs = Fs::format(Store::new(disk.clone()).ok().unwrap(), [5; 16], [9; 32], Access::Clear, cfg()).unwrap();
    let (old, new) = (vec![1; 40 * BLOCK], vec![2; 60 * BLOCK]);
    let kept = fs.create(ROOT, "old", Kind::File, 1).unwrap();
    fs.write(kept, 0, &old, 1).unwrap();
    fs.sync().unwrap();
    drop(fs);
    let mut reported = 0;
    for refused in 1.. {
        let disk = disk.started_again();
        let mut fs = mounted(&disk);
        disk.0.borrow_mut().refuse = Some(refused);
        let mut said = Ok(());
        let file = fs.create(ROOT, "new", Kind::File, 2);
        for (at, piece) in (0..).step_by(4 * BLOCK).zip(new.chunks(4 * BLOCK)) {
            said = said.and(file).and_then(|file| fs.write(file, at, piece, 2).map(|_| ()));
            let _ = fs.read(kept, at / 2, &mut [0; 100]);
        }
        if said.and_then(|()| fs.sync()).is_ok() {
            drop(fs);
            let mut fs = mounted(&disk.started_again());
            let file = fs.lookup(ROOT, "new").unwrap().0;
            let mut found = vec![0; new.len()];
            assert_eq!(fs.read(file, 0, &mut found), Ok(new.len()), "write {refused} was refused, and the sync after it was not");
            assert!(found == new);
        } else {
            reported += 1;
        }
        if disk.0.borrow().writes.len() < refused {
            break;
        }
    }
    assert!(reported > 8, "{reported} writes were refused");
}

fn block(of: u64) -> [u8; BLOCK] {
    let mut b = [of as u8; BLOCK];
    b[..8].copy_from_slice(&of.to_le_bytes());
    b
}

fn store(blocks: u64, size: u32, most: u32) -> (Fake, Store<Fake>) {
    let disk = Fake::new(blocks, size, most);
    (disk.clone(), Store::new(disk).ok().unwrap())
}

#[test]
fn what_was_flushed_is_kept_and_what_is_read_was_written_whatever_order_the_disk_works_in() {
    for (size, most) in [(4096, 1), (4096, 7), (512, 8), (512, 100), (1024, 1 << 20)] {
        let ratio = u64::from(BLOCK as u32 / size);
        for seed in 1..=8 {
            let (disk, mut store) = store(4000 * ratio, size, most);
            disk.0.borrow_mut().luck = seed;
            assert_eq!(store.blocks(), 4000);
            let (mut model, mut next) = (Blocks::new(), 0u64);
            for step in 0..60 {
                let (run, jump) = {
                    let mut s = disk.0.borrow_mut();
                    (s.below(40) as u64 + 1, s.below(3) as u64)
                };
                next += jump;
                for b in next..next + run {
                    store.write(b, &block(b + step)).unwrap();
                    model.insert(b, block(b + step));
                }
                next += run;
                let wanted: Vec<u64> = (0..70).map(|_| disk.0.borrow_mut().below(next as usize) as u64).collect();
                let mut found = vec![Box::new([0xEE; BLOCK]); wanted.len()];
                store.read_many(&wanted, &mut found).unwrap();
                for (b, found) in wanted.iter().zip(&found) {
                    assert!(**found == model.get(b).copied().unwrap_or([0; BLOCK]), "block {b}");
                }
                if step % 7 == 0 {
                    store.flush().unwrap();
                    let s = disk.0.borrow();
                    assert!(s.queue.is_empty() && s.durable == model, "after step {step}");
                }
            }
            let s = disk.0.borrow();
            assert!(s.writes.iter().all(|w| u64::from(w.1) * ratio <= u64::from(most)));
            assert!(s.longest > 1, "more than one request is in progress at a time");
        }
    }
}

#[test]
fn blocks_beside_each_other_go_in_one_request() {
    let (disk, mut store) = store(1000 * 8, 512, 16 * 8);
    for b in (100..140).chain([200, 201, 300]) {
        store.write(b, &block(b)).unwrap();
    }
    store.flush().unwrap();
    let mut writes = core::mem::take(&mut disk.0.borrow_mut().writes);
    writes.sort();
    assert_eq!(writes, [(100, 16), (116, 16), (132, 8), (200, 2), (300, 1)]);
}

#[test]
fn more_than_the_buffers_hold_is_written_and_kept() {
    let (disk, mut store) = store(4000, 4096, 16);
    for b in 0..BUFFERS as u64 + 5 {
        store.write(b, &block(b)).unwrap();
    }
    assert_eq!(disk.0.borrow().durable.len(), BUFFERS);
    store.flush().unwrap();
    assert!((0..BUFFERS as u64 + 5).all(|b| disk.0.borrow().durable[&b] == block(b)));
}

#[test]
fn what_a_disk_lost_from_its_cache_is_written_again_twice_and_then_given_up() {
    for lose in 0..4 {
        let (disk, mut store) = store(4000, 4096, 16);
        for b in 0..100 {
            store.write(b, &block(b)).unwrap();
        }
        disk.0.borrow_mut().lose = lose;
        let kept = store.flush();
        assert_eq!(kept.is_ok(), lose < 3, "{lose} flushes lost");
        if kept.is_ok() {
            assert!((0..100).all(|b| disk.0.borrow().durable[&b] == block(b)), "{lose} flushes lost");
        } else {
            assert_eq!(store.flush(), Err(Error::Io), "what is lost does not come back");
        }
    }
}

#[test]
fn a_lost_write_fails_every_flush_after_it_and_no_read() {
    let (disk, mut store) = store(4000, 4096, 16);
    disk.0.borrow_mut().durable.insert(7, block(7));
    disk.0.borrow_mut().refuse = Some(1);
    store.write(20, &block(20)).unwrap();
    let mut out = [0; BLOCK];
    assert_eq!((store.read(7, &mut out), out == block(7)), (Ok(()), true));
    store.write(30, &block(30)).unwrap();
    for _ in 0..2 {
        assert_eq!(store.flush(), Err(Error::Io));
        assert_eq!(disk.0.borrow().flushes, 0, "nothing is called kept");
    }
}

#[test]
fn a_disk_that_goes_away_takes_no_write_that_is_then_called_kept() {
    let (disk, mut store) = store(4000, 4096, 16);
    store.write(20, &block(20)).unwrap();
    disk.0.borrow_mut().gone = true;
    assert_eq!(store.read(7, &mut [0; BLOCK]), Err(Error::Io));
    disk.0.borrow_mut().gone = false;
    assert_eq!(store.flush(), Err(Error::Io));

    let (disk, mut store) = self::store(4000, 4096, 16);
    store.write(20, &block(20)).unwrap();
    disk.0.borrow_mut().gone = true;
    assert_eq!(store.write(40, &block(40)), Err(Error::Io));
    disk.0.borrow_mut().gone = false;
    assert_eq!(store.flush(), Err(Error::Io));
}

#[test]
fn a_write_refused_among_many_fails_the_flush() {
    for refused in 1..=40 {
        let (disk, mut store) = store(4000, 4096, 16);
        disk.0.borrow_mut().refuse = Some(refused);
        for b in 0..40 {
            store.write(b * 2, &block(b)).unwrap();
        }
        assert_eq!(store.flush(), Err(Error::Io), "write {refused} of 40");
    }
}

#[test]
fn a_block_that_cannot_be_read_fails_its_read_only() {
    let (disk, mut store) = store(4000, 4096, 16);
    store.write(20, &block(20)).unwrap();
    disk.0.borrow_mut().unread = Some(8);
    let mut out = [0; BLOCK];
    assert_eq!(store.read(8, &mut out), Err(Error::Io));
    assert_eq!(store.read_many(&(0..32).collect::<Vec<_>>(), &mut vec![Box::new([0; BLOCK]); 32]), Err(Error::Io));
    assert_eq!((store.read(20, &mut out), out == block(20)), (Ok(()), true));
    assert_eq!(store.flush(), Ok(()));
}

#[test]
fn a_disk_is_blank_when_its_first_two_blocks_are_and_unfit_when_they_do_not_divide() {
    let (disk, mut empty) = store(4000 * 8, 512, 8);
    assert_eq!(empty.blank(), Ok(true));
    disk.0.borrow_mut().durable.insert(2, [1; BLOCK]);
    assert_eq!(empty.blank(), Ok(true));
    for at in 0..2 {
        let (disk, mut store) = store(4000 * 8, 512, 8);
        let mut last = [0; BLOCK];
        last[BLOCK - 1] = 1;
        disk.0.borrow_mut().durable.insert(at, last);
        assert_eq!(store.blank(), Ok(false));
    }
    for (size, most) in [(0, 8), (8192, 8), (1000, 8), (512, 7)] {
        assert!(Store::new(Fake::new(4000, size, most)).is_err(), "{size} {most}");
    }
}
