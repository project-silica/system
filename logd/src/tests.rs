use super::*;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::ToString;
use alloc::{format, vec};
use core::cell::RefCell;
use silica_idl_rt::MAX_MESSAGE;
use silica_rt::log::MORE;
use silica_rt::ring::{Producer, size};

const RING: usize = size(RECORDS, RECORD);
const ENTRIES: usize = 8;

#[derive(Default)]
struct Shown {
    text: String,
    now: u64,
    rings: BTreeMap<usize, Mmio>,
}

#[derive(Clone, Default)]
struct Desk(Rc<RefCell<Shown>>);

impl World for Desk {
    type Mapped = ();

    fn print(&self, text: &str) {
        self.0.borrow_mut().text.push_str(text);
    }

    fn mono_ns(&self) -> u64 {
        self.0.borrow_mut().now += 1;
        self.0.borrow().now
    }

    fn wall_ns(&self) -> u64 {
        1_000_000 + self.0.borrow().now
    }

    fn ring(&self, entry: usize) -> Option<(Consumer<RECORD>, ())> {
        let mut ring = Consumer::new(*self.0.borrow().rings.get(&entry)?, RECORDS)?;
        ring.sleep();
        Some((ring, ()))
    }

    fn has_ring(&self, entry: usize) -> bool {
        self.0.borrow().rings.contains_key(&entry)
    }
}

struct Bench {
    desk: Desk,
    directory: Mmio,
    keep: Mmio,
    klog: Mmio,
}

struct Program(Producer<RECORD>, Mmio);

impl Program {
    fn records(&mut self, text: &[u8], ends: bool) {
        let last = text.len().div_ceil(RECORD - 1) - 1;
        for (i, piece) in text.chunks(RECORD - 1).enumerate() {
            let mut r = [0; RECORD];
            r[0] = piece.len() as u8 | if i < last || !ends { MORE } else { 0 };
            r[1..1 + piece.len()].copy_from_slice(piece);
            self.0.push(&r).unwrap();
        }
    }

    fn say(&mut self, text: &str) {
        self.records(text.as_bytes(), true);
    }
}

impl Bench {
    fn new() -> Bench {
        Bench {
            desk: Desk::default(),
            directory: Mmio::test_region(1 << directory::BITS),
            keep: Mmio::test_region(4096),
            klog: Mmio::test_region(KLOG_HEADER + KLOG_DATA),
        }
    }

    fn start(&self, entry: usize, name: &str) -> Program {
        let ring = Mmio::test_region(RING);
        self.desk.0.borrow_mut().rings.insert(entry, ring);
        directory::publish(&self.directory, entry, name.as_bytes());
        Program(Producer::new(ring, RECORDS).unwrap(), ring)
    }

    fn log(&self) -> Log<Desk> {
        Log::new(self.desk.clone(), self.directory, ENTRIES, Some(self.klog), Some(self.keep))
    }

    fn shown(&self) -> String {
        core::mem::take(&mut self.desk.0.borrow_mut().text)
    }
}

type Told = (u64, String, String, proto::Level);

fn page(log: &mut Log<Desk>, source: &str, from_seq: u64, min_level: u32, max: u32) -> Result<(Vec<Told>, u64, u64), Error> {
    let (mut ask, mut reply) = (vec![0; MAX_MESSAGE], vec![0; MAX_MESSAGE]);
    let (mut sent, mut back) = (CapList::<Handle>::new(), CapList::new());
    let n = proto::ReadRecordsRequest { source, from_seq, min_level, max }.encode_message(&mut ask, &mut sent).unwrap();
    let n = log.answer_records(&ask[..n], sent, &mut reply, &mut back);
    assert!(n <= 4096, "a reply of {n} bytes");
    match proto::ReadRecordsReply::decode_message::<Handle>(&reply[..n], back) {
        Ok(r) => {
            let told = r.records.iter().map(|r| (r.seq, r.source.to_string(), r.msg.to_string(), r.level)).collect();
            Ok((told, r.next_seq, r.dropped))
        }
        Err(silica_idl_rt::CallError::Error(e)) => Err(e),
        Err(e) => panic!("{e:?}"),
    }
}

fn records(log: &mut Log<Desk>, source: &str, min_level: u32, max: u32) -> Vec<Told> {
    let (mut all, mut from) = (Vec::new(), 0);
    loop {
        let (told, next, _) = page(log, source, from, min_level, max).unwrap();
        assert!(max == 0 || told.len() <= max as usize);
        if told.is_empty() {
            assert!(next > log.next_seq, "nothing before the end is looked at again");
            assert_eq!(page(log, source, next, min_level, max).unwrap().1, next, "the end stays the end");
            return all;
        }
        assert!(next > from);
        from = next;
        all.extend(told);
    }
}

fn messages(log: &mut Log<Desk>, source: &str) -> Vec<String> {
    records(log, source, 0, 0).into_iter().map(|r| r.2).collect()
}

fn read(log: &mut Log<Desk>, name: &str) -> String {
    let (mut all, mut from) = (String::new(), 0);
    loop {
        let r = proto::Server::read(log, name, from).unwrap();
        if r.text.is_empty() {
            return all;
        }
        all.push_str(r.text);
        from = r.next;
    }
}

#[test]
fn a_line_that_another_program_interrupts_is_shown_again_from_its_start() {
    let bench = Bench::new();
    let (mut a, mut b) = (bench.start(0, "a"), bench.start(1, "b"));
    let mut log = bench.log();
    a.say("one ");
    log.drain();
    b.say("two\n");
    log.drain();
    assert_eq!(bench.shown(), "one \ntwo\none ");
    a.say("three\n");
    log.drain();
    b.say("four");
    log.drain();
    a.say("five");
    log.drain();
    b.say(" six\n");
    log.drain();
    a.say(" seven\n");
    log.drain();
    let shown = bench.shown();
    assert!(!shown.contains("\n\n"), "an empty line in {shown:?}");
    for line in ["one three", "four six", "five seven"] {
        assert!(format!("one {shown}").lines().any(|l| l == line), "{line:?} is not whole in {shown:?}");
    }
    assert_eq!((read(&mut log, "a").as_str(), read(&mut log, "b").as_str()), ("one three\nfive seven\n", "two\nfour six\n"));
    assert_eq!(messages(&mut log, ""), ["two", "one three", "four six", "five seven"]);
}

#[test]
fn a_write_of_many_records_is_shown_when_all_of_it_came() {
    let bench = Bench::new();
    let (mut a, mut b) = (bench.start(0, "a"), bench.start(1, "b"));
    let mut log = bench.log();
    let long = "x".repeat(150);
    a.records(long.as_bytes(), false);
    log.drain();
    b.say("b\n");
    log.drain();
    assert_eq!(bench.shown(), "b\n");
    a.say("!\n");
    log.drain();
    assert_eq!(bench.shown(), format!("{long}!\n"));
    a.records(b"never ended", false);
    log.drain();
    assert_eq!(bench.shown(), "");
    log.finish();
    assert_eq!(bench.shown(), "never ended");
}

#[test]
fn what_a_program_never_ends_is_shown_before_it_fills_the_memory() {
    let bench = Bench::new();
    let mut a = bench.start(0, "a");
    let mut log = bench.log();
    let mut sent = 0;
    for _ in 0..4 {
        for _ in 0..RECORDS {
            a.records(&[b'z'; RECORD - 1], false);
            sent += RECORD - 1;
        }
        log.drain();
        assert!(log.sources[0].held.len() <= RING && log.sources[0].line_buf.len() <= MAX_RECORD_LINE);
    }
    log.finish();
    assert_eq!(bench.shown().matches('z').count(), sent);
}

#[test]
fn a_log_keeps_its_last_part_and_is_read_from_anywhere() {
    let bench = Bench::new();
    let mut a = bench.start(0, "a");
    let mut log = bench.log();
    let mut all = String::new();
    for i in 0..1500 {
        let line = format!("line {i} é🦀\n");
        a.say(&line);
        all.push_str(&line);
        if i % 100 == 0 {
            log.drain();
        }
    }
    assert!(all.len() < KEPT);
    assert_eq!(read(&mut log, "a"), all);
    for i in 0..600 {
        let line = format!("later {i} of the lines that push the first ones out\n");
        a.say(&line);
        all.push_str(&line);
        if i % 50 == 0 {
            log.drain();
        }
    }
    let r = proto::Server::read(&mut log, "a", 0).unwrap();
    assert_eq!(r.next as usize, all.len() - KEPT + r.text.len());
    let kept = read(&mut log, "a");
    assert_eq!(kept.len(), KEPT);
    assert!(all.ends_with(kept.trim_start_matches('?')));
    let end = proto::Server::read(&mut log, "a", u64::MAX).unwrap();
    assert_eq!((end.text, end.next as usize), ("", all.len()));
    assert_eq!(proto::Server::read(&mut log, "nobody", 0).err(), Some(Error::NoSuchSource));
}

#[test]
fn a_program_that_writes_over_its_ring_is_told_of_once_and_harms_nobody() {
    let bench = Bench::new();
    let (mut a, mut b) = (bench.start(0, "a"), bench.start(1, "b"));
    let mut log = bench.log();
    let tail = (0..RING).step_by(4).find(|at| {
        let before = a.1.read32(*at);
        a.say("x");
        let moved = *at < 64 && a.1.read32(*at) == before + 1;
        log.drain();
        moved
    });
    let tail = tail.expect("the ring's tail");
    bench.shown();
    for _ in 0..3 {
        a.1.write32(tail, a.1.read32(tail).wrapping_add(RECORDS + 1));
        log.drain();
    }
    b.say("well\n");
    log.drain();
    assert_eq!(bench.shown().matches("the log ring of a made no sense").count(), 1);
    let mut a = Program(Producer::new(a.1, RECORDS).unwrap(), a.1);
    a.say("\nback\n");
    log.drain();
    assert!(messages(&mut log, "a").contains(&"back".into()));
    assert_eq!(messages(&mut log, "b"), ["well"]);
    a.1.write32(tail, a.1.read32(tail).wrapping_add(RECORDS + 1));
    log.drain();
    assert!(bench.shown().contains("the log ring of a made no sense"), "it was well in between");

    let mut luck = 1u64;
    for round in 0..300 {
        for _ in 0..40 {
            luck = luck.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            a.1.write32((luck >> 40) as usize % (RING / 4) * 4, (luck >> 8) as u32);
            if luck >> 62 == 0 {
                a.1.write32(tail, a.1.read32(tail).wrapping_add((luck >> 50) as u32 % 300));
            }
        }
        b.say(&format!("{round}\n"));
        log.drain();
        assert!(log.sources[0].held.len() <= 2 * RING && log.record_bytes <= MAX_RECORD_BYTES);
    }
    assert_eq!(messages(&mut log, "b").len(), 301);
    assert!(!bench.shown().contains('\x1b'), "no control character reaches the console");
}

#[test]
fn a_program_started_again_goes_on_in_its_log_and_another_in_its_place_has_its_own() {
    let bench = Bench::new();
    let (mut a, mut b, mut c) = (bench.start(0, "a"), bench.start(1, "b"), bench.start(2, "c"));
    let mut log = bench.log();
    a.records(b"last words", false);
    b.say("b half");
    log.drain();
    let mut again = bench.start(0, "a");
    log.take_rings();
    again.say(" of a\n");
    log.drain();
    assert_eq!(read(&mut log, "a"), "last words of a\n");
    c.say("c half");
    log.drain();
    let mut other = bench.start(0, "other");
    log.take_rings();
    other.say("new\n");
    log.drain();
    b.say(" b whole\n");
    c.say(" c whole\n");
    log.drain();
    let shown = bench.shown();
    for line in ["new", "b half b whole", "c half c whole"] {
        assert!(shown.lines().any(|l| l == line), "{line:?} is not whole in {shown:?}");
    }
    assert_eq!(proto::Server::read(&mut log, "a", 0).err(), Some(Error::NoSuchSource));
    assert_eq!(read(&mut log, "other"), "new\n");
}

fn kernel_says(klog: &Mmio, text: &str) {
    klog.write64(0, KLOG_MAGIC);
    klog.write32(8, KLOG_DATA as u32);
    let mut head = klog.read64(16);
    for b in text.bytes() {
        klog.write_bytes(KLOG_HEADER + (head % KLOG_DATA as u64) as usize, &[b]);
        head += 1;
    }
    klog.write64(16, head);
}

#[test]
fn what_the_kernel_says_is_read_once_and_round_the_end_of_its_ring() {
    let bench = Bench::new();
    kernel_says(&bench.klog, "first\r\nhalf");
    let mut log = bench.log();
    assert_eq!(messages(&mut log, "kernel"), ["first"]);
    kernel_says(&bench.klog, " whole\n");
    assert_eq!(messages(&mut log, "kernel"), ["first", "half whole"]);
    let mut said = String::new();
    for i in 0..3 * KLOG_DATA / 1000 {
        let line = format!("{i:0>999}\n");
        kernel_says(&bench.klog, &line);
        said.push_str(&line);
        log.drain();
    }
    assert!(said.ends_with(&read(&mut log, "kernel")));
    assert_eq!(read(&mut log, "kernel").len(), KEPT);
    let before = log.kernel_src.written;
    kernel_says(&bench.klog, &format!("{}\nend\n", "y".repeat(2 * KLOG_DATA)));
    assert_eq!(messages(&mut log, "kernel").last().unwrap(), "end");
    assert_eq!(log.kernel_src.written - before, KLOG_DATA as u64, "what its ring no longer holds is not made up");
    assert_eq!(bench.shown(), "", "the kernel shows its own words itself");
    let head = bench.klog.read64(16);
    for capacity in [0, u32::MAX] {
        bench.klog.write32(8, capacity);
        bench.klog.write64(16, head + 10);
        log.drain();
    }
    bench.klog.write64(0, 0);
    bench.klog.write64(16, u64::MAX);
    log.drain();
}

#[test]
fn records_are_paged_without_a_gap_or_a_repeat_whatever_is_asked_for() {
    let bench = Bench::new();
    let (mut a, mut b) = (bench.start(0, "a"), bench.start(1, "b"));
    let mut log = bench.log();
    let words = ["ERROR: e", "WARN: w", "plain", "DEBUG: d"];
    for i in 0..400 {
        let filler = "·".repeat(i % 90);
        let program = if i % 3 == 0 { &mut a } else { &mut b };
        program.say(&format!("{} {i} {filler}\n", words[i % 4]));
        log.drain();
    }
    let all = records(&mut log, "", 0, 0);
    assert_eq!(all.len(), 400);
    assert!(all.iter().enumerate().all(|(i, r)| r.2.split(' ').rev().nth(1) == Some(&i.to_string())));
    assert!(all.windows(2).all(|w| w[0].0 < w[1].0));
    for (source, level, max) in [("a", 0, 1), ("b", 2, 7), ("", 3, 0), ("", 4, 1000), ("a", 4, 0), ("", 9, 0)] {
        let want: Vec<Told> = all.iter().filter(|r| (source.is_empty() || r.1 == source) && r.3.raw() >= level).cloned().collect();
        assert_eq!(records(&mut log, source, level, max), want, "{source:?} {level} {max}");
    }
    assert_eq!(page(&mut log, "nobody", 0, 0, 0), Err(Error::NoSuchSource));
    assert_eq!(page(&mut log, "audit", 0, 0, 0).unwrap().0, []);
}

#[test]
fn records_are_dropped_oldest_first_and_counted() {
    let bench = Bench::new();
    let mut a = bench.start(0, "a");
    let mut log = bench.log();
    let said = 2 * MAX_RECORD_BYTES / 400;
    for i in 0..said {
        a.say(&format!("{i:0>400}\n"));
        if i % 20 == 0 {
            log.drain();
        }
    }
    log.drain();
    let (first, _, dropped) = page(&mut log, "", 0, 0, 1).unwrap();
    assert!(dropped > 0 && first[0].0 == dropped + 1 && first[0].2 == format!("{dropped:0>400}"));
    let kept = messages(&mut log, "a");
    assert_eq!(kept.len() as u64 + dropped, said as u64);
    assert!(kept.len() * 400 > MAX_RECORD_BYTES / 2 && log.record_bytes <= MAX_RECORD_BYTES);
    assert_eq!(log.record_bytes, log.records.iter().map(OwnedRecord::approx_bytes).sum::<usize>());
}

#[test]
fn only_the_service_manager_and_the_remote_service_write_the_audit() {
    let bench = Bench::new();
    let mut init = bench.start(0, "init");
    let mut remote = bench.start(1, "remote");
    let mut liar = bench.start(2, "liar");
    let mut audit = bench.start(3, "audit");
    let mut kernel = bench.start(4, "kernel");
    let mut log = bench.log();
    for p in [&mut liar, &mut audit, &mut kernel] {
        p.say("AUDIT: a lie\n");
    }
    init.say("AUDIT: init start\n");
    log.drain();
    remote.say("AUDIT: remote login\nnot AUDIT: this\n");
    log.drain();
    let lines = read(&mut log, "audit");
    let lines: Vec<&str> = lines.lines().collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("seq=1 prev=0000000000000000 ") && lines[0].ends_with(" [init] init start"));
    assert!(lines[1].starts_with("seq=2 ") && lines[1].ends_with(" [remote] remote login"));
    let word = |line: &str, key: &str| line.split(' ').find_map(|w| w.strip_prefix(key)).unwrap().to_string();
    assert_eq!(word(lines[0], "hash="), word(lines[1], "prev="), "each line holds the one before it");
    assert_ne!(word(lines[0], "hash="), word(lines[1], "hash="));
    assert_eq!(messages(&mut log, "audit"), lines);
    assert!(messages(&mut log, "kernel").is_empty());
}

#[test]
fn a_log_service_started_again_goes_on_where_it_was() {
    let bench = Bench::new();
    let (mut a, mut b) = (bench.start(0, "a"), bench.start(1, "b"));
    let mut log = bench.log();
    a.say("done\nhalf ");
    log.drain();
    b.say("cut");
    log.drain();
    let last = records(&mut log, "", 0, 0).last().unwrap().0;
    drop(log);
    let before = bench.shown();
    a.say("whole\n");
    let mut log = bench.log();
    b.say(" and whole\n");
    log.drain();
    let shown = format!("{before}{}", bench.shown());
    for line in ["done", "half whole", "cut and whole"] {
        assert!(shown.lines().any(|l| l == line), "{line:?} is not whole in {shown:?}");
    }
    assert!(records(&mut log, "", 0, 0)[0].0 > last, "no number is given twice");
}

#[test]
fn what_was_kept_for_the_next_start_may_be_anything() {
    let bench = Bench::new();
    let mut a = bench.start(0, "a");
    for word in [0, 1, 2, ENTRIES as u32, 0x7FFF_FFFF, u32::MAX] {
        for at in (0..4096).step_by(4) {
            bench.keep.write32(at, word);
        }
        bench.keep.write64(0, KEPT_MAGIC);
        bench.keep.write64(KEPT_SEQ, 0);
        for at in [KEPT_OPEN, KEPT_CUT] {
            bench.keep.write32(at, word.min(ENTRIES as u32));
            bench.keep.write32(at + 4, word.wrapping_neg());
        }
        let mut log = bench.log();
        a.say("well\n");
        log.drain();
        assert_eq!(messages(&mut log, "a").last().unwrap(), "well");
    }
}

#[test]
fn every_source_is_listed_once() {
    let bench = Bench::new();
    let mut a = bench.start(0, "a");
    let _b = bench.start(5, "b");
    let mut log = bench.log();
    a.say("four");
    let (mut ask, mut reply) = (vec![0; MAX_MESSAGE], vec![0; MAX_MESSAGE]);
    let (mut sent, mut back) = (CapList::<Handle>::new(), CapList::new());
    let n = proto::SourcesRequest { from: 0 }.encode_message(&mut ask, &mut sent).unwrap();
    let n = log.answer_sources(&ask[..n], sent, &mut reply, &mut back);
    let r = SourcesReply::decode_message::<Handle>(&reply[..n], back).unwrap();
    let listed: Vec<_> = r.sources.iter().map(|s| (s.name, s.written)).collect();
    assert_eq!((listed, r.next), (vec![("kernel", 0), ("audit", 0), ("a", 4), ("b", 0)], 0));
    let n = log.answer_records(&[0; 3], CapList::new(), &mut reply, &mut CapList::new());
    assert!(proto::ReadRecordsReply::decode_message::<Handle>(&reply[..n], CapList::new()).is_err());
}

#[test]
fn a_line_whose_program_was_replaced_ends_there() {
    let bench = Bench::new();
    let (mut a, mut b) = (bench.start(0, "a"), bench.start(1, "b"));
    let mut log = bench.log();
    b.say("b ");
    log.drain();
    a.say("a half");
    log.drain();
    let _other = bench.start(0, "other");
    log.take_rings();
    b.say("whole\n");
    log.drain();
    assert_eq!(bench.shown(), "b \na half\nb whole\n");
}

#[test]
fn a_line_too_long_to_show_again_goes_on_without_its_start() {
    let bench = Bench::new();
    let (mut a, mut b) = (bench.start(0, "a"), bench.start(1, "b"));
    let mut log = bench.log();
    for _ in 0..5 {
        a.say(&"x".repeat(LINE));
        log.drain();
        assert!(log.sources[0].partial.len() <= LINE + 1);
    }
    b.say("b\n");
    log.drain();
    a.say("end\n");
    log.drain();
    let shown = bench.shown();
    assert_eq!(shown, format!("{}\nb\nend\n", "x".repeat(5 * LINE)));
    assert_eq!(messages(&mut log, "a"), ["x".repeat(MAX_RECORD_LINE)]);
}
