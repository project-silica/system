//! The log service (component D08): it provides `silica.log.Reader`.
//!
//! The service manager gives every other service a ring to print into
//! (`silica_rt::log`), creates the rings and the notification their writers
//! signal before it starts anything, and gives them all to this service:
//! grants 0 its endpoint, 1 the notification (its own events notification,
//! which the writers signal too), 2 the ring directory
//! (`silica_rt::log::directory`), then a slot per entry of the directory
//! (`args[0]` of them), holding that entry's ring. A service that runs
//! programs of its own gives each a ring through the service manager too
//! (the device manager, one per device for its drivers: `add_log`), which
//! puts it in the next slot, names it in the directory and signals
//! [`ADDED`]: those are sources named `<service>/<name>`. This service
//! never calls the service manager. Asked to end (`silica_rt::END`, as the
//! machine turns off, when every other service has ended), it puts
//! everything the rings hold on the console and exits: the service
//! manager hears of the exit from the kernel, so the services' last lines
//! are out before the power goes and nothing waits out a time for them.
//! On every wake-up it takes the
//! text out of every ring, keeps the last [`KEPT`] bytes of each service's,
//! and puts it on the console as it was written: another source's text
//! starts on a fresh line, and a line it cut short (a prompt, and what was
//! typed after it) is shown again below it, for its writer to go on.
//!
//! Nothing here waits on a writer, and the service manager never calls this
//! service: a log that stops costs the system its log, not its services.
#![no_std]
#![no_main]

use libsys::root::{KLOG_BITS, KLOG_DATA, KLOG_HEADER, KLOG_MAGIC};
use silica_idl_rt::{Array, CapList};
use silica_protocols::log::reader::{self as proto, Error, ReadReply, SourcesReply};
use silica_protocols::paging;
use silica_rt::alloc::collections::VecDeque;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::log::{BITS, RECORD, RECORDS, directory};
use silica_rt::ring::Consumer;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, mem, print, println, slots};

silica_rt::main!(main);

/// Bytes of each service's text kept for `read`.
const KEPT: usize = 32 * 1024;
/// Structured log ring byte ceiling (fits comfortably in `logd`'s 4 MiB budget).
const MAX_RECORD_BYTES: usize = 256 * 1024;
/// Longest single structured log line kept per record.
const MAX_RECORD_LINE: usize = 512;
/// The longest line put on the console in one piece; a longer one goes in parts.
const LINE: usize = 220;
/// The kept page (`slots::KEEP`): a mark, then `open` and `cut`, each its
/// source's directory entry + 1 (0: none), its line's length and its line,
/// followed by the monotonic structured-record sequence counter (`KEPT_SEQ`).
const KEPT_MAGIC: u64 = 0x3170_6565_6B64_676F; // "ogdkeep1"
const KEPT_OPEN: usize = 8;
const KEPT_CUT: usize = KEPT_OPEN + 8 + LINE;
const KEPT_SEQ: usize = KEPT_CUT + 8 + LINE;
/// The writer [`Log::emit`] knows this service's own lines by.
const OWN: usize = usize::MAX;
/// Rounds of taking text (a ring's worth of each source) between looking
/// at calls.
const ROUNDS: usize = 4;
/// The bit of the notification that says services gave their programs logs
/// (`silica.system.Manager`'s `add_log`): this service asks for the rings.
const ADDED: u64 = 4;

struct Source {
    /// As the directory names it; an entry reused for another name (a log
    /// whose maker ended for good gives its place to a new one) starts a
    /// new source in its place.
    name: String,
    ring: Consumer<RECORD>,
    /// Where the ring is mapped: replaced with it.
    _mapped: mem::Lent,
    kept: VecDeque<u8>,
    written: u64,
    /// Its ring made no sense, and that was said.
    broken: bool,
    /// Its text since its last newline: what is shown again when another
    /// source's line cut it short.
    partial: Vec<u8>,
    /// The start of a write whose last record has not come yet: held, so
    /// that a write reaches the console whole.
    held: Vec<u8>,
    /// Line accumulator for structured log records (`read_records`).
    line_buf: Vec<u8>,
    /// Its directory entry, and that entry's generation when its ring was
    /// taken: a new one names a replacement ring (the program that made
    /// the old one was started again), taken from the same slot.
    entry: usize,
    generation: u32,
}

/// One structured log record synthesized by `logd` from a completed line.
struct OwnedRecord {
    seq: u64,
    mono_ns: u64,
    wall_ns: u64,
    instance_gen: u32,
    level: proto::Level,
    source: String,
    msg: String,
}

impl OwnedRecord {
    fn approx_bytes(&self) -> usize {
        64 + self.source.len() + self.msg.len()
    }
}

fn infer_level(msg: &str) -> proto::Level {
    if msg.starts_with("ERROR:") || msg.contains("ERROR:") || msg.contains("panic") || msg.contains("faulted") {
        proto::Level::Error
    } else if msg.starts_with("WARN:") || msg.contains("WARN:") || msg.contains("warning") {
        proto::Level::Warn
    } else if msg.starts_with("DEBUG:") {
        proto::Level::Debug
    } else {
        proto::Level::Info
    }
}

struct Synthetic {
    name: &'static str,
    kept: VecDeque<u8>,
    written: u64,
    line_buf: Vec<u8>,
}

impl Synthetic {
    fn new(name: &'static str) -> Self {
        Self { name, kept: VecDeque::new(), written: 0, line_buf: Vec::new() }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.written = self.written.saturating_add(bytes.len() as u64);
        for &b in bytes {
            if self.kept.len() == KEPT {
                self.kept.pop_front();
            }
            self.kept.push_back(b);
        }
    }
}

fn hex8(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(16);
    for &b in &bytes[..8] {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

struct Log {
    sources: Vec<Source>,
    /// Read-only kernel log ring (`SLOT_KLOG`, C30) and our byte cursor.
    klog: Option<(silica_rt::mmio::Mmio, u64)>,
    kernel_src: Synthetic,
    /// Tamper-evident hash-chained audit ring (writable only by trusted `init`/`remote` `AUDIT:` lines).
    audit_src: Synthetic,
    audit_prev: [u8; 32],
    audit_seq: u64,
    /// Global ring of structured records across all sources (bounded by `MAX_RECORD_BYTES`).
    records: VecDeque<OwnedRecord>,
    record_bytes: usize,
    next_seq: u64,
    dropped_records: u64,
    /// The ring directory, and how many entries (and ring slots) there are.
    directory: silica_rt::mmio::Mmio,
    entries: usize,
    /// Some ring had more than the last drain took.
    more: bool,
    /// The source whose unfinished line the console ends with.
    open: Option<usize>,
    /// The source whose unfinished line another's text cut short, until
    /// it is shown again.
    cut: Option<usize>,
    /// The page the service manager keeps across this service's restarts
    /// (`slots::KEEP`), with `open` and `cut` and their lines in it.
    keep: Option<silica_rt::mmio::Mmio>,
    text: String,
}

impl Log {
    /// Take everything the rings hold, until each is empty and says this
    /// side sleeps, and put it on the console as it came: a line not yet
    /// finished goes out too (a prompt), and the next text of another
    /// service starts on a fresh line, as the kernel does for its writers
    /// (to the kernel, all of this is one writer).
    fn drain(&mut self) {
        self.drain_klog();
        // A round takes at most a ring's worth from each source, so one
        // that writes without pause cannot keep the others waiting, and a
        // few rounds at a time, so it cannot keep callers (the
        // shell) waiting either: what is left is taken at once after them
        // (`deadline`).
        for _ in 0..ROUNDS {
            let mut more = false;
            for i in 0..self.sources.len() {
                more |= self.drain_one(i);
            }
            self.more = more;
            if !more {
                break;
            }
        }
        self.save();
    }

    /// Drain new bytes from the read-only kernel log ring (`SLOT_KLOG`) into
    /// the synthetic `"kernel"` source without echoing back to serial console.
    fn drain_klog(&mut self) {
        let Some((mmio, tail)) = &mut self.klog else { return };
        if mmio.read64(0) != KLOG_MAGIC {
            return;
        }
        let cap = (mmio.read32(8) as usize).min(KLOG_DATA);
        if cap == 0 {
            return;
        }
        let head = mmio.read64(16);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        if head <= *tail {
            return;
        }
        let start = (*tail).max(head.saturating_sub(cap as u64));
        let mut rem = (head - start) as usize;
        let mut pos = start;
        let mut out = Vec::with_capacity(rem.min(4096));
        let mut chunk_buf = [0u8; 512];
        while rem > 0 {
            let off = (pos % cap as u64) as usize;
            let n = rem.min(cap - off).min(chunk_buf.len());
            mmio.read_bytes(KLOG_HEADER + off, &mut chunk_buf[..n]);
            out.extend_from_slice(&chunk_buf[..n]);
            pos = pos.wrapping_add(n as u64);
            rem -= n;
        }
        *tail = head;
        self.kernel_src.push_bytes(&out);
        let mono_ns = silica_rt::clock().now();
        let wall_ns = silica_rt::time::now().map_or(0, |w| w.ns);
        let mut completed = Vec::new();
        for &b in &out {
            if b == b'\n' {
                if !self.kernel_src.line_buf.is_empty() {
                    let raw = String::from_utf8_lossy(&self.kernel_src.line_buf);
                    completed.push(String::from(silica_rt::text::printable(&raw)));
                    self.kernel_src.line_buf.clear();
                }
            } else if b != b'\r' && self.kernel_src.line_buf.len() < MAX_RECORD_LINE {
                self.kernel_src.line_buf.push(b);
            }
        }
        for msg in completed {
            let level = infer_level(&msg);
            self.push_structured(mono_ns, wall_ns, 1, level, String::from("kernel"), msg);
        }
    }

    fn push_structured(&mut self, mono_ns: u64, wall_ns: u64, instance_gen: u32, level: proto::Level, source: String, msg: String) {
        self.next_seq += 1;
        let rec = OwnedRecord { seq: self.next_seq, mono_ns, wall_ns, instance_gen, level, source, msg };
        self.record_bytes += rec.approx_bytes();
        self.records.push_back(rec);
        while self.record_bytes > MAX_RECORD_BYTES
            && let Some(old) = self.records.pop_front()
        {
            self.record_bytes = self.record_bytes.saturating_sub(old.approx_bytes());
            self.dropped_records += 1;
        }
    }

    /// Append a tamper-evident, BLAKE2s-256 hash-chained audit record.
    /// Only called for `AUDIT: ` lines emitted by trusted system sources (`init`, `remote`).
    fn record_audit(&mut self, origin: &str, event: &str, mono_ns: u64, wall_ns: u64) {
        self.audit_seq += 1;
        let hash = silica_crypto::blake2s::hash(&[
            &self.audit_prev,
            &self.audit_seq.to_le_bytes(),
            &mono_ns.to_le_bytes(),
            origin.as_bytes(),
            event.as_bytes(),
        ]);
        let line =
            silica_rt::alloc::format!("seq={} prev={} hash={} [{}] {}", self.audit_seq, hex8(&self.audit_prev), hex8(&hash), origin, event);
        self.audit_prev = hash;
        self.audit_src.push_bytes(line.as_bytes());
        self.audit_src.push_bytes(b"\n");
        self.push_structured(mono_ns, wall_ns, 1, proto::Level::Info, String::from("audit"), line);
    }

    /// Keep `open` and `cut`, and their lines, in the kept page: what the
    /// console ends with is this service's to know, and a log service
    /// started again must not write after a prompt as if the line were
    /// empty (it did: `silica> remote: ...`, 2026-11-24). Sources are kept
    /// by their directory entry, which the next instance finds them by.
    fn save(&self) {
        let Some(k) = &self.keep else { return };
        for (at, which) in [(KEPT_OPEN, self.open), (KEPT_CUT, self.cut)] {
            let s = which.and_then(|i| self.sources.get(i));
            k.write32(at, s.map_or(0, |s| s.entry as u32 + 1));
            let line = s.map_or(&[][..], |s| &s.partial[..s.partial.len().min(LINE)]);
            k.write32(at + 4, line.len() as u32);
            k.write_bytes(at + 8, line);
        }
        if KEPT_SEQ + 8 <= k.len() {
            k.write64(KEPT_SEQ, self.next_seq);
        }
        k.write64(0, KEPT_MAGIC);
    }

    /// What the last instance kept (`save`), once its sources are taken
    /// again.
    fn restore(&mut self) {
        let Some(k) = &self.keep else { return };
        if k.read64(0) != KEPT_MAGIC {
            return;
        }
        if KEPT_SEQ + 8 <= k.len() {
            let seq = k.read64(KEPT_SEQ);
            if seq > self.next_seq {
                self.next_seq = seq;
            }
        }
        let mut kept = [None, None];
        for (n, at) in [KEPT_OPEN, KEPT_CUT].into_iter().enumerate() {
            let entry = k.read32(at) as usize;
            let len = (k.read32(at + 4) as usize).min(LINE);
            let Some(i) = entry.checked_sub(1).and_then(|e| self.sources.iter().position(|s| s.entry == e)) else { continue };
            let mut line = silica_rt::alloc::vec![0u8; len];
            k.read_bytes(at + 8, &mut line);
            self.sources[i].partial = line;
            kept[n] = Some(i);
        }
        [self.open, self.cut] = kept;
    }

    /// Take up to a ring's worth of source `i`'s text and put it on the
    /// console. Returns whether it has more.
    fn drain_one(&mut self, i: usize) -> bool {
        let s = &mut self.sources[i];
        // A write held back for its last record goes on from where it
        // stopped; what goes out ends where a write ended.
        let mut out: Vec<u8> = core::mem::take(&mut s.held);
        let mut whole = 0;
        let (mut more, mut taken, mut notice) = (false, 0, None);
        let ring = &mut s.ring;
        loop {
            if taken == RECORDS {
                more = true;
                break;
            }
            match ring.pop() {
                Ok(Some(r)) => {
                    taken += 1;
                    s.broken = false;
                    let text = silica_rt::log::text(&r);
                    s.written += text.len() as u64;
                    for &b in text {
                        if s.kept.len() == KEPT {
                            s.kept.pop_front();
                        }
                        s.kept.push_back(b);
                    }
                    out.extend_from_slice(text);
                    if !silica_rt::log::more(&r) {
                        whole = out.len();
                    }
                }
                Ok(None) => {
                    if ring.sleep() {
                        break;
                    }
                }
                Err(_) => {
                    // Its writer broke the ring: what it held is lost, and
                    // reading goes on from what the writer (or the next
                    // one: a driver started again) writes next. Said once
                    // until the ring makes sense again. A ring that is
                    // gone (its maker ended, and its memory with it: the
                    // kernel emptied the slot) reads as zeros, which is no
                    // writer's doing: nothing is said of it.
                    let gone = !matches!(sys::inspect_slot(slots::SPACE, ring_slot(s.entry).0), Ok(Some(_)));
                    if !s.broken && !gone {
                        notice =
                            Some(silica_rt::alloc::format!("logd: the log ring of {} made no sense; what it held is skipped\n", s.name));
                        s.broken = true;
                    }
                    ring.skip();
                    taken += 1;
                    // The write it was in the middle of is not coming.
                    whole = out.len();
                }
            }
        }
        // A writer that says more follows and does not send it holds back
        // its own text only, and no more than its ring holds.
        if out.len() - whole > RECORDS as usize * (RECORD - 1) {
            whole = out.len();
        }
        self.sources[i].held = out.split_off(whole);
        if let Some(n) = notice {
            self.emit(OWN, n.as_bytes());
        }
        self.ingest_records(i, &out);
        self.emit(i, &out);
        more
    }

    /// Synthesize structured log records from completed lines in `out` for source `i`.
    fn ingest_records(&mut self, i: usize, out: &[u8]) {
        if out.is_empty() {
            return;
        }
        let mono_ns = silica_rt::clock().now();
        let wall_ns = silica_rt::time::now().map_or(0, |w| w.ns);
        let (source_name, instance_gen) = (self.sources[i].name.clone(), self.sources[i].generation);
        let mut completed: Vec<String> = Vec::new();
        {
            let buf = &mut self.sources[i].line_buf;
            for &b in out {
                if b == b'\n' {
                    if !buf.is_empty() {
                        let raw = String::from_utf8_lossy(buf);
                        completed.push(String::from(silica_rt::text::printable(&raw)));
                        buf.clear();
                    }
                } else if b != b'\r' && buf.len() < MAX_RECORD_LINE {
                    buf.push(b);
                }
            }
        }
        for msg in completed {
            if (source_name == "init" || source_name == "remote")
                && let Some(event) = msg.strip_prefix("AUDIT: ")
            {
                self.record_audit(&source_name, event, mono_ns, wall_ns);
            }
            let level = infer_level(&msg);
            self.push_structured(mono_ns, wall_ns, instance_gen, level, source_name.clone(), msg);
        }
    }

    /// Put `out`, text of source `from` (or [`OWN`]), on the console:
    /// another source's unfinished line ends first, and is shown again
    /// below once this text ends its line, for its writer to go on.
    fn emit(&mut self, from: usize, out: &[u8]) {
        if out.is_empty() {
            return;
        }
        if let Some(o) = self.open.filter(|o| *o != from) {
            print!("\n");
            // One line cut short is kept: the first, until shown again.
            self.cut.get_or_insert(o);
        }
        if self.cut == Some(from) {
            // This source's own line was cut short: it goes on where it was.
            self.cut = None;
            self.show_partial(from);
        }
        // In pieces of whole lines where it can, each written whole.
        for piece in out.split_inclusive(|b| *b == b'\n') {
            for part in piece.chunks(LINE) {
                // Another program's text: shown, not obeyed
                // (`silica_rt::text`).
                print!("{}", silica_rt::text::printable(&String::from_utf8_lossy(part)));
            }
        }
        if let Some(s) = self.sources.get_mut(from) {
            match out.iter().rposition(|b| *b == b'\n') {
                Some(n) => s.partial = out[n + 1..].to_vec(),
                None => s.partial.extend_from_slice(out),
            }
            // Longer than is shown again: only the length counts.
            s.partial.truncate(LINE + 1);
        }
        self.open = (out.last() != Some(&b'\n')).then_some(from);
        if self.open.is_none()
            && let Some(c) = self.cut.take()
        {
            // The line done, the one it cut short (a prompt and what was
            // typed after it) again below it, for its next text to continue.
            if self.show_partial(c) {
                self.open = Some(c);
            }
        }
    }

    /// Put out what source `i` held back of a write whose end will not
    /// come (its writer was replaced, or this service ends).
    fn release(&mut self, i: usize) {
        let held = core::mem::take(&mut self.sources[i].held);
        self.ingest_records(i, &held);
        self.emit(i, &held);
    }

    /// Put source `i`'s unfinished line on the console again, if it was
    /// kept whole.
    fn show_partial(&self, i: usize) -> bool {
        let Some(s) = self.sources.get(i) else { return false };
        if s.partial.len() > LINE {
            return false;
        }
        print!("{}", silica_rt::text::printable(&String::from_utf8_lossy(&s.partial)));
        true
    }

    /// Take the rings the directory names that are new, or replaced since
    /// they were taken.
    fn take_rings(&mut self) {
        let mut name = [0u8; directory::NAME];
        for entry in 0..self.entries {
            let (generation, n) = directory::read(&self.directory, entry, &mut name);
            if generation == 0 {
                continue;
            }
            let known = self.sources.iter().position(|s| s.entry == entry);
            if known.is_some_and(|i| self.sources[i].generation == generation) {
                continue;
            }
            // Not there (its maker already ended): looked at again with the
            // next change.
            let Some((ring, mapped)) = ring_in(ring_slot(entry)) else { continue };
            let name = String::from_utf8_lossy(&name[..n]).into_owned();
            // Never allow any service ring to shadow the reserved kernel or audit sources.
            if name == "kernel" || name == "audit" {
                continue;
            }
            match known {
                // Read on from the new ring under the same source, its text kept.
                Some(i) if self.sources[i].name == name => {
                    // A write the program before left unfinished: as far
                    // as it got.
                    self.release(i);
                    let s = &mut self.sources[i];
                    (s.ring, s._mapped, s.broken, s.generation) = (ring, mapped, false, generation);
                }
                // The entry is another log's now: a new source in its place.
                known => {
                    if let Some(i) = known {
                        self.release(i);
                        self.sources.swap_remove(i);
                        let last = self.sources.len();
                        for slot in [&mut self.open, &mut self.cut] {
                            if *slot == Some(i) {
                                *slot = None;
                            } else if *slot == Some(last) {
                                *slot = Some(i);
                            }
                        }
                    }
                    self.sources.push(Source {
                        name,
                        ring,
                        _mapped: mapped,
                        kept: VecDeque::new(),
                        written: 0,
                        broken: false,
                        held: Vec::new(),
                        partial: Vec::new(),
                        line_buf: Vec::new(),
                        entry,
                        generation,
                    });
                }
            }
        }
    }

    fn source_exists(&self, name: &str) -> bool {
        (name == "kernel" && self.klog.is_some()) || name == "audit" || self.sources.iter().any(|s| s.name == name)
    }

    fn source_kept(&self, name: &str) -> Result<(&VecDeque<u8>, u64), Error> {
        if name == "kernel" && self.klog.is_some() {
            return Ok((&self.kernel_src.kept, self.kernel_src.written));
        }
        if name == "audit" {
            return Ok((&self.audit_src.kept, self.audit_src.written));
        }
        let s = self.sources.iter().find(|s| s.name == name).ok_or(Error::NoSuchSource)?;
        Ok((&s.kept, s.written))
    }
}

impl Log {
    fn answer_sources(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        use silica_idl_rt::{Status, status_reply};
        let req = match proto::SourcesRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(e) => {
                let status = if matches!(e, silica_idl_rt::DecodeError::UnknownField | silica_idl_rt::DecodeError::UnknownValue) {
                    Status::UnknownField
                } else {
                    Status::MalformedRequest
                };
                return status_reply(reply, reply_caps, proto::SourcesRequest::ORDINAL, proto::VERSION, status);
            }
        };
        self.drain();
        let mut all: Vec<(&str, u64)> = Vec::with_capacity(self.sources.len() + 2);
        if self.klog.is_some() {
            all.push((self.kernel_src.name, self.kernel_src.written));
        }
        all.push((self.audit_src.name, self.audit_src.written));
        for s in &self.sources {
            all.push((&s.name, s.written));
        }
        let mut page: Vec<proto::Source<'_>> = Vec::new();
        let next = paging::part(
            &all,
            req.from,
            |&(name, _)| paging::record(paging::text(name.len()) + 8),
            |&(name, written)| page.push(proto::Source { name, written }),
        );
        let msg = SourcesReply { sources: Array::new(&page), next };
        match msg.encode_message(reply, reply_caps) {
            Ok(n) => n,
            Err(_) => status_reply(reply, reply_caps, proto::SourcesRequest::ORDINAL, proto::VERSION, Status::ReplyTooLarge),
        }
    }

    fn answer_records(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        use silica_idl_rt::{Status, encode_error_reply, status_reply};
        let req = match proto::ReadRecordsRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(e) => {
                let status = if matches!(e, silica_idl_rt::DecodeError::UnknownField | silica_idl_rt::DecodeError::UnknownValue) {
                    Status::UnknownField
                } else {
                    Status::MalformedRequest
                };
                return status_reply(reply, reply_caps, proto::ReadRecordsRequest::ORDINAL, proto::VERSION, status);
            }
        };
        self.drain();
        if !req.source.is_empty() && !self.source_exists(req.source) {
            return encode_error_reply(reply, reply_caps, proto::ReadRecordsRequest::ORDINAL, proto::VERSION, &Error::NoSuchSource)
                .unwrap_or(0);
        }
        let max_count = if req.max == 0 { 64 } else { req.max.min(128) as usize };
        let mut page: Vec<proto::Record<'_>> = Vec::new();
        let mut used = 64usize;
        let mut next_seq = req.from_seq;
        for r in &self.records {
            if r.seq < req.from_seq {
                continue;
            }
            if !req.source.is_empty() && r.source != req.source {
                continue;
            }
            if req.min_level != 0 && r.level.raw() < req.min_level {
                continue;
            }
            let cost = paging::record(8 + 8 + 8 + 4 + 4 + paging::text(r.source.len()) + paging::text(r.msg.len()));
            if !page.is_empty() && (page.len() >= max_count || used + cost > 3600) {
                break;
            }
            used += cost;
            next_seq = r.seq + 1;
            page.push(proto::Record {
                seq: r.seq,
                mono_ns: r.mono_ns,
                wall_ns: r.wall_ns,
                instance_gen: r.instance_gen,
                level: r.level,
                source: &r.source,
                msg: &r.msg,
            });
        }
        if page.is_empty() && next_seq <= self.next_seq {
            next_seq = self.next_seq + 1;
        }
        let msg = proto::ReadRecordsReply { records: Array::new(&page), next_seq, dropped: self.dropped_records };
        match msg.encode_message(reply, reply_caps) {
            Ok(n) => n,
            Err(_) => status_reply(reply, reply_caps, proto::ReadRecordsRequest::ORDINAL, proto::VERSION, Status::ReplyTooLarge),
        }
    }
}

impl proto::Server<Handle> for Log {
    fn sources<'a>(&'a mut self, _from: u32) -> SourcesReply<'a> {
        unreachable!("sources is answered directly by Log::answer_sources")
    }

    fn read_records<'a>(
        &'a mut self,
        _source: &str,
        _from_seq: u64,
        _min_level: u32,
        _max: u32,
    ) -> Result<proto::ReadRecordsReply<'a>, Error> {
        unreachable!("read_records is answered directly by Log::answer_records")
    }

    fn read<'a>(&'a mut self, name: &str, from: u64) -> Result<ReadReply<'a>, Error> {
        self.drain();
        let (kept, written) = self.source_kept(name)?;
        let oldest = written - kept.len() as u64;
        let start = from.clamp(oldest, written);
        let skip = (start - oldest) as usize;
        const PAGE_BYTES: usize = 3000;
        let bytes: Vec<u8> = kept.iter().skip(skip).take(PAGE_BYTES + 3).copied().collect();
        silica_rt::log::read_text(&bytes, PAGE_BYTES, &mut self.text);
        let next = start + self.text.len() as u64;
        Ok(ReadReply { text: &self.text, next })
    }
}

impl Events for Log {
    fn call(
        &mut self,
        _badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        if let Ok(h) = silica_idl_rt::Header::decode(request)
            && !h.reply
        {
            if h.ordinal == proto::SourcesRequest::ORDINAL {
                return self.answer_sources(request, caps, reply.buf(), reply_caps);
            }
            if h.ordinal == proto::ReadRecordsRequest::ORDINAL {
                return self.answer_records(request, caps, reply.buf(), reply_caps);
            }
        }
        proto::dispatch(self, request, caps, reply, reply_caps)
    }

    fn deadline(&self) -> Option<u64> {
        // Text left over: at once, after any calls waiting.
        self.more.then_some(0)
    }

    fn timer(&mut self) {
        self.drain();
    }

    fn signals(&mut self, bits: u64) {
        if bits & ADDED != 0 {
            self.take_rings();
        }
        self.drain();
        if bits & silica_rt::END != 0 {
            // Everything written so far on the console, then the end
            // (within reason: a writer that never pauses is not waited for).
            for _ in 0..16 {
                if !self.more {
                    break;
                }
                self.drain();
            }
            for i in 0..self.sources.len() {
                self.release(i);
            }
            self.save();
            silica_rt::exit(0);
        }
    }
}

/// The log ring in the frame `cap`, mapped, if it is one.
fn ring_in(cap: Cap) -> Option<(Consumer<RECORD>, mem::Lent)> {
    let Ok(Some(slot)) = sys::inspect_slot(slots::SPACE, cap.0) else { return None };
    if slot.ty != ObjectType::Frame || slot.bits != BITS {
        return None;
    }
    let mapped = mem::Lent::map(cap, BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let mut ring = Consumer::new(mapped.region(), RECORDS)?;
    let _ = ring.sleep();
    Some((ring, mapped))
}

/// The slot holding directory entry `entry`'s ring.
fn ring_slot(entry: usize) -> Cap {
    Cap(slots::FIRST_GRANT + 3 + entry as u64)
}

fn main(info: &'static ProcessInfo) -> i64 {
    let grant = |n: u64| Cap(slots::FIRST_GRANT + n);
    let directory = match mem::peer(grant(2), directory::BITS, Rights::READ) {
        Ok(d) => d,
        Err(e) => {
            println!("ERROR: logd: no ring directory: {e:?}");
            return 1;
        }
    };
    let klog = if info.args[1] != 0 { mem::peer(grant(info.args[1]), KLOG_BITS, Rights::READ).ok().map(|m| (m, 0u64)) } else { None };
    let mut log = Log {
        sources: Vec::new(),
        klog,
        kernel_src: Synthetic::new("kernel"),
        audit_src: Synthetic::new("audit"),
        audit_prev: [0u8; 32],
        audit_seq: 0,
        records: VecDeque::new(),
        record_bytes: 0,
        next_seq: 0,
        dropped_records: 0,
        directory,
        entries: (info.args[0] as usize).min(directory::ENTRIES),
        more: false,
        open: None,
        cut: None,
        keep: mem::peer(slots::KEEP, slots::KEEP_BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok(),
        text: String::new(),
    };
    // Every ring there is, and what was written before this service
    // started (or before it last ended).
    log.take_rings();
    log.restore();
    log.drain();
    serve_events(grant(0), grant(1), &mut log)
}
