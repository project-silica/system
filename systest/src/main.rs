#![no_std]
#![no_main]

use libsys::root::RootInfo;
use libsys::{self as sys, Cap, Error, MsgInfo, ObjectType, Rights, Wait};
use silica_formats::ramdisk;
use silica_proc::root::{self, Root, finish};
use silica_proc::{Child, FAULT_BADGE, Grant, Prepared, Program, report, spawn, spawn_prepared};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{free_slot, release_slot};
use silica_rt::mem::{self, Object};
use silica_rt::{EXIT_LABEL, print, println};

const SERVER: u64 = 0;
const CLIENT: u64 = 1;
const REVOKER: u64 = 2;
const HOG: u64 = 3;
const ONE_CALL: u64 = 4;
const TIME_WRITER: u64 = 5;
const TIME_READER: u64 = 6;
const BORROWER: u64 = 7;
const CHURN: u64 = 8;
const CACHE: u64 = 10;
const BLOCKS: u64 = 9;

const SECOND: u64 = 1_000_000_000;
const SEND: Rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);

struct Tests {
    root: Root,
    stress: &'static [u8],
    next_id: u64,
    children: [Option<Child>; 16],
    caps: [Option<Cap>; 16],
    objects: [Option<Object>; 8],
    pace: u64,
    time: Vec<Option<Object>>,
}

const REFERENCE_PACE_NS: u64 = 15 * SECOND;

const SAY_NS: u64 = 10 * SECOND;

type Outcome = Result<(), &'static str>;

impl Tests {
    fn time_on(&mut self, cpu: usize) -> Result<Cap, &'static str> {
        if cpu == 0 {
            return Ok(Cap(libsys::root::SLOT_CONTEXT));
        }
        if self.time[cpu].is_none() {
            let sc = Object::new(ObjectType::SchedContext, 0).map_err(|_| "no memory for a scheduling context")?;
            sys::sched_fair(sc.cap(), sys::SCHED_DEFAULT_WEIGHT, cpu, Cap(libsys::root::SLOT_SCHED))
                .map_err(|_| "cannot take a share of a processor")?;
            self.time[cpu] = Some(sc);
        }
        self.time[cpu].as_ref().map(Object::cap).ok_or("no scheduling context")
    }

    fn start(&mut self, role: u64, args: [u64; 2], cpu: u64, grants: &[Grant]) -> Result<(&Child, u64), &'static str> {
        self.start_with(role, [args[0], args[1], 0], cpu, grants)
    }

    fn start_with(&mut self, role: u64, args: [u64; 3], cpu: u64, grants: &[Grant]) -> Result<(&Child, u64), &'static str> {
        let sched = self.time_on((cpu % self.root.parent.cpus) as usize)?;
        self.next_id += 1;
        let place = self.children.iter_mut().find(|c| c.is_none()).ok_or("a test starts too many programs")?;
        let prog = Program {
            grants,
            args: [role, args[0], args[1], args[2], 0, 0, 0, 0],
            sched: Some(sched),
            ..Program::new(self.stress, self.next_id)
        };
        let child = spawn(&self.root.parent, &prog).map_err(|e| {
            println!("systest:   spawn failed: {e:?}");
            "cannot start a program"
        })?;
        Ok((place.insert(child), self.next_id))
    }

    fn patience(&self, within: u64) -> u64 {
        let scaled = u128::from(within) * u128::from(self.pace.max(REFERENCE_PACE_NS)) / u128::from(REFERENCE_PACE_NS);
        u64::try_from(scaled).unwrap_or(u64::MAX)
    }

    fn next_exit(&self, within: u64) -> Result<(u64, i64), &'static str> {
        self.next_exit_watching(within, None)
    }

    fn next_exit_watching(&self, within: u64, progress: Option<Cap>) -> Result<(u64, i64), &'static str> {
        let limit = self.patience(within);
        let began = silica_rt::clock().now();
        let (mut moved, mut said, mut signals) = (began, began, 0u64);
        let m = loop {
            let now = silica_rt::clock().now();
            if now - said >= SAY_NS {
                println!(
                    "systest:   waiting for its programs: {} s, the last progress {} s ago ({signals} signals; the limit {} s without)",
                    (now - began) / SECOND,
                    (now - moved) / SECOND,
                    limit / SECOND
                );
                said = now;
            }
            if now >= moved + limit {
                break None;
            }
            let until = (moved + limit).min(said + SAY_NS);
            let got = match progress {
                Some(p) => sys::recv_listening(self.root.parent.exit, p, Wait::Until(until)),
                None => sys::recv(self.root.parent.exit, Wait::Until(until)),
            };
            match got {
                Ok(m) if m.signals().is_some() => {
                    moved = silica_rt::clock().now();
                    signals += 1;
                }
                Ok(m) => break Some(m),
                Err(Error::Timeout) => {}
                Err(_) => break None,
            }
        };
        let Some(m) = m else {
            for c in self.children.iter().flatten() {
                match sys::inspect_thread(c.thread()) {
                    Ok(t) => println!(
                        "systest:   a program's thread: state {} on processor {}, ip {:#x}, waits on {:#x}",
                        t.state, t.cpu, t.ip, t.waits_on
                    ),
                    Err(e) => println!("systest:   a program's thread cannot be inspected: {e:?}"),
                }
            }
            return Err("a program did not finish in time (the lines above say where each one is)");
        };
        if m.info.label() != EXIT_LABEL {
            return Err("something other than an exit report arrived on the exit endpoint");
        }
        Ok((m.badge, m.words[0] as i64))
    }

    fn keep(&mut self, cap: Cap) -> Result<Cap, &'static str> {
        *self.caps.iter_mut().find(|c| c.is_none()).ok_or("a test makes too many capabilities")? = Some(cap);
        Ok(cap)
    }

    fn endpoint(&mut self) -> Result<Cap, &'static str> {
        self.object(ObjectType::Endpoint, 0)
    }

    fn notification(&mut self) -> Result<Cap, &'static str> {
        self.object(ObjectType::Notification, 0)
    }

    fn object(&mut self, ty: ObjectType, bits: u8) -> Result<Cap, &'static str> {
        let object = Object::new(ty, bits).map_err(|_| "cannot create a test object")?;
        let cap = object.cap();
        *self.objects.iter_mut().find(|o| o.is_none()).ok_or("a test makes too many objects")? = Some(object);
        Ok(cap)
    }

    fn clean(&mut self) -> Outcome {
        let mut result = Ok(());
        for c in self.children.iter_mut().filter_map(Option::take) {
            if c.destroy().is_err() {
                result = Err("cannot take back a program's memory");
            }
        }
        for cap in self.caps.iter_mut().rev().filter_map(Option::take) {
            #[allow(unsafe_code)]
            if unsafe { sys::cap_delete(cap) }.is_err() {
                result = Err("cannot delete a test's capability");
            }
            release_slot(cap.0);
        }
        for object in self.objects.iter_mut().filter_map(Option::take) {
            #[allow(unsafe_code)]
            unsafe {
                object.destroy()
            };
        }
        result
    }

    fn round_trips(&mut self, pairs: u64, count: u64, cpus: impl Fn(u64) -> (u64, u64)) -> Outcome {
        let mut clients = [0u64; 8];
        let progress = self.notification()?;
        for i in 0..pairs {
            let ep = self.endpoint()?;
            let (server_cpu, client_cpu) = cpus(i);
            self.start(SERVER, [0, 0], server_cpu, &[Grant::lend(ep, Rights::READ)])?;
            let grants = [Grant::badged(ep, SEND, 1), Grant::lend(progress, Rights::WRITE)];
            (_, clients[i as usize]) = self.start_with(CLIENT, [count, 0, 1], client_cpu, &grants)?;
        }
        for _ in 0..pairs {
            let (who, status) = self.next_exit_watching(120 * SECOND, Some(progress))?;
            if !clients[..pairs as usize].contains(&who) {
                return Err("a server exited");
            }
            if status != 0 {
                return Err("a client lost or miscounted a round trip (its line above says which)");
            }
        }
        Ok(())
    }

    fn moved_mid_call(&mut self) -> Outcome {
        const MOVES: u64 = 50;
        let cpus = self.root.parent.cpus;
        let start_pair = |t: &mut Self| -> Result<_, &'static str> {
            let ep = t.endpoint()?;
            let server = t.start(SERVER, [0, 0], 1, &[Grant::lend(ep, Rights::READ)])?.0.thread();
            let (client, id) = t.start(CLIENT, [200_000, 0], 2, &[Grant::badged(ep, SEND, 1)])?;
            Ok((server, client.thread(), id))
        };
        let (mut server, mut client, mut id) = start_pair(self)?;
        let (start, mut moves) = (silica_rt::clock().now(), 0u64);
        let (limit, mut said) = (self.patience(120 * SECOND), start);
        loop {
            match sys::recv(self.root.parent.exit, Wait::Until(silica_rt::clock().now() + 50_000)) {
                Ok(m) if m.badge == id && m.words[0] == 0 => {
                    if moves >= MOVES {
                        break;
                    }
                    self.clean()?;
                    (server, client, id) = start_pair(self)?;
                }
                Ok(m) => {
                    println!("systest:   exit report from {} (client {id}, server {}): status {}", m.badge, id - 1, m.words[0] as i64);
                    return Err("the client lost or repeated a round trip, or the server exited (a line above says which)");
                }
                Err(Error::Timeout) => {}
                Err(_) => return Err("cannot receive exit reports"),
            }
            let now = silica_rt::clock().now();
            if now - start > limit {
                println!("systest:   the pair was moved {moves} times in {} s", limit / SECOND);
                return Err("the round trips did not finish in time (120 s at the reference pace)");
            }
            if now - said >= SAY_NS {
                println!("systest:   moving the pair: {moves} moves, {} s", (now - start) / SECOND);
                said = now;
            }
            moves += 1;
            for (thread, k) in [(client, 0), (server, 3)] {
                let time = self.time_on(((moves + k) % cpus) as usize)?;
                sys::thread_bind(thread, time).map_err(|_| "cannot move a running program")?;
            }
        }
        println!("systest: the pair was moved {moves} times during its round trips");
        Ok(())
    }

    fn revoke_and_regrant(&mut self) -> Outcome {
        let ep = self.endpoint()?;
        self.start(SERVER, [0, 0], 1, &[Grant::lend(ep, Rights::READ)])?;
        let (client, id) = self.start(CLIENT, [1_000_000, 1], 2, &[])?;
        let source = Grant::lend(ep, SEND);
        let space = Grant::lend(client.space(), Rights::ALL);
        self.start(REVOKER, [200_000, 0], 3, &[source, space])?;
        match self.next_exit(300 * SECOND)? {
            (who, 0) if who == id => Ok(()),
            (who, _) if who == id => Err("the client lost a round trip or was never revoked (its line above says which)"),
            _ => Err("the server or the revoker exited"),
        }
    }

    fn object_storage(&mut self) -> Outcome {
        let space = Object::new(ObjectType::CapSpace, 8).map_err(|_| "cannot allocate a 256-slot CapSpace")?;
        let endpoint = self.endpoint()?;
        let copied = sys::cap_derive(space.cap(), 255, endpoint, Rights::READ, 0);
        #[allow(unsafe_code)]
        unsafe {
            space.destroy()
        };
        copied.map_err(|_| "cannot use the last slot of the allocated CapSpace")
    }

    fn abandoned_time_page(&mut self) -> Outcome {
        let page = self.object(ObjectType::Frame, 12)?;
        let (_, writer) = self.start(TIME_WRITER, [0, 0], 0, &[Grant::lend(page, Rights(Rights::READ.0 | Rights::WRITE.0))])?;
        if self.next_exit(SECOND)? != (writer, 0) {
            return Err("writer failed before leaving the time page mid-update");
        }
        let (_, reader) = self.start(TIME_READER, [0, 0], 0, &[Grant::lend(page, Rights::READ)])?;
        if self.next_exit(SECOND)? != (reader, 0) {
            return Err("reader accepted an unfinished time update");
        }
        Ok(())
    }

    fn lent_memory_taken_back_any_number_of_times(&mut self) -> Outcome {
        const CYCLES: u64 = 200;
        const BITS: u64 = 16;
        let slot = self.children.iter().position(Option::is_none).ok_or("a test starts too many programs")?;
        let (_, id) = self.start_with(BORROWER, [CYCLES, BITS, 0], 0, &[])?;
        let deadline = silica_rt::clock().now() + self.patience(60 * SECOND);
        let mut answered = 0u64;
        loop {
            let m = sys::recv(self.root.parent.exit, Wait::Until(deadline)).map_err(|_| "the borrower did not finish in time")?;
            if m.badge == id | FAULT_BADGE {
                if !self.children[slot].as_mut().is_some_and(|c| c.answer_peer_fault(&m)) {
                    println!("systest:   the borrower faulted at {:#x} after {answered} pages of zeros", m.words[1]);
                    return Err("the borrower was stopped for touching lent memory taken back");
                }
                answered += 1;
                continue;
            }
            if m.badge != id || m.info.label() != EXIT_LABEL {
                return Err("something other than the borrower's faults and exit arrived");
            }
            println!("systest:   {answered} pages of zeros answered over {CYCLES} lends");
            return match m.words[0] as i64 {
                0 if answered >= CYCLES << (BITS - 12) => Ok(()),
                0 => Err("the borrower touched fewer pages than it was taken back from"),
                _ => {
                    Err("the borrower read lent memory after it was taken back, or mapped a lend at fresh addresses (its line says which)")
                }
            };
        }
    }

    fn blocks_given_back_serve_any_size(&mut self) -> Outcome {
        let (_, id) = self.start_with(BLOCKS, [16, 20, 0], 0, &[])?;
        match self.next_exit(60 * SECOND)? {
            (who, 0) if who == id => Ok(()),
            (who, _) if who == id => Err("memory given back in small blocks did not serve large ones (the program's line says how many)"),
            _ => Err("something other than the block program ended"),
        }
    }

    fn a_program_told_its_memory_is_low_keeps_serving(&mut self) -> Outcome {
        const REQUESTS: u64 = 200;
        let (_, id) = self.start_with(CACHE, [REQUESTS, 1, 0], 0, &[])?;
        match self.next_exit(60 * SECOND)? {
            (who, 0) if who == id => {}
            (who, s) if who == id => {
                println!("systest:   watching its memory, the server stopped at request {}", s - 100);
                return Err("a program watching its memory ran out in the middle of a request");
            }
            _ => return Err("something other than the caching server ended"),
        }
        let (_, id) = self.start_with(CACHE, [REQUESTS, 0, 0], 0, &[])?;
        match self.next_exit(60 * SECOND)? {
            (who, s) if who == id && s >= 100 => {
                println!("systest:   not watching, the same server ran out at request {}", s - 100);
                Ok(())
            }
            (who, _) if who == id => Err("the caching server never ran out of memory unwatched: the test puts it under no pressure"),
            _ => Err("something other than the caching server ended"),
        }
    }

    fn heap_churn(&mut self) -> Outcome {
        let (_, id) = self.start_with(CHURN, [4, 0, 0], 0, &[])?;
        match self.next_exit(60 * SECOND)? {
            (who, 0) if who == id => Ok(()),
            (who, s) if who == id => {
                println!("systest:   the churning program ended with status {s} (10 x round + size: 0 small, 1 32 KiB, 2 256 KiB)");
                Err("a program's heap did not reuse what it freed at one size for another")
            }
            _ => Err("something other than the churning program ended"),
        }
    }

    fn a_program_starts_from_memory_in_pieces(&mut self) -> Outcome {
        const BITS: u8 = 23;
        let mut held: Vec<(Cap, u8)> = Vec::new();
        let outcome = (|| {
            let mut whole = Vec::new();
            while let Ok(b) = mem::alloc(BITS) {
                whole.push(b);
            }
            while let Ok(b) = mem::alloc(BITS - 1) {
                held.push((b, BITS - 1));
            }
            if whole.len() < 2 {
                return Err("the machine has too little memory for the test");
            }
            let mut free_later = Vec::new();
            for b in whole {
                #[allow(unsafe_code)]
                unsafe {
                    mem::free(b, BITS)
                };
                let one = mem::alloc(BITS - 1).map_err(|_| "a block given back did not serve its halves")?;
                let two = mem::alloc(BITS - 1).map_err(|_| "a block given back did not serve its halves")?;
                held.push((one, BITS - 1));
                free_later.push(two);
            }
            for b in free_later {
                #[allow(unsafe_code)]
                unsafe {
                    mem::free(b, BITS - 1)
                };
            }
            if let Ok(b) = mem::alloc(BITS) {
                held.push((b, BITS));
                return Err("a whole block was still free: the test does not build the case");
            }
            let sched = self.time_on(0)?;
            self.next_id += 1;
            let id = self.next_id;
            let place = self.children.iter_mut().find(|c| c.is_none()).ok_or("a test starts too many programs")?;
            let prog = Program {
                args: [BLOCKS, 16, 20, 3 << 20, 0, 0, 0, 0],
                sched: Some(sched),
                mem_bits: BITS,
                ..Program::new(self.stress, id)
            };
            let child = spawn(&self.root.parent, &prog).map_err(|e| {
                println!("systest:   spawn failed: {e:?} ({} bytes free)", mem::available());
                "a program was not started from two halves of its budget"
            })?;
            *place = Some(child);
            match self.next_exit(60 * SECOND)? {
                (who, 0) if who == id => Ok(()),
                (who, _) if who == id => Err("a program started from two halves did not get all of its memory"),
                _ => Err("something other than the block program ended"),
            }
        })();
        for (b, bits) in held {
            #[allow(unsafe_code)]
            unsafe {
                mem::free(b, bits)
            };
        }
        outcome
    }

    fn a_program_gets_what_its_objects_leave(&mut self) -> Outcome {
        self.uses_all_but_two_mib_of(8 << 20)
    }

    fn a_program_gets_memory_that_is_no_power_of_two(&mut self) -> Outcome {
        self.uses_all_but_two_mib_of(14 << 20)
    }

    fn uses_all_but_two_mib_of(&mut self, bytes: u64) -> Outcome {
        let sched = self.time_on(0)?;
        self.next_id += 1;
        let id = self.next_id;
        let place = self.children.iter_mut().find(|c| c.is_none()).ok_or("a test starts too many programs")?;
        let prog = Program {
            args: [BLOCKS, 16, 17, bytes - (2 << 20), 0, 0, 0, 0],
            sched: Some(sched),
            stack_bits: 20,
            ..Program::new(self.stress, id)
        };
        let prog = prog.memory(bytes).ok_or("no memory for the program")?;
        let child = spawn(&self.root.parent, &prog).map_err(|_| "the program did not start")?;
        *place = Some(child);
        match self.next_exit(60 * SECOND)? {
            (who, 0) if who == id => Ok(()),
            (who, 4) if who == id => Err("a program did not get the memory its objects leave over"),
            (who, _) if who == id => Err("a program could not allocate all of its memory"),
            _ => Err("something other than the block program ended"),
        }
    }

    fn a_large_program_starts(&mut self) -> Outcome {
        let mut image = self.stress.to_vec();
        let at = |f: &[u8], at: usize, n: usize| f[at..at + n].iter().rev().fold(0usize, |v, b| v << 8 | *b as usize);
        let (first, size, count) = (at(&image, 32, 8), at(&image, 54, 2), at(&image, 56, 2));
        let header = (0..count).map(|i| first + i * size).find(|h| at(&image, *h, 4) != 1).ok_or("stress has no header to spare")?;
        for (word, value) in [1 | 5 << 32, 0, 0x1041_4000, 0x1041_4000, 0, 40 << 20, 0x1000].into_iter().enumerate() {
            image[header + 8 * word..][..8].copy_from_slice(&u64::to_le_bytes(value));
        }
        let shared = Prepared::new(&self.root.parent, &image).map_err(|_| "a large image was not loaded")?;
        let sched = self.time_on(0)?;
        self.next_id += 1;
        let id = self.next_id;
        let args = [BLOCKS, 16, 16, 1 << 16, 0, 0, 0, 0];
        let prog = Program { args, sched: Some(sched), ..Program::new(&[], id) };
        let child = spawn_prepared(&self.root.parent, &shared, &prog).map_err(|e| {
            println!("systest:   spawn failed: {e:?} ({} bytes free)", mem::available());
            "a large program was not started"
        })?;
        let ended = self.next_exit(60 * SECOND);
        child.destroy().map_err(|_| "cannot end the large program")?;
        if ended? == (id, 0) { Ok(()) } else { Err("the large program did not run") }
    }

    fn failed_spawn_returns_grants(&mut self) -> Outcome {
        let endpoint = self.endpoint()?;
        let memory = self.object(ObjectType::Untyped, 12)?;
        let inspect = |cap: Cap| {
            sys::inspect_slot(silica_rt::slots::SPACE, cap.0)
                .map_err(|_| "cannot inspect grant")?
                .ok_or("failed spawn lost the parent's grant")
        };
        let before = (inspect(endpoint)?, inspect(memory)?);
        let grants =
            [Grant::lend(endpoint, Rights::READ), Grant::give(memory), Grant::none(), Grant::give(endpoint), Grant::give(endpoint)];
        let prog = Program { grants: &grants, ..Program::new(self.stress, self.next_id + 1) };
        match spawn(&self.root.parent, &prog) {
            Err(silica_proc::SpawnError::Kernel(Error::BadCap)) => {}
            Err(_) => return Err("spawn failed before the duplicate give"),
            Ok(child) => {
                child.destroy().map_err(|_| "cannot destroy unexpected child")?;
                return Err("gave the same capability twice");
            }
        }
        if before != (inspect(endpoint)?, inspect(memory)?) {
            return Err("failed spawn changed the parent's grants");
        }
        Ok(())
    }

    fn exhaustion(&mut self) -> Outcome {
        let ep = self.endpoint()?;
        self.start(SERVER, [0, 0], 1, &[Grant::lend(ep, Rights::READ)])?;
        let (_, client) = self.start(CLIENT, [200_000, 0], 2, &[Grant::badged(ep, SEND, 1)])?;
        let (_, hog) = self.start(HOG, [0, 0], 3, &[])?;
        for _ in 0..2 {
            match self.next_exit(60 * SECOND)? {
                (who, 0) if who == client || who == hog => {}
                (who, _) if who == hog => return Err("the program that ran out of memory did not get NoMemory"),
                _ => return Err("the pair beside the program that ran out of memory failed"),
            }
        }
        self.clean()?;
        for _ in 0..3 {
            self.start(HOG, [0, 0], 0, &[])?;
        }
        for _ in 0..3 {
            if self.next_exit(60 * SECOND)?.1 != 0 {
                return Err("after the memory came back, a program could not use it");
            }
        }
        Ok(())
    }

    fn the_debug_console_lists_every_thread_and_capability(&mut self) -> Outcome {
        let ep = self.endpoint()?;
        let (server, _) = self.start(SERVER, [0, 0], 1, &[Grant::lend(ep, Rights::READ)])?;
        let (thread, space) = (server.thread(), server.space());
        let until = silica_rt::clock().now() + 10 * SECOND;
        while sys::inspect_thread(thread).map(|t| t.state) != Ok(sys::THREAD_RECEIVING) {
            if silica_rt::clock().now() > until {
                return Err("the server never waited on its endpoint");
            }
            sys::yield_now();
        }
        let mut text = Text::new();
        let (caps, threads) = report(&mut text, "server", space).map_err(|_| "the report could not read the server")?;
        print!("{}", text.as_str());
        let ep_id = sys::inspect_slot(self.root.parent.space, ep.0).ok().flatten().ok_or("the endpoint is gone")?.object;
        let grant =
            sys::inspect_slot(space, silica_rt::slots::FIRST_GRANT).ok().flatten().ok_or("the server's first grant slot is empty")?;
        if grant.ty != ObjectType::Endpoint || grant.object != ep_id {
            return Err("the server's first grant is not the endpoint it was given");
        }
        let want_slot = format_args!("  slot {}: Endpoint rights r--- ", silica_rt::slots::FIRST_GRANT);
        let mut line = Text::new();
        let _ = core::fmt::Write::write_fmt(&mut line, want_slot);
        if !text.as_str().contains(line.as_str()) {
            return Err("the report does not list the granted endpoint with its rights");
        }
        let mut waiting = Text::new();
        let _ = core::fmt::Write::write_fmt(&mut waiting, format_args!("receiving on processor 1, at "));
        if threads != 1 || caps < 7 || !text.as_str().contains(waiting.as_str()) {
            return Err("the report does not show the one thread, receiving, with every capability");
        }
        let mut on = Text::new();
        let _ = core::fmt::Write::write_fmt(&mut on, format_args!("waiting on {ep_id:#x}"));
        if !text.as_str().contains(on.as_str()) {
            return Err("the report does not say which object the thread waits on");
        }
        Ok(())
    }

    fn revoked_mid_call(&mut self) -> Outcome {
        let ep = self.endpoint()?;
        let lent = self.keep(Cap(free_slot().ok_or("the root CapSpace is full")?))?;
        sys::cap_derive(self.root.parent.space, lent.0, ep, SEND, 5).map_err(|_| "cannot derive the capability to lend")?;
        let (_, id) = self.start(ONE_CALL, [0, 0], 1, &[Grant::lend(lent, SEND)])?;
        let m = sys::recv(ep, Wait::Until(silica_rt::clock().now() + 10 * SECOND)).map_err(|_| "the call did not arrive")?;
        if (m.badge, m.words[0]) != (5, 41) {
            return Err("the call arrived with the wrong badge or word");
        }
        #[allow(unsafe_code)]
        unsafe { sys::cap_revoke(lent) }.map_err(|_| "cannot revoke the lent capability")?;
        if self.next_exit(10 * SECOND)? != (id, Error::Gone as i64) {
            return Err("the caller's call did not fail with Gone");
        }
        if sys::reply(MsgInfo::new(0, 1), [42, 0, 0, 0]) != Err(Error::NoCaller) {
            return Err("the server's reply did not fail with NoCaller");
        }
        Ok(())
    }
}

#[unsafe(no_mangle)]
extern "C" fn silica_main(info: &'static RootInfo, s0: u64, s1: u64, s2: u64, s3: u64) -> ! {
    let secret = [s0, s1, s2, s3];
    let root = match root::start(info, secret) {
        Ok(r) => r,
        Err(e) => {
            println!("ERROR: systest: {e}");
            finish(false)
        }
    };
    let mut root = root;
    root.parent = silica_proc::Parent { fault: root.parent.exit, ..root.parent };
    let Some(stress) = ramdisk::find(root.archive, "stress") else {
        println!("ERROR: systest: the ramdisk has no program named stress");
        finish(false)
    };
    let cpus = root.parent.cpus;
    let mut t = Tests {
        root,
        stress,
        next_id: 0,
        children: [const { None }; 16],
        caps: [None; 16],
        objects: [const { None }; 8],
        pace: 0,
        time: (0..cpus).map(|_| None).collect(),
    };
    let mut failed = false;
    type Test = fn(&mut Tests) -> Outcome;
    let tests: [(&str, Test); 20] = [
        ("the_processors_instructions_are_in_use_and_right", |_| the_processors_instructions_are_in_use_and_right()),
        ("lent_memory_taken_back_any_number_of_times", Tests::lent_memory_taken_back_any_number_of_times),
        ("memory_freed_at_one_size_serves_another", Tests::heap_churn),
        ("blocks_given_back_serve_any_size", Tests::blocks_given_back_serve_any_size),
        ("a_program_told_its_memory_is_low_keeps_serving", Tests::a_program_told_its_memory_is_low_keeps_serving),
        ("runtime_allocates_capspace_storage", Tests::object_storage),
        ("time_reader_survives_its_writer", Tests::abandoned_time_page),
        ("failed_spawn_returns_grants", Tests::failed_spawn_returns_grants),
        ("a_program_starts_from_memory_in_pieces", Tests::a_program_starts_from_memory_in_pieces),
        ("a_program_gets_what_its_objects_leave", Tests::a_program_gets_what_its_objects_leave),
        ("a_program_gets_memory_that_is_no_power_of_two", Tests::a_program_gets_memory_that_is_no_power_of_two),
        ("a_large_program_starts", Tests::a_large_program_starts),
        ("a_million_round_trips_on_one_processor", |t| t.round_trips(1, 1_000_000, |_| (1, 1))),
        ("a_million_round_trips_across_processors", |t| t.round_trips(1, 1_000_000, |_| (1, 2))),
        ("four_pairs_on_eight_processors", |t| t.round_trips(4, 250_000, |i| (2 * i, 2 * i + 1))),
        ("a_million_round_trips_while_the_capability_is_revoked_and_regranted", Tests::revoke_and_regrant),
        ("programs_moved_between_processors_mid_call_lose_nothing", Tests::moved_mid_call),
        ("running_out_of_memory_is_an_error_to_that_program_only", Tests::exhaustion),
        ("a_capability_revoked_mid_call_fails_the_call_on_both_sides", Tests::revoked_mid_call),
        ("the_debug_console_lists_every_thread_and_capability", Tests::the_debug_console_lists_every_thread_and_capability),
    ];
    println!("systest: {cpus} processors, {} tests", tests.len());
    for (name, test) in tests {
        let began = silica_rt::clock().now();
        let outcome = test(&mut t).and(t.clean()).or_else(|e| t.clean().and(Err(e)).or(Err(e)));
        let took = silica_rt::clock().now() - began;
        if name == "a_million_round_trips_on_one_processor" && outcome.is_ok() {
            t.pace = took;
        }
        match outcome {
            Ok(()) => println!("TEST {name} PASS ({} ms)", took / 1_000_000),
            Err(why) => {
                println!("ERROR: systest: {name}: {why}");
                failed = true;
            }
        }
    }
    if failed {
        finish(false);
    }
    println!("SYSTEST OK");
    finish(true)
}

fn first_zero(bytes: &[u8]) -> Option<usize> {
    unsafe extern "C" {
        fn memchr(p: *const u8, byte: i32, n: usize) -> *const u8;
    }
    #[allow(unsafe_code)]
    let at = unsafe { memchr(bytes.as_ptr(), 0, bytes.len()) };
    (!at.is_null()).then(|| at.addr() - bytes.as_ptr().addr())
}

fn memory_moves_and_compares_as_bytes_do() -> Outcome {
    const N: usize = 1024;
    let byte = |i: usize| (i * 7 + i / 251) as u8;
    let start: [u8; N] = core::array::from_fn(byte);
    for n in 0..400 {
        for (from, to) in [(64, 1), (64, 63), (64, 65), (64, 96), (65, 500), (500, 67)] {
            let mut m = start;
            m.copy_within(from..from + core::hint::black_box(n), to);
            let right = |(i, b): (usize, &u8)| *b == byte(if (to..to + n).contains(&i) { i - to + from } else { i });
            if !m.iter().enumerate().all(right) {
                println!("systest: {n} bytes from {from} to {to}");
                return Err("memory moved wrong");
            }
        }
        let (at, mut m) = (n % 33, start);
        m[at..at + core::hint::black_box(n)].fill(0xA5);
        if !m.iter().enumerate().all(|(i, b)| *b == if (at..at + n).contains(&i) { 0xA5 } else { byte(i) }) {
            return Err("memory set wrong");
        }
        if n == 0 {
            continue;
        }
        for d in [0, n / 2, n - 1] {
            let mut m = start;
            m[at + d] ^= 0x80;
            let (a, b) = (&start[at..at + core::hint::black_box(n)], &m[at..at + n]);
            if a == b || a.cmp(b) != a[d].cmp(&b[d]) || a[..d] != b[..d] {
                return Err("memory compared wrong");
            }
            m = [1; N];
            m[at + d] = 0;
            if first_zero(&m[at..at + n]) != Some(d) || first_zero(&m[at..at + d]).is_some() {
                return Err("a byte was not found where it is");
            }
        }
    }
    Ok(())
}

fn the_processors_instructions_are_in_use_and_right() -> Outcome {
    let has = silica_accel::features();
    println!("systest: in use: {has:?}");
    if has == silica_accel::Features::NONE {
        return Err("no processor feature reached the program");
    }
    memory_moves_and_compares_as_bytes_do()?;
    let mut a = [b'a'; 1000];
    if silica_accel::crc32::crc32(&a) != 0x9A38_DA03 {
        return Err("a wrong CRC-32");
    }
    let mut h = silica_crypto::sha256::Sha256::new();
    for _ in 0..1000 {
        h.update(&a);
    }
    if h.finish()[..8] != [0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92] {
        return Err("a wrong SHA-256");
    }
    let (key, nonce) = ([7; 32], [9; 12]);
    let sealer = silica_crypto::aes_gcm::Key::new(&[7; 16]);
    let mut sealed = [b'a'; 1016];
    sealer.seal(&nonce, b"systest", &mut sealed);
    if sealed[1000..] != [0x65, 0xab, 0x88, 0xef, 0xd1, 0x6e, 0x3e, 0xe4, 0x90, 0x26, 0x55, 0x65, 0x70, 0x45, 0xe7, 0xc2] {
        return Err("a wrong AES-128-GCM tag");
    }
    sealer.open(&nonce, b"systest", &mut sealed).map_err(|_| "a message sealed with AES did not open")?;
    if sealed[..1000] != [b'a'; 1000] {
        return Err("a message sealed with AES opened as another");
    }
    let mut tag = silica_crypto::aead::seal_detached(&key, &nonce, b"systest", &mut a);
    if tag != [0xb5, 0x7e, 0x28, 0x90, 0xe4, 0x93, 0xb3, 0x5d, 0xd3, 0xdf, 0x56, 0x7e, 0x5b, 0x7e, 0x8b, 0x36] {
        return Err("a wrong ChaCha20-Poly1305 tag");
    }
    silica_crypto::aead::open_detached(&key, &nonce, b"systest", &mut a, &tag).map_err(|_| "a sealed message did not open")?;
    if a != [b'a'; 1000] {
        return Err("a sealed message opened as another");
    }
    tag[0] ^= 1;
    match silica_crypto::aead::open_detached(&key, &nonce, b"systest", &mut a, &tag) {
        Ok(()) => Err("a changed tag was accepted"),
        Err(_) => Ok(()),
    }
}

struct Text {
    buf: [u8; 4096],
    len: usize,
}

impl Text {
    fn new() -> Text {
        Text { buf: [0; 4096], len: 0 }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}
