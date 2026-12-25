#![no_std]
#![no_main]

use silica_block::client::{Disk, Error as DiskError};
use silica_block::{Op, Request};
use silica_protocols::console::terminal;
use silica_protocols::log::reader as log;
use silica_protocols::system::manager as system;
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Memory;
use silica_rt::sys::Cap;
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const ROUNDS: u32 = 10;
const EVERY_NS: u64 = 200_000_000;
const RECOVERY_NS: u64 = 250_000_000;
const DEPTH: u64 = 16;
const LINE_NS: u64 = 5_000_000;

fn grant(n: u64) -> Cap {
    Cap(slots::FIRST_GRANT + n)
}

fn now() -> u64 {
    silica_rt::clock().now()
}

fn main(info: &'static ProcessInfo) -> i64 {
    match placed(info).and_then(|()| run()) {
        Ok(()) => {
            println!("SVCLOAD OK");
            0
        }
        Err(e) => {
            println!("ERROR: svcload: {e}");
            1
        }
    }
}

struct Load {
    system: system::Client<Channel, Handle>,
    slowest: u64,
}

impl Load {
    fn restart(&mut self, name: &str, mut probe: impl FnMut() -> bool) -> Result<(), String> {
        let start = now();
        self.system.restart(name).map_err(|e| format!("restarting {name}: {e:?}"))?;
        let restarted = now() - start;
        while !probe() {
            if now() - start > RECOVERY_NS {
                break;
            }
            silica_rt::sys::yield_now();
        }
        let took = now() - start;
        if took > RECOVERY_NS {
            return Err(format!(
                "{name} took {} ms to answer after its restart (the restart itself {} ms); the deadline is {} ms",
                took / 1_000_000,
                restarted / 1_000_000,
                RECOVERY_NS / 1_000_000
            ));
        }
        self.slowest = self.slowest.max(took);
        Ok(())
    }

    fn said(&mut self, name: &str) {
        println!("svcload: {name} restarted {ROUNDS} times under load; slowest recovery {} us", self.slowest / 1000);
        self.slowest = 0;
    }
}

fn scopes_hold(system: &mut system::Client<Channel, Handle>) -> Result<(), String> {
    let refused = |what: &str, r: Result<(), system::Error>| match r {
        Err(system::Error::Refused) => Ok(()),
        other => Err(format!("{what} with observe+control+logs only: {other:?}, not refused")),
    };
    refused("stage", system.stage(0, b"\x7fELF").map(|_| ()).map_err(err))?;
    refused("program", system.program(1 << 24).map(|_| ()).map_err(err))?;
    refused("update", system.update("httpd", 4).map(|_| ()).map_err(err))?;
    refused("revert", system.revert("httpd").map(|_| ()).map_err(err))?;
    refused("shutdown", system.shutdown(false).map(|_| ()).map_err(err))?;
    let slot = silica_rt::ipc::free_slot().ok_or("no slot")?;
    let all = silica_protocols::scope::of(u64::MAX) << silica_protocols::scope::SHIFT;
    if silica_rt::sys::cap_derive(slots::SPACE, slot, grant(0), silica_rt::sys::Rights::WRITE, (1 << 32) | all).is_ok() {
        return Err(String::from("a capability to the service manager was given a badge of every scope by its holder"));
    }
    silica_rt::ipc::release_slot(slot);
    let listed = system.list(0).map_err(|e| format!("list, which observe allows: {e:?}"))?;
    if listed.services.iter().next().is_none() {
        return Err(String::from("list, which observe allows, answered no service"));
    }
    println!("svcload: the service manager refuses stage, program, update, revert and shutdown to a holder of observe+control+logs");
    Ok(())
}

fn reports_are_not_obeyed(system: &mut system::Client<Channel, Handle>) -> Result<(), String> {
    use silica_rt::sys::{self, MsgInfo};
    for need in 0..5u64 {
        for label in [2, 0xFFFF_FFFF, 77] {
            sys::send(slots::PARENT, MsgInfo::new(label, 1), [need, 0, 0, 0]).map_err(|e| format!("telling the service manager: {e:?}"))?;
        }
    }
    let mut from = 0;
    loop {
        let listed = system.list(from).map_err(|e| format!("list after the reports: {e:?}"))?;
        for s in listed.services.iter() {
            if s.failures != 0 {
                return Err(format!(
                    "{} was ended on this program's word that it left a call unanswered ({} failures)",
                    s.name, s.failures
                ));
            }
        }
        if listed.next <= from {
            break;
        }
        from = listed.next;
    }
    println!("svcload: the service manager ends no provider on a client's word");
    Ok(())
}

const LOGS: u32 = 36;

fn logs_bounded(system: &mut system::Client<Channel, Handle>) -> Result<u32, String> {
    let mut rings = silica_rt::alloc::vec::Vec::new();
    let mut given = 0;
    for n in 0..LOGS + 8 {
        let ring = Memory::new(silica_rt::log::BITS).map_err(|e| format!("no memory for a ring: {e:?}"))?;
        let lent = Handle::new(Cap(silica_rt::ipc::free_slot().ok_or("no slot")?));
        silica_rt::sys::cap_derive(slots::SPACE, lent.cap().0, ring.frame(), silica_rt::sys::Rights(3), 0)
            .map_err(|e| format!("deriving a ring: {e:?}"))?;
        match system.add_log(&flood_name(n), lent) {
            Ok(_) => given += 1,
            Err(silica_idl_rt::CallError::Error(system::Error::Refused)) => break,
            Err(e) => return Err(format!("add_log {n}: {e:?}")),
        }
        rings.push(ring);
    }
    if given != LOGS {
        return Err(format!("one service was given {given} logs; its declaration gives it {LOGS}"));
    }
    system.memory().map_err(|e| format!("memory, which observe allows, after the flood: {e:?}"))?;
    println!("svcload: one service is given the {given} logs it is declared and refused the next");
    core::mem::forget(rings);
    Ok(given)
}

fn flood_name(n: u32) -> String {
    format!("flood{n:02}-{}", "x".repeat(56))
}

fn log_sources_paged(given: u32) -> Result<(), String> {
    let mut reader = log::Client::<Channel, Handle>::from(Channel::new(grant(2)));
    let nap =
        silica_rt::mem::OwnedObject::new(silica_rt::sys::ObjectType::Notification, 0).map_err(|e| format!("no notification: {e:?}"))?;
    let deadline = now() + 2_000_000_000;
    loop {
        let (mut found, mut parts, mut from, mut all) = (0, 0, 0, 0);
        loop {
            let part = reader.sources(from).map_err(|e| format!("sources from {from}: {e:?}"))?;
            parts += 1;
            for s in part.sources.iter() {
                all += 1;
                found += (0..given).any(|n| s.name.strip_prefix("svcload/") == Some(flood_name(n).as_str())) as u32;
            }
            if part.next <= from {
                break;
            }
            from = part.next;
        }
        if found == given && parts > 1 {
            println!("svcload: the log lists {all} sources in {parts} parts, all {given} flood logs among them");
            return Ok(());
        }
        if now() > deadline {
            return Err(format!("the log listed {found} of {given} flood logs among {all} sources in {parts} parts"));
        }
        let _ = silica_rt::sys::recv(nap.cap(), silica_rt::sys::Wait::Until(now() + 50_000_000));
    }
}

fn err(e: silica_idl_rt::CallError<system::Error>) -> system::Error {
    match e {
        silica_idl_rt::CallError::Error(e) => e,
        silica_idl_rt::CallError::Transport(_) => system::Error::Unknown(u32::MAX),
    }
}

fn placed(info: &ProcessInfo) -> Result<(), String> {
    let me = silica_rt::sys::inspect_thread(slots::THREAD).map_err(|e| format!("inspecting this thread: {e:?}"))?;
    let want = if info.cpus > 1 { 1 } else { 0 };
    if me.cpu != want {
        return Err(format!("declared cpu=any on a machine of {} processors, it runs on processor {}, not {want}", info.cpus, me.cpu));
    }
    println!("svcload: placed on processor {} of {}, as its declaration lets the service manager choose", me.cpu, info.cpus);
    Ok(())
}

fn run() -> Result<(), String> {
    let mut load = Load { system: system::Client::from(Channel::new(grant(0))), slowest: 0 };
    scopes_hold(&mut load.system)?;
    reports_are_not_obeyed(&mut load.system)?;
    let total = |m: system::MemoryReply| m.free + m.held;
    let before = total(load.system.memory().map_err(|e| format!("memory: {e:?}"))?);
    let given = logs_bounded(&mut load.system)?;
    log_sources_paged(given)?;
    partitions(&mut load)?;
    devmgr(&mut load)?;
    logd(&mut load)?;
    console(&mut load)?;
    shell(&mut load)?;
    let after = total(load.system.memory().map_err(|e| format!("memory: {e:?}"))?);
    if after != before {
        return Err(format!("the service manager could give out or had given {before} bytes before the restarts and {after} after"));
    }
    let mut from = 0;
    loop {
        let listed = load.system.list(from).map_err(|e| format!("list: {e:?}"))?;
        for s in listed.services.iter() {
            if s.failures != 0 {
                return Err(format!("{} failed {} times while the services under it restarted", s.name, s.failures));
            }
        }
        if listed.next <= from {
            return Ok(());
        }
        from = listed.next;
    }
}

struct Reads {
    disk: Disk,
    _buffer: Memory,
    done: u64,
}

impl Reads {
    fn new() -> Result<Reads, String> {
        let mut parts = silica_block::partitions::Client::<Channel, Handle>::from(Channel::new(grant(1)));
        let id = parts.list(0).map_err(|e| format!("partitions: {e:?}"))?.partitions.iter().next().map(|p| p.id);
        let id = id.ok_or("the disk has no partition to read")?;
        let mut disk = Disk::open_partition(grant(1), id).map_err(|e| format!("opening partition {id:#x}: {e:?}"))?;
        let buffer = Memory::new(16).map_err(|_| "no memory for the reads")?;
        disk.add_memory(0, &buffer, true).map_err(|e| format!("registering memory: {e:?}"))?;
        let mut reads = Reads { disk, _buffer: buffer, done: 0 };
        for tag in 0..DEPTH {
            reads.send(tag)?;
        }
        reads.disk.kick();
        Ok(reads)
    }

    fn send(&mut self, tag: u64) -> Result<(), String> {
        let r = Request { op: Op::Read, memory: 0, block: tag, offset: (tag * 512) as u32, blocks: 1, tag };
        self.disk.submit(&r).map_err(|e| format!("a read could not be sent: {e:?}"))
    }

    fn pump(&mut self) -> Result<(), String> {
        let mut sent = false;
        while let Some(c) = self.disk.poll().map_err(|e| format!("reading the partition: {e:?}"))? {
            c.status.map_err(|e| format!("a read of the partition failed: {e:?}"))?;
            self.done += 1;
            self.send(c.tag)?;
            sent = true;
        }
        if sent {
            self.disk.kick();
        }
        Ok(())
    }

    fn finish(mut self) -> Result<u64, String> {
        let deadline = now() + 5_000_000_000;
        while self.disk.in_progress() > 0 {
            match self.disk.wait(Some(deadline)) {
                Ok(c) => c.status.map_err(|e| format!("a read of the partition failed: {e:?}"))?,
                Err(DiskError::Timeout) => return Err(String::from("reads of the partition never finished")),
                Err(e) => return Err(format!("reading the partition: {e:?}")),
            }
            self.done += 1;
        }
        Ok(self.done)
    }
}

fn partitions(load: &mut Load) -> Result<(), String> {
    let restarted = || silica_rt::sys::recv(slots::EVENTS, silica_rt::sys::Wait::Poll).is_ok_and(|m| m.badge & (1 << 1) != 0);
    load.system.stop("partitions").map_err(|e| format!("stopping partitions: {e:?}"))?;
    let _ = restarted();
    load.system.start("partitions").map_err(|e| format!("starting partitions: {e:?}"))?;
    if !restarted() {
        return Err(String::from("starting partitions did not notify its client"));
    }
    load.system.start("partitions").map_err(|e| format!("starting running partitions: {e:?}"))?;
    if restarted() {
        return Err(String::from("starting running partitions reported a second instance"));
    }
    let mut reads = Reads::new()?;
    let mut parts = silica_block::partitions::Client::<Channel, Handle>::from(Channel::new(grant(1)));
    for _ in 0..ROUNDS {
        let until = now() + EVERY_NS;
        while now() < until {
            reads.pump()?;
            parts.list(0).map_err(|e| format!("partitions, between restarts: {e:?}"))?;
        }
        let mut failed = None;
        load.restart("partitions", || {
            if let Err(e) = reads.pump() {
                failed = Some(e);
                return true;
            }
            parts.list(0).is_ok_and(|r| !r.partitions.is_empty())
        })?;
        if let Some(e) = failed {
            return Err(format!("{e} while the partitions service restarted"));
        }
    }
    let done = reads.finish()?;
    load.said("partitions");
    println!("svcload: {done} reads of the partition, every one completed");
    Ok(())
}

fn devmgr(load: &mut Load) -> Result<(), String> {
    use silica_protocols::device::manager as devices;
    let mut reads = Reads::new()?;
    let mut manager = devices::Client::<Channel, Handle>::from(Channel::new(grant(4)));
    for _ in 0..ROUNDS {
        let until = now() + EVERY_NS;
        while now() < until {
            reads.pump()?;
        }
        reads.pump()?;
        let mut failed = None;
        let before = reads.done;
        load.restart("devmgr", || {
            if let Err(e) = reads.pump() {
                failed = Some(e);
                return true;
            }
            reads.done > before && manager.list(devices::Class::Block, 0).is_ok_and(|r| !r.devices.is_empty())
        })?;
        if let Some(e) = failed {
            return Err(format!("{e} while the device manager restarted"));
        }
    }
    let done = reads.finish()?;
    load.said("devmgr");
    println!("svcload: {done} reads of the partition across the device manager's restarts, every one completed");
    Ok(())
}

fn logd(load: &mut Load) -> Result<(), String> {
    let mut reader = log::Client::<Channel, Handle>::from(Channel::new(grant(2)));
    let mut line = 0u64;
    for round in 0..ROUNDS {
        let until = now() + EVERY_NS;
        while now() < until {
            println!("svcload: line {line}");
            line += 1;
            let next = now() + LINE_NS;
            while now() < next {
                silica_rt::sys::yield_now();
            }
        }
        let mark = format!("svcload: after restart {round}");
        let expected = format!("?{mark}");
        let mut written = false;
        load.restart("logd", || {
            if !written {
                silica_rt::log::write(&[0xff]);
                println!("{mark}");
                written = true;
            }
            reader.read("svcload", 0).is_ok_and(|r| r.text.contains(expected.as_str()))
        })?;
    }
    load.said("logd");
    println!("svcload: {line} numbered lines written");
    Ok(())
}

fn console(load: &mut Load) -> Result<(), String> {
    let mut second = terminal::Client::<Channel, Handle>::from(Channel::within(grant(3), 300_000_000));
    match second.read_line() {
        Err(silica_idl_rt::CallError::Transport(silica_idl_rt::TransportError::Cancelled)) => {}
        Ok(r) if r.busy => return Err(String::from("console: a second reader was refused (busy) instead of waiting its turn")),
        Ok(r) => return Err(format!("console: a second reader received a line while the shell was waiting: {:?}", r.line)),
        Err(e) => return Err(format!("console: second reader: {e:?}")),
    }
    let mut term = terminal::Client::<Channel, Handle>::from(Channel::new(grant(3)));
    for _ in 0..ROUNDS {
        let until = now() + EVERY_NS;
        while now() < until {
            term.size().map_err(|e| format!("console, between restarts: {e:?}"))?;
        }
        load.restart("console", || term.size().is_ok())?;
    }
    load.said("console");
    Ok(())
}

fn shell(load: &mut Load) -> Result<(), String> {
    for _ in 0..ROUNDS {
        let until = now() + EVERY_NS;
        while now() < until {
            silica_rt::sys::yield_now();
        }
        let mut system = system::Client::<Channel, Handle>::from(Channel::new(grant(0)));
        load.restart("shell", || {
            system.list(0).is_ok_and(|r| r.services.iter().any(|s| s.name == "shell" && s.state == system::State::Running))
        })?;
    }
    load.said("shell");
    Ok(())
}
