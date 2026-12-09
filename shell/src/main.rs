//! The shell (component D20): reads a command a line at a time from the
//! console and runs it. Its commands look at and steer the system through
//! the service manager and the device manager:
//!
//! - `services`: every service, what it does, how often it failed;
//! - `stop <service>`, `start <service>`, `restart <service>` (ended at once
//!   and started again, its clients carrying on);
//! - `devices`: the devices with a running driver, by class;
//! - `restart-driver <device>`: end a device's driver and start it again;
//! - `caps <service>` or `caps <device>`: what a running service, or a
//!   device's driver, holds and what its threads do;
//! - `log <service>`: what a service printed (the last 32 KiB);
//! - `trace`: one read of the first partition's block 0, traced through the
//!   block server, the client and the driver;
//! - `system`: the system as it is installed, its two slots;
//! - `install <disk> [erase]`: make another disk an installed disk of this
//!   system, which boots on its own (`install` alone lists the disks);
//! - `shutdown`, `reboot`;
//! - `echo <text>`, `help`.
//!
//! Typed pipelines between programs (component D20's other half) come later.
#![no_std]
#![no_main]

use core::fmt::Write;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::console::terminal;
use silica_protocols::device::{PciAddress, manager as devices};
use silica_protocols::log::reader as log;
use silica_protocols::net::tcp as net_tcp;
use silica_protocols::system::manager as system;
use silica_protocols::system::slots as installed;
use silica_rt::alloc::format;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::Cap;
use silica_rt::{ProcessInfo, slots};

silica_rt::main!(main);

struct Shell {
    term: terminal::Client<Channel, Handle>,
    system: system::Client<Channel, Handle>,
    devices: devices::Client<Channel, Handle>,
    log: log::Client<Channel, Handle>,
    net: net_tcp::Client<Channel, Handle>,
    slots: installed::Client<Channel, Handle>,
    out: String,
}

const HELP: &str = "commands: services, memory, partitions, net, policy [status|freeze|unfreeze], stop <service>, start <service>, restart <service>, caps <service|device>, log <service>, logs [source], trace, devices, restart-driver <device>, system, install <disk> [erase], shutdown, reboot, date, echo <text>, help (append --json for JSON output)\n";

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn ipv4_fmt(ip: u32) -> String {
    let [a, b, c, d] = ip.to_be_bytes();
    format!("{a}.{b}.{c}.{d}")
}

impl Shell {
    fn say(&mut self) -> Result<(), CallError<core::convert::Infallible>> {
        let result = self.term.write_all(&self.out);
        self.out.clear();
        result
    }

    fn run(&mut self, line: &str) -> Result<(), CallError<core::convert::Infallible>> {
        let raw_words: Vec<&str> = line.split_whitespace().collect();
        let json = raw_words.contains(&"--json");
        let words: Vec<&str> = raw_words.into_iter().filter(|w| *w != "--json").collect();
        let Some(&command) = words.first() else { return Ok(()) };
        let arg = words.get(1).copied().unwrap_or("");
        match command {
            "help" => self.out.push_str(HELP),
            "date" => match silica_rt::time::now() {
                Some(w) => {
                    let from = match w.source {
                        silica_rt::time::Source::Network => "a time server",
                        _ => "the firmware's clock",
                    };
                    if json {
                        let _ = writeln!(self.out, "{{\"wall_ns\":{},\"source\":\"{from}\"}}", w.ns);
                    } else {
                        let _ = writeln!(self.out, "{} (from {from})", silica_rt::time::Civil::from_unix(w.ns / 1_000_000_000));
                    }
                }
                None => {
                    if json {
                        self.out.push_str("{\"wall_ns\":0,\"source\":null}\n");
                    } else {
                        self.out.push_str("date: the wall clock is not known\n");
                    }
                }
            },
            "echo" => {
                let _ = writeln!(self.out, "{}", line.trim_start().strip_prefix("echo").unwrap_or("").trim());
            }
            "system" => match self.slots.status() {
                Ok(r) => {
                    for (i, s) in r.slots.iter().enumerate() {
                        let mut what = String::new();
                        if i == usize::from(r.running) {
                            what.push_str(" runs");
                        }
                        if i == usize::from(r.active) {
                            what.push_str(" active");
                        } else if r.trial {
                            let _ = write!(what, " on trial, {} boots left", r.tries);
                        }
                        match s.system {
                            true => {
                                let _ =
                                    writeln!(self.out, "  slot {i}: epoch {}, {} of {} MiB{what}", s.epoch, s.bytes >> 20, s.size >> 20);
                            }
                            false => {
                                let _ = writeln!(self.out, "  slot {i}: no system, {} MiB{what}", s.size >> 20);
                            }
                        }
                    }
                }
                Err(e) => {
                    let _ = writeln!(self.out, "system: {e:?}");
                }
            },
            "install" => {
                let mut words = arg.split_ascii_whitespace();
                let disk = words.next().and_then(|d| match d.strip_prefix("0x") {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => d.parse().ok(),
                });
                let erase = words.next() == Some("erase");
                match disk {
                    None => {
                        let _ = writeln!(self.out, "install <disk> [erase]: the disks are");
                        let mut from = 0;
                        while let Ok(r) = self.devices.list(devices::Class::Block, from) {
                            for d in r.devices.iter() {
                                let _ = writeln!(self.out, "  {:#x} ({}) {}", d.id, PciAddress(d.id), d.driver);
                            }
                            if r.next == 0 || r.next <= from {
                                break;
                            }
                            from = r.next;
                        }
                    }
                    Some(d) => match self.slots.install(d, erase) {
                        Ok(_) => {
                            let _ = writeln!(self.out, "install: disk {d:#x} is an installed disk of this system; it boots on its own");
                        }
                        Err(CallError::Error(installed::Error::NotBlank)) => {
                            let _ = writeln!(
                                self.out,
                                "install: disk {d:#x} is not there, is this system's own, or holds something (`install {d:#x} erase` writes over it)"
                            );
                        }
                        Err(e) => {
                            let _ = writeln!(self.out, "install: {e:?}");
                        }
                    },
                }
            }
            "memory" => match self.system.memory() {
                Ok(m) => {
                    if json {
                        let _ = writeln!(self.out, "{{\"free\":{},\"held\":{}}}", m.free, m.held);
                    } else {
                        let _ = writeln!(self.out, "free {} KiB, held by services {} KiB", m.free >> 10, m.held >> 10);
                    }
                }
                Err(e) => {
                    let _ = writeln!(self.out, "memory: {e:?}");
                }
            },
            "net" => match self.net.inspect() {
                Ok(n) => {
                    let ip = ipv4_fmt(n.ipv4);
                    let gw = ipv4_fmt(n.router);
                    if json {
                        let _ = writeln!(
                            self.out,
                            "{{\"ipv4\":\"{ip}\",\"prefix\":{},\"router\":\"{gw}\",\"rx_dropped\":{},\"active_conns\":{},\"time_wait_conns\":{},\"listeners\":{}}}",
                            n.prefix, n.rx_dropped, n.active_conns, n.time_wait_conns, n.listeners
                        );
                    } else {
                        let _ = writeln!(
                            self.out,
                            "ipv4 {ip}/{} router {gw} active {} time-wait {} listeners {} rx_dropped {}",
                            n.prefix, n.active_conns, n.time_wait_conns, n.listeners, n.rx_dropped
                        );
                    }
                }
                Err(e) => {
                    let _ = writeln!(self.out, "net: {e:?}");
                }
            },
            "partitions" => {
                let server = Cap(slots::FIRST_GRANT + 4);
                let mut parts = silica_block::partitions::Client::<Channel, Handle>::from(Channel::new(server));
                let mut from = 0u32;
                let mut first = true;
                if json {
                    self.out.push('[');
                }
                loop {
                    match parts.list(from) {
                        Ok(r) => {
                            for p in r.partitions.iter() {
                                if json {
                                    if !first {
                                        self.out.push(',');
                                    }
                                    first = false;
                                    let _ = write!(
                                        self.out,
                                        "{{\"id\":{},\"disk\":{},\"first\":{},\"blocks\":{},\"name\":",
                                        p.id, p.disk, p.first, p.blocks
                                    );
                                    push_json_str(&mut self.out, p.name);
                                    self.out.push('}');
                                } else {
                                    let _ = writeln!(self.out, "  {:#x} {} ({} blocks from {})", p.id, p.name, p.blocks, p.first);
                                }
                            }
                            if r.next <= from {
                                break;
                            }
                            from = r.next;
                        }
                        Err(e) => {
                            if !json {
                                let _ = writeln!(self.out, "partitions: {e:?}");
                            }
                            break;
                        }
                    }
                }
                if json {
                    self.out.push_str("]\n");
                }
            }
            "policy" => {
                let action = match arg {
                    "" | "status" => Some(system::PolicyAction::Status),
                    "freeze" => Some(system::PolicyAction::FreezeRemote),
                    "unfreeze" => Some(system::PolicyAction::UnfreezeRemote),
                    _ => None,
                };
                match action.map(|a| self.system.policy(a)) {
                    Some(Ok(r)) => {
                        if json {
                            let _ = writeln!(self.out, "{{\"remote_frozen\":{}}}", r.remote_frozen);
                        } else {
                            let _ = writeln!(self.out, "policy: remote_frozen={}", r.remote_frozen);
                        }
                    }
                    Some(Err(e)) => {
                        let _ = writeln!(self.out, "policy: {e:?}");
                    }
                    None => self.out.push_str("usage: policy [status|freeze|unfreeze]\n"),
                }
            }
            "crash" => {
                if arg.is_empty() {
                    self.out.push_str("usage: crash <service>\n");
                } else {
                    match self.system.last_crash(arg) {
                        Ok(r) => {
                            let c = r.record;
                            if json {
                                let _ = write!(self.out, "{{\"name\":",);
                                push_json_str(&mut self.out, c.name);
                                let _ = write!(
                                    self.out,
                                    ",\"mono_ns\":{},\"instance_gen\":{},\"cause\":{},\"ip\":{},\"addr\":{},\"summary\":",
                                    c.mono_ns, c.instance_gen, c.cause, c.ip, c.addr
                                );
                                push_json_str(&mut self.out, c.summary);
                                self.out.push_str("}\n");
                            } else if c.mono_ns == 0 {
                                let _ = writeln!(self.out, "{}: no crash recorded", c.name);
                            } else {
                                let _ = writeln!(
                                    self.out,
                                    "{}: gen={} mono_ns={} cause={} ip={:#x} addr={:#x} ({})",
                                    c.name, c.instance_gen, c.mono_ns, c.cause, c.ip, c.addr, c.summary
                                );
                            }
                        }
                        Err(e) => {
                            let _ = writeln!(self.out, "crash: {e:?}");
                        }
                    }
                }
            }
            "logs" => match self.log.read_records(arg, 1, 0, 32) {
                Ok(r) => {
                    if json {
                        self.out.push_str("{\"records\":[");
                        for (idx, rec) in r.records.iter().enumerate() {
                            if idx > 0 {
                                self.out.push(',');
                            }
                            let lvl = match rec.level {
                                log::Level::Debug => "debug",
                                log::Level::Info => "info",
                                log::Level::Warn => "warn",
                                log::Level::Error => "error",
                                log::Level::Unknown(_) => "unknown",
                            };
                            let _ = write!(
                                self.out,
                                "{{\"seq\":{},\"mono_ns\":{},\"wall_ns\":{},\"level\":\"{lvl}\",\"source\":",
                                rec.seq, rec.mono_ns, rec.wall_ns
                            );
                            push_json_str(&mut self.out, rec.source);
                            self.out.push_str(",\"msg\":");
                            push_json_str(&mut self.out, rec.msg);
                            self.out.push('}');
                        }
                        let _ = writeln!(self.out, "],\"next_seq\":{},\"dropped\":{}}}", r.next_seq, r.dropped);
                    } else {
                        for rec in r.records.iter() {
                            let lvl = match rec.level {
                                log::Level::Debug => "debug",
                                log::Level::Info => "info",
                                log::Level::Warn => "warn",
                                log::Level::Error => "error",
                                log::Level::Unknown(_) => "?",
                            };
                            let _ = writeln!(self.out, "  [{} {lvl} {}] {}", rec.seq, rec.source, rec.msg);
                        }
                    }
                }
                Err(e) => {
                    let _ = writeln!(self.out, "logs: {e:?}");
                }
            },
            "services" => {
                // Part after part, as the service manager gives them.
                let mut from = 0;
                let mut first = true;
                if json {
                    self.out.push('[');
                }
                loop {
                    match self.system.list(from) {
                        Ok(r) => {
                            for s in r.services.iter() {
                                let state = match s.state {
                                    system::State::Running => "running",
                                    system::State::Stopped => "stopped",
                                    system::State::Failed => "failed",
                                    system::State::Unknown(_) => "?",
                                };
                                if json {
                                    if !first {
                                        self.out.push(',');
                                    }
                                    first = false;
                                    self.out.push_str("{\"name\":");
                                    push_json_str(&mut self.out, s.name);
                                    let _ = write!(self.out, ",\"state\":\"{state}\",\"failures\":{},\"provides\":", s.failures);
                                    push_json_str(&mut self.out, s.provides);
                                    let _ = write!(self.out, ",\"updated\":{}}}", s.updated);
                                } else {
                                    let _ = writeln!(self.out, "  {:<12} {:<8} failures {:<2} {}", s.name, state, s.failures, s.provides);
                                }
                            }
                            if r.next <= from {
                                break;
                            }
                            from = r.next;
                        }
                        Err(e) => {
                            if !json {
                                let _ = writeln!(self.out, "services: {e:?}");
                            }
                            break;
                        }
                    }
                }
                if json {
                    self.out.push_str("]\n");
                }
            }
            "stop" | "start" | "restart" if !arg.is_empty() => {
                let r = match command {
                    "stop" => self.system.stop(arg).map(|_| ()),
                    "start" => self.system.start(arg).map(|_| ()),
                    _ => self.system.restart(arg).map(|_| ()),
                };
                match r {
                    Ok(()) => {
                        let _ = writeln!(self.out, "{command}: {arg}: done");
                    }
                    Err(e) => {
                        let _ = writeln!(self.out, "{command}: {arg}: {e:?}");
                    }
                }
            }
            "caps" if !arg.is_empty() => {
                // A device (its address, or its driver's log name,
                // devmgr/<driver>@<address>) is the device manager's to
                // describe; any other name is a service's. The report comes
                // part by part; each part is written out before the next is
                // asked for.
                let device = arg.rsplit_once('@').map_or(arg, |(_, a)| a).parse::<PciAddress>().ok();
                let mut from = 0;
                loop {
                    let part = match device {
                        Some(id) => self.devices.describe(id.0, from).map(|r| (String::from(r.text), r.next)).map_err(|e| format!("{e:?}")),
                        None => self.system.describe(arg, from).map(|r| (String::from(r.text), r.next)).map_err(|e| format!("{e:?}")),
                    };
                    match part {
                        Ok((text, next)) => {
                            self.out.push_str(&text);
                            self.say()?;
                            if next == 0 {
                                break;
                            }
                            from = next;
                        }
                        Err(e) => {
                            let _ = writeln!(self.out, "caps: {arg}: {e}");
                            break;
                        }
                    }
                }
            }
            "log" if !arg.is_empty() => {
                // Stop at the writer's current position. In particular,
                // displaying the console's own log writes more of that log.
                let mut part = 0;
                let end = loop {
                    match self.log.sources(part) {
                        Ok(r) => {
                            let found = r.sources.iter().find(|s| s.name == arg).map(|s| s.written);
                            if found.is_some() || r.next <= part {
                                break found;
                            }
                            part = r.next;
                        }
                        Err(e) => {
                            let _ = writeln!(self.out, "log: {arg}: {e:?}");
                            return self.say();
                        }
                    }
                };
                let Some(end) = end else {
                    let _ = writeln!(self.out, "log: {arg}: no such log source");
                    return self.say();
                };
                let (mut from, mut fresh) = (0, true);
                while from < end {
                    match self.log.read(arg, from) {
                        Ok(r) if !r.text.is_empty() => {
                            // read can start later than requested after eviction.
                            let start = r.next.saturating_sub(r.text.len() as u64);
                            let len = end.saturating_sub(start).min(r.text.len() as u64) as usize;
                            for c in r.text[..r.text.floor_char_boundary(len)].chars() {
                                if fresh {
                                    self.out.push_str("  ");
                                }
                                self.out.push(c);
                                fresh = c == '\n';
                            }
                            from = r.next;
                            self.say()?;
                        }
                        Ok(_) => break,
                        Err(e) => {
                            let _ = writeln!(self.out, "log: {arg}: {e:?}");
                            break;
                        }
                    }
                }
            }
            "trace" => {
                if let Err(e) = self.trace() {
                    let _ = writeln!(self.out, "trace: {e}");
                }
            }
            "devices" => {
                let mut first = true;
                if json {
                    self.out.push('[');
                }
                for (class, name) in [
                    (devices::Class::Block, "block"),
                    (devices::Class::Network, "network"),
                    (devices::Class::Display, "display"),
                    (devices::Class::Input, "input"),
                    (devices::Class::Entropy, "entropy"),
                    (devices::Class::Port, "port"),
                    (devices::Class::Audio, "audio"),
                    (devices::Class::Usb, "usb"),
                ] {
                    let mut from = 0;
                    while let Ok(r) = self.devices.list(class, from) {
                        for d in r.devices.iter() {
                            if json {
                                if !first {
                                    self.out.push(',');
                                }
                                first = false;
                                let _ = write!(
                                    self.out,
                                    "{{\"id\":{},\"address\":\"{}\",\"class\":\"{name}\",\"driver\":",
                                    d.id,
                                    PciAddress(d.id)
                                );
                                push_json_str(&mut self.out, d.driver);
                                self.out.push('}');
                            } else {
                                let _ = writeln!(self.out, "  {} {name:<8} {}", PciAddress(d.id), d.driver);
                            }
                        }
                        if r.next <= from {
                            break;
                        }
                        from = r.next;
                    }
                }
                if json {
                    self.out.push_str("]\n");
                }
            }
            "restart-driver" if !arg.is_empty() => match arg.parse::<PciAddress>().ok().map(|id| self.devices.restart(id.0)) {
                Some(Ok(_)) => {
                    let _ = writeln!(self.out, "restart-driver: {arg}: done");
                }
                Some(Err(e)) => {
                    let _ = writeln!(self.out, "restart-driver: {arg}: {e:?}");
                }
                None => self.out.push_str("restart-driver: name a device as [segment:]bus:device.function\n"),
            },
            "shutdown" | "reboot" => {
                let _ = self.term.write("shutting down\n");
                if let Err(e) = self.system.shutdown(command == "reboot") {
                    let _ = writeln!(self.out, "{command}: {e:?}");
                }
            }
            _ => {
                let _ = writeln!(self.out, "{command}: no such command (help lists them)");
            }
        }
        self.say()
    }
}

impl Shell {
    /// Read block 0 of the first partition with a traced request (its tag's
    /// bit 62 set), and say where it went: opened through the block server,
    /// taken, accepted and finished by the disk's driver, seen by this client.
    fn trace(&mut self) -> Result<(), &'static str> {
        let server = Cap(slots::FIRST_GRANT + 4);
        let mut parts = silica_block::partitions::Client::<Channel, Handle>::from(Channel::new(server));
        let listed = parts.list(0).map_err(|_| "the block server does not answer")?;
        let p = listed.partitions.iter().next().ok_or("the block server lists no partition")?;
        let (id, name) = (p.id, String::from(p.name));
        let clock = silica_rt::clock();
        let opening = clock.now();
        let mut disk = silica_block::client::Disk::open_partition(server, id).map_err(|_| "the partition cannot be opened")?;
        let opened = clock.now();
        let memory = silica_rt::mem::Memory::new(12).map_err(|_| "no memory")?;
        disk.add_memory(0, &memory, true).map_err(|_| "the driver takes no memory")?;
        let tag = silica_block::service::TRACED | 1;
        let r = silica_block::Request { op: silica_block::Op::Read, memory: 0, block: 0, offset: 0, blocks: 1, tag };
        let t0 = clock.now();
        disk.submit(&r).map_err(|_| "the request cannot be sent")?;
        disk.kick();
        let c = disk.wait(Some(t0 + 5_000_000_000)).map_err(|_| "no answer within 5 s")?;
        let seen = clock.now();
        c.status.map_err(|_| "the read failed")?;
        let (taken, started, done) = disk.trace(tag).map_err(|_| "the driver kept no trace of it")?;
        let at = |t: u64| t.saturating_sub(t0);
        let _ = writeln!(self.out, "  partition {id:#x} ({name}) opened through the block server in {} ns", opened - opening);
        let _ = writeln!(self.out, "  block 0: sent by this client      0 ns");
        let _ = writeln!(self.out, "           taken by the driver      {} ns", at(taken));
        let _ = writeln!(self.out, "           accepted by the device   {} ns", at(started));
        let _ = writeln!(self.out, "           finished                 {} ns", at(done));
        let _ = writeln!(self.out, "           seen by this client      {} ns", at(seen));
        Ok(())
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let grant = |n| Channel::new(Cap(slots::FIRST_GRANT + n));
    let mut shell = Shell {
        term: terminal::Client::from(grant(0)),
        system: system::Client::from(grant(1)),
        devices: devices::Client::from(grant(2)),
        log: log::Client::from(grant(3)),
        net: net_tcp::Client::from(grant(5)),
        slots: installed::Client::from(grant(6)),
        out: String::new(),
    };
    let _ = shell.term.write("Silica. Type help for the commands.\n");
    // No request loop of the runtime's: it serves from here.
    silica_rt::serving();
    'prompt: loop {
        // The console restarted under a call (`peer_gone`): its endpoint is
        // the service manager's, so calling again reaches the new one, and
        // the prompt is shown again on its fresh screen.
        match shell.term.write("silica> ") {
            Ok(_) | Err(CallError::Transport(TransportError::PeerGone)) => {}
            Err(_) => return 1,
        }
        let line = match shell.term.read_line() {
            Ok(r) if !r.busy => String::from(r.line),
            // The console keeps one waiting read a holder and answers
            // them in turn, so busy means it had no place to keep this
            // one: said, and the shell ends to be started again.
            Ok(_) => {
                silica_rt::println!("shell: the console could not keep a read waiting");
                return 1;
            }
            Err(CallError::Transport(TransportError::PeerGone)) => continue 'prompt,
            Err(_) => return 1,
        };
        match shell.run(&line) {
            Ok(()) | Err(CallError::Transport(TransportError::PeerGone)) => {}
            Err(e) => {
                silica_rt::println!("shell: console output failed: {e:?}");
                return 1;
            }
        }
    }
}
