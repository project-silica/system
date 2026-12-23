//! The boot archive's `services` list: what the system runs, as declared
//! by each program's `Cargo.toml` (`[package.metadata.silica.service]`) and
//! collected by the image build. One service per line:
//!
//! ```text
//! <name> [program=<binary>] [memory=<bits>] [prefer_contiguous] [provides=<protocol>]
//!        [needs=<protocol>,<protocol>...] [machine] [start=boot|check:<check>]
//!        [restart=always|never] [seed] [keeps] [ends] [sets_time] [secrets] [key] [up] [files=<name>,...]
//!        [logs=<n>] [controls=<service>,...|*] [owners=<protocol>,...]
//! ```
//!
//! - `prefer_contiguous`: try to back the declared budget with one Untyped
//!   so a single frame can use half of it. Fragmented memory is still
//!   accepted. This changes neither the charge nor the grants.
//! - `provides`: the protocol it serves; the service manager makes its
//!   endpoint and keeps it across restarts, so a client's capability to it
//!   outlives the service's instances. It is the service's first grant.
//! - `needs`: protocols it calls, each a grant in that order, after its own
//!   endpoint if it has one (a capability to the provider's endpoint,
//!   badged for this service, from 2^32 up). `silica.system.Manager` is the
//!   service manager's own. A protocol with scopes
//!   (`silica_protocols::scope`) is needed as `<protocol>:<scope>+<scope>`:
//!   what of it the service may call, carried in the capability's badge.
//! - `machine`: it is given the machine, as grants after those: its
//!   description, the device authority, the interrupt lines, the I/O ports
//!   (an empty slot where there are none), a capability that signals the
//!   service manager's watchdog notification, an archive of the drivers
//!   list and the programs it names (one frame: nothing else of the boot
//!   archive, which holds files provisioned for other services), and the
//!   device and firmware memory, given outright; `args[0]` and `args[1]`
//!   count the last two. The device manager alone; when it ends, the
//!   service manager takes the memory given outright back first, emptied,
//!   for its next start.
//! - `start=boot` runs at every boot; `start=check:<c>` only in a test
//!   image, when its command line's `checks=` names `c`, and the boot
//!   waits for it to end with status 0.
//! - `cpu=<n>`: it runs on processor `n` (a machine without one runs it on
//!   processor 0, and says so); `cpu=any`: the service manager chooses, spreading
//!   such services over the processors after the first; `cpu=all`: its threads
//!   and the programs it starts run at once on every processor after the first,
//!   for one share of each they use (on every processor of a machine with one or
//!   two). Without the word it runs
//!   on processor 0, where every service ran before declarations said where.
//! - `deadline=<time>/<period>`, in microseconds: it may use its processor for
//!   `time` of every `period`, before every service that has only a share: one
//!   whose work is late when a sound card or a display has gone on without it.
//!   A processor promises at most what the kernel admits, and a machine of one
//!   or two promises nothing: there it has twice a service's usual share.
//! - `restart=always`: started again when it fails (`silica_proc::Restarts`:
//!   at once the first time, then backing off to a try a minute; never given
//!   up on for good).
//! - `seed`: it is given a secret of its own for every start, derived from
//!   the boot's entropy (`silica_proc::seed` over its name and the start):
//!   `args[4..8]`, with `args[3]` saying which trusted sources went into
//!   the boot's (`RootInfo::entropy_sources`; 0: timing jitter alone). The
//!   entropy service is seeded so.
//! - `keeps`: it is given a page of 4 KiB (`slots::KEEP`), zeroed at boot,
//!   that the service manager keeps across its restarts: what a service
//!   started again needs to pick up where the last one was (the network
//!   stack's lease, so that it answers on its address at once). When its
//!   program is replaced (`update`, `revert`) the page starts empty, and
//!   the old one is the new program's last grant, read-only, for its first
//!   instance: another program's bytes (the network stack takes from it the
//!   connections to reset, and nothing else).
//! - `ends`: it has something to finish before it is let go of (the device
//!   manager: its disks' caches; the log service: the text still in the
//!   rings). When the machine is turned off it is asked to end
//!   (`silica_rt::END` on its events notification) and its exit, which the
//!   kernel delivers, is waited for; one that never exits is ended where
//!   it stands after a while, and said to have failed to end. Every other
//!   service is ended at once, last started first. A service stopped,
//!   restarted, updated or reverted while the machine runs is ended at
//!   once, whatever it declares.
//! - `up`: it is told when the system came up: `silica_rt::UP` on its
//!   events notification once every service started at boot that provides
//!   a protocol has served (`silica_rt::serving`), and at each of its later
//!   starts when that is so (the slots service, which ends an update's
//!   trial on it).
//! - `sets_time`: its time page (`slots::TIME`, which every service can
//!   read) is writable: it may set the wall clock (the network stack's
//!   time-server client).
//! - `secrets`: it holds keys or other secrets: its address space is
//!   isolated against speculative execution (`libsys::ASPACE_ISOLATED`), so
//!   no other program can train predictors against it or read through them.
//! - `files=<name>,<name>...`: files of the boot archive it is given, each
//!   read-only in a frame of its own (the smallest power of two that holds
//!   it, at least a page, zeros after it), as grants after its needs, in
//!   that order; a file the archive lacks is an empty slot, and the log
//!   says so. How an image gives a service what was provisioned for that
//!   machine: the remote management service's owners. Each
//!   is wiped from the boot archive once copied: the frame lent at every
//!   start is the only copy, in the service manager's memory and the
//!   service's. Nothing secret belongs there: the archive is a file on the
//!   boot disk, which every program that reaches the disk's blocks can
//!   read (`key` is how a service gets a secret that lasts).
//! - `key`: it is given a key of its own that lasts across boots: 32 bytes
//!   in a frame of their own, read-only, as the grant after its files,
//!   made from the machine's secret and the service's name. The machine's
//!   secret is the loader's (kept by the firmware where no running system
//!   can ask for it, made at the first boot), in the boot archive in
//!   memory alone (`machine.secret`), and wiped from it once the keys are
//!   made; it is on no disk. Without it (a firmware that cannot keep it
//!   gives one for that boot) the slot is empty, and the log says so. The
//!   remote management service's machine key is made so. A program that
//!   replaces the service's (`update`, `revert`) is given the same key, as
//!   it is given the service's files: the authority to replace a service's
//!   program is the authority over what the service holds. Like
//!   `secrets`, only its name in a caller's `controls=` reaches it, never
//!   `*`.
//! - `logs=<n>`: it may give `n` programs of its own a log each
//!   (`silica.system.Manager`'s `add_log`, with the `logs` scope): the
//!   device manager, one per device it starts a driver for. Those places
//!   are its own; without the word it has none, and past `n` it is
//!   refused.
//! - `controls=<service>,<service>...`: the services its
//!   `silica.system.Manager` `control` (start, stop, restart) and `update`
//!   (update, revert) reach ([`reaches`]): a name, the service it names;
//!   `*`, for `control` every service neither `machine`, `secrets` nor `key`, and
//!   for `update` every service that governs nothing beyond itself
//!   ([`governs`]), since an update gives the program a caller sends
//!   everything its target holds. A service given either scope names
//!   them, each name a declared service, or the list is refused. A
//!   `machine` service is never updated or reverted, whoever names it.
//! - `owners=<protocol>[:<scope>+<scope>],...`: it serves the owners the
//!   boot archive's `remote.owners` names (the remote management service).
//!   It holds no capability to these protocols of its own: for each owner,
//!   in the file's order, the service manager mints one capability to each,
//!   badged with that owner's number (`silica_protocols::scope::owner`) and
//!   the scopes that owner's line gives (`silica_remote::owner_scopes`),
//!   within the scopes named here, and gives them as a block of grants after
//!   its key (an empty slot for a protocol the owner is given none of). So
//!   each provider holds each owner to their own line, and the service
//!   holds no union of them. An owner's `control` and `update` reach what
//!   both the owner's `controls=` and this declaration's reach. No TCP port
//!   is given to an owner.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

/// The protocol the service manager itself provides: a service that needs
/// it is given a capability to the root task.
pub const ROOT_PROTOCOL: &str = "silica.system.Manager";

/// When a service runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    Boot,
    Desktop,
    Check(&'static str),
}

/// Where a service runs (`cpu=`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpu {
    Fixed(u32),
    Any,
    All,
}

/// One declared service.
#[derive(Clone, Debug)]
pub struct Service {
    pub name: &'static str,
    pub program: &'static str,
    pub memory: u8,
    pub prefer_contiguous: bool,
    pub provides: Option<&'static str>,
    pub needs: Vec<&'static str>,
    /// For each need, the scopes its capability carries (`silica_protocols::scope`).
    pub scopes: Vec<u64>,
    pub machine: bool,
    pub seed: bool,
    pub keeps: bool,
    pub ends: bool,
    pub sets_time: bool,
    /// It is told when the system came up (`up`).
    pub up: bool,
    /// It holds secrets: its address space is isolated against speculation.
    pub secrets: bool,
    pub files: Vec<&'static str>,
    /// It is given a key of its own made from the machine's secret (`key`).
    pub key: bool,
    /// How many logs it may give its programs (`logs=`).
    pub logs: u32,
    pub start: Start,
    pub restart: bool,
    /// Where it runs.
    pub cpu: Cpu,
    /// The time it is promised of every period, in nanoseconds (`deadline=`).
    pub deadline: Option<(u64, u64)>,
    /// The services its `silica.system.Manager` `control` and `update`
    /// reach (`controls=`): names, and `*` for every service that is
    /// neither the machine's (`machine`) nor holding secrets (`secrets`).
    /// None: they reach no service.
    pub controls: Option<&'static str>,
    /// It serves the owners of `remote.owners` (`owners=`): the protocols
    /// each owner is given a capability to, minted by the service manager
    /// for that owner alone, and the most of each protocol's scopes any
    /// owner may be given (what an owner's line gives, within these).
    pub owners: Vec<&'static str>,
    pub owner_scopes: Vec<u64>,
}

/// A need (`<protocol>` or `<protocol>:<scope>+<scope>`): its protocol and
/// scope bits.
fn need_of(need: &'static str) -> Result<(&'static str, u64), &'static str> {
    let (protocol, spec) = need.split_once(':').unwrap_or((need, ""));
    let scopes = match (silica_protocols::scope::names(protocol), spec) {
        (None, "") => 0,
        (None, _) => return Err("a need gives scopes to a protocol that has none"),
        (Some(_), "") => return Err("a need of a protocol with scopes does not say which (`<protocol>:<scope>+<scope>`)"),
        (Some(_), spec) => silica_protocols::scope::parse(protocol, spec).map_err(|_| "a need names a scope its protocol does not have")?,
    };
    Ok((protocol, scopes))
}

/// A deadline (`<time>/<period>`, in microseconds), in nanoseconds.
fn deadline_of(text: &str) -> Option<(u64, u64)> {
    let (time, period) = text.split_once('/')?;
    let ns = |t: &str| t.parse::<u64>().ok()?.checked_mul(1000);
    Some((ns(time)?, ns(period)?)).filter(|(time, period)| *time > 0 && time < period)
}

/// The services the list declares, or what is wrong with a line.
pub fn parse(text: &'static str) -> Result<Vec<Service>, &'static str> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut words = line.split_ascii_whitespace();
        let name = words.next().ok_or("a service line without a name")?;
        let mut s = Service {
            name,
            program: name,
            memory: 22,
            prefer_contiguous: false,
            provides: None,
            needs: Vec::new(),
            scopes: Vec::new(),
            machine: false,
            seed: false,
            keeps: false,
            ends: false,
            sets_time: false,
            up: false,
            secrets: false,
            files: Vec::new(),
            key: false,
            logs: 0,
            start: Start::Boot,
            restart: false,
            cpu: Cpu::Fixed(0),
            deadline: None,
            controls: None,
            owners: Vec::new(),
            owner_scopes: Vec::new(),
        };
        for w in words {
            let (key, value) = w.split_once('=').unwrap_or((w, ""));
            match (key, value) {
                ("program", p) if !p.is_empty() => s.program = p,
                ("memory", m) => {
                    s.memory = m.parse().ok().filter(|b| (20..=40).contains(b)).ok_or("a service's memory is not 20 to 40 bits")?
                }
                ("provides", p) if !p.is_empty() => s.provides = Some(p),
                ("needs", n) => {
                    for need in n.split(',').filter(|p| !p.is_empty()) {
                        let (protocol, scopes) = need_of(need)?;
                        // A need's restart is bit n of the events notification,
                        // below `silica_rt::UP` and `silica_rt::END`.
                        if s.needs.len() == 30 {
                            return Err("a service needs more than 30 protocols");
                        }
                        s.needs.push(protocol);
                        s.scopes.push(scopes);
                    }
                }
                ("owners", n) => {
                    for need in n.split(',').filter(|p| !p.is_empty()) {
                        let (protocol, scopes) = need_of(need)?;
                        // No owner listens or connects: a port is the service's own.
                        if protocol == "silica.net.Tcp"
                            && silica_protocols::scope::tcp_port(scopes << silica_protocols::scope::SHIFT).is_some()
                        {
                            return Err("a service's owners= gives owners a TCP port");
                        }
                        if s.owners.contains(&protocol) {
                            return Err("a service's owners= names a protocol twice");
                        }
                        s.owners.push(protocol);
                        s.owner_scopes.push(scopes);
                    }
                }
                ("prefer_contiguous", "") => s.prefer_contiguous = true,
                ("machine", "") => s.machine = true,
                ("seed", "") => s.seed = true,
                ("keeps", "") => s.keeps = true,
                ("ends", "") => s.ends = true,
                ("sets_time", "") => s.sets_time = true,
                ("up", "") => s.up = true,
                ("secrets", "") => s.secrets = true,
                ("controls", c) if !c.is_empty() => s.controls = Some(c),
                ("key", "") => s.key = true,
                // The loader's secret is no file to give: what is made
                // from it is (`key`).
                ("files", f) if f.split(',').any(|n| n == "machine.secret") => {
                    return Err(
                        "a service's files name machine.secret, the loader's secret: a service is given a key made from it (`key`)",
                    );
                }
                ("files", f) => s.files = f.split(',').filter(|n| !n.is_empty()).collect(),
                ("logs", n) => s.logs = n.parse().ok().filter(|n| *n <= 64).ok_or("a service's logs is not a number up to 64")?,
                ("start", "boot") => s.start = Start::Boot,
                ("start", "desktop") => s.start = Start::Desktop,
                ("start", c) if c.starts_with("check:") => s.start = Start::Check(&c[6..]),
                ("restart", "always") => s.restart = true,
                ("restart", "never") => s.restart = false,
                ("cpu", "any") => s.cpu = Cpu::Any,
                ("cpu", "all") => s.cpu = Cpu::All,
                ("cpu", n) => s.cpu = Cpu::Fixed(n.parse().map_err(|_| "a service's cpu is not a processor number, `any` or `all`")?),
                ("deadline", d) => {
                    s.deadline = Some(deadline_of(d).ok_or("a service's deadline is not `<microseconds>/<microseconds>`, the second more")?)
                }
                _ => return Err("a service line has a word the service manager does not know"),
            }
        }
        if out.iter().any(|o: &Service| o.name == s.name) {
            return Err("two services have one name");
        }
        if s.deadline.is_some() && s.cpu == Cpu::All {
            return Err("a service has a deadline, which is one processor's, and runs on all of them");
        }
        // Opening a device charged to another program (`delegate`) is the
        // block server's alone, for its clients: any other holder could
        // charge any program, or invent them.
        let device = |s: &Service| s.needs.iter().zip(&s.scopes).filter(|(n, _)| **n == "silica.device.Manager").fold(0, |a, (_, b)| a | b);
        if device(&s) & silica_protocols::scope::DEVICE_DELEGATE != 0 && s.provides != Some("silica.block.Partitions") {
            return Err("a service that does not provide silica.block.Partitions is given `delegate`");
        }
        // A block driver's share of each program that may reach it is sized
        // for at most `BLOCK_PROGRAMS` of them.
        if device(&s) & silica_protocols::scope::DEVICE_BLOCK != 0
            && out.iter().filter(|o| device(o) & silica_protocols::scope::DEVICE_BLOCK != 0).count()
                >= silica_protocols::driver_badge::BLOCK_PROGRAMS
        {
            return Err("more programs are given the device manager's `block` than a block driver has shares for");
        }
        // Each has a bit of the service manager's notification to say it
        // serves after an update (bit 0 is the watchdog's).
        if out.len() == 63 {
            return Err("more than 63 services");
        }
        out.push(s);
    }
    // Every protocol needed has a provider, and none is provided twice.
    for s in &out {
        for n in s.needs.iter().chain(&s.owners) {
            if *n != ROOT_PROTOCOL && !out.iter().any(|p| p.provides == Some(*n)) {
                return Err("a service needs a protocol no service provides");
            }
        }
        if let Some(p) = s.provides
            && out.iter().filter(|o| o.provides == Some(p)).count() > 1
        {
            return Err("two services provide one protocol");
        }
    }
    // Authority over other services names them: a service whose service
    // manager capability may control or update says which services
    // (`controls=`), and each name is a service here. (Before, those scopes
    // reached every service by name, the machine's among them, and an
    // `update` gave a program of the caller's choosing the target's grants:
    // the audit's M1.)
    for s in &out {
        let reaching = silica_protocols::scope::SYSTEM_CONTROL | silica_protocols::scope::SYSTEM_UPDATE;
        // An owner's reach is within the declaration's (`owners=`).
        let manager = s
            .needs
            .iter()
            .zip(&s.scopes)
            .chain(s.owners.iter().zip(&s.owner_scopes))
            .filter(|(n, _)| **n == ROOT_PROTOCOL)
            .fold(0, |a, (_, b)| a | b);
        if manager & reaching != 0 && s.controls.is_none() {
            return Err("a service that may control or update services does not name them (`controls=`)");
        }
        if let Some(c) = s.controls
            && c.split(',').any(|n| n != "*" && !out.iter().any(|o| o.name == n))
        {
            return Err("a service's `controls=` names a service that is not declared");
        }
    }
    // A TCP port is given to one service: the second declaration that names
    // it is the owner's mistake, said here, not a race the first to listen
    // wins at run time.
    let port = |s: &Service| {
        s.needs
            .iter()
            .zip(&s.scopes)
            .filter(|(n, _)| **n == "silica.net.Tcp")
            .find_map(|(_, b)| silica_protocols::scope::tcp_listen(b << silica_protocols::scope::SHIFT))
    };
    for (i, s) in out.iter().enumerate() {
        if let Some(p) = port(s)
            && out[..i].iter().any(|o| port(o) == Some(p))
        {
            return Err("two services are given one TCP port to listen on");
        }
    }
    Ok(out)
}

/// Protocols whose capabilities govern other services or the machine's
/// devices and disks: the service manager's, the device manager's, the
/// partitions', the foreign volumes' (the firmware's system partition is
/// one) and the console's (a person's keyboard and screen).
const GOVERNING: [&str; 5] =
    ["silica.system.Manager", "silica.device.Manager", "silica.block.Partitions", "silica.fs.Volumes", "silica.console.Terminal"];

/// Whether service `s` holds authority over more than itself: the machine
/// (`machine`), secrets, a key of its own (`key`), the wall clock, files of
/// the boot archive, control
/// of other services (`controls=`, `logs=`), a protocol others call
/// (`provides`: its program answers for it to its clients), or a
/// capability to a protocol that governs others (the service manager's,
/// the device manager's, the partitions' or the console's).
pub fn governs(s: &Service) -> bool {
    s.machine
        || s.secrets
        || s.key
        || s.sets_time
        || !s.files.is_empty()
        || s.controls.is_some()
        || s.logs != 0
        || s.provides.is_some()
        || s.needs.iter().chain(&s.owners).any(|n| GOVERNING.contains(n))
}

/// Whether `caller`'s `control` (`update`: its `update` and `revert`)
/// reaches service `target`, by `caller`'s `controls=`.
///
/// The rule. A name reaches the service it names. `*` reaches, for
/// `control`, every service that is neither `machine`, `secrets` nor `key`, and
/// for `update`, every service that governs nothing beyond itself
/// ([`governs`]): an update runs a program the caller sends with
/// everything its target holds, so `*` must not hand on authority the
/// caller was never given (the shell's, through an update of the shell:
/// the review of audit-control). A service that governs more is updated
/// only by a caller whose declaration names it, which is the image's
/// author deciding that this caller may hold what the target holds. A
/// `machine` service is never updated or reverted, whoever names it: no
/// program a caller sends is given the machine.
pub fn reaches(caller: &Service, target: &Service, update: bool) -> bool {
    let Some(list) = caller.controls else { return false };
    if update && target.machine {
        return false;
    }
    let named = list.split(',').any(|c| c == target.name);
    let every =
        list.split(',').any(|c| c == "*") && if update { !governs(target) } else { !target.machine && !target.secrets && !target.key };
    named || every
}

/// The order to start `services` in: providers before what needs them.
/// `Err` when the needs go round in a circle.
pub fn order(services: &[Service]) -> Result<Vec<usize>, &'static str> {
    let mut done = Vec::new();
    while done.len() < services.len() {
        let before = done.len();
        for (i, s) in services.iter().enumerate() {
            if done.contains(&i) {
                continue;
            }
            let ready = s
                .needs
                .iter()
                .chain(&s.owners)
                .all(|n| *n == ROOT_PROTOCOL || services.iter().enumerate().any(|(j, p)| p.provides == Some(*n) && done.contains(&j)));
            if ready {
                done.push(i);
            }
        }
        if done.len() == before {
            return Err("services need each other in a circle");
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_and_when_a_service_runs_is_declared() {
        let of = |line: &'static str| parse(line).map(|s| (s[0].cpu, s[0].deadline));
        assert_eq!(of("a"), Ok((Cpu::Fixed(0), None)));
        assert_eq!(of("a cpu=3"), Ok((Cpu::Fixed(3), None)));
        assert_eq!(of("a cpu=any deadline=1000/5000"), Ok((Cpu::Any, Some((1_000_000, 5_000_000)))));
        assert_eq!(of("a cpu=all"), Ok((Cpu::All, None)));
        for wrong in ["", "5", "/", "0/5", "5/5", "6/5", "-1/5", "1/5/9", "1/18446744073709551615"] {
            assert!(parse(alloc::format!("a deadline={wrong}").leak()).is_err(), "{wrong}");
        }
        assert!(of("a cpu=all deadline=1/5").is_err());
        assert!(of("a cpu=some").is_err());
    }

    #[test]
    fn contiguous_preference_is_explicit_and_does_not_enlarge_the_budget() {
        let services =
            parse("net provides=silica.net.Tcp\na needs=silica.net.Tcp:listen=22 memory=24\nb memory=24 prefer_contiguous\n").unwrap();
        assert!(!services[1].prefer_contiguous);
        assert!(services[2].prefer_contiguous);
        assert_eq!(services[1].memory, services[2].memory);
        assert!(parse("b prefer_contiguous=32\n").is_err());
    }

    /// Services as the image's declarations give them: a console with the
    /// shell's authority, a web server, the network stack, the device
    /// manager and a service holding secrets.
    const LIST: &str = "\
console provides=silica.console.Terminal
shell needs=silica.console.Terminal,silica.system.Manager:observe+control+update+power controls=*,devmgr
admin needs=silica.system.Manager:control+update controls=*
httpd needs=silica.net.Tcp:listen=80
netd provides=silica.net.Tcp sets_time
devmgr provides=silica.device.Manager machine
entropy needs=silica.device.Manager:entropy secrets
vault key
";

    fn by_name<'a>(s: &'a [Service], n: &str) -> &'a Service {
        s.iter().find(|s| s.name == n).unwrap()
    }

    /// Authority over other services names them: a service whose service
    /// manager capability may control or update, with no `controls=`, or
    /// naming a service that is not declared, stops the boot by name.
    /// The loader's secret (`machine.secret`, in the boot archive in memory
    /// until the service manager has made the keys) is given to no service
    /// as a file: every key on the machine is made from it. Only `key`.
    #[test]
    fn a_service_told_the_system_came_up_says_so_and_needs_leave_it_its_bit() {
        let s = parse("slots provides=silica.system.Slots up\nother\n").unwrap();
        assert!(s[0].up && !s[1].up);
        let many: alloc::string::String = (0..31).map(|i| alloc::format!("p{i}.P,")).collect();
        assert_eq!(parse(alloc::format!("a needs={many}\n").leak()).err(), Some("a service needs more than 30 protocols"));
    }

    #[test]
    fn no_service_is_given_the_machines_secret_as_a_file() {
        let refused = Some("a service's files name machine.secret, the loader's secret: a service is given a key made from it (`key`)");
        assert_eq!(parse("a files=machine.secret\n").err(), refused);
        assert_eq!(parse("a files=remote.owners,machine.secret\n").err(), refused);
        let s = parse("a files=remote.owners key\n").unwrap();
        assert_eq!((s[0].files.clone(), s[0].key), (alloc::vec!["remote.owners"], true));
    }

    /// A capability to other systems' volumes reaches the firmware's system
    /// partition: its holder is no service `update` reaches through `*`.
    /// One that reads bundles governs nothing.
    #[test]
    fn the_volumes_govern_and_reading_bundles_does_not() {
        let s = parse(
            "volumes provides=silica.fs.Volumes\npkgstore provides=silica.pkg.Store\ninstaller needs=silica.fs.Volumes:read+write\napp needs=silica.pkg.Store:read\n",
        )
        .unwrap();
        assert!(governs(by_name(&s, "installer")));
        assert!(!governs(by_name(&s, "app")));
        assert!(parse("volumes provides=silica.fs.Volumes\nx needs=silica.fs.Volumes:mount\n").is_err());
    }

    /// What a service gives its owners is declared like a need, checked as
    /// one (a provider, scopes the protocol has), and counts as governing
    /// and as reaching services: an owners= with control names the services
    /// (`controls=`), and no owner is given a port.
    #[test]
    fn owners_are_declared_like_needs_and_checked_as_authority() {
        let base = "netd provides=silica.net.Tcp\nlog provides=silica.log.Reader\n";
        let with = |line: &str| parse(alloc::format!("{base}{line}\n").leak());
        let s = with("remote needs=silica.net.Tcp:listen=22 owners=silica.system.Manager:observe+control,silica.log.Reader controls=*")
            .unwrap();
        let r = by_name(&s, "remote");
        assert_eq!(r.owners, alloc::vec!["silica.system.Manager", "silica.log.Reader"]);
        let both = silica_protocols::scope::SYSTEM_OBSERVE | silica_protocols::scope::SYSTEM_CONTROL;
        assert_eq!(r.owner_scopes, alloc::vec![both, 0]);
        assert!(governs(r));
        assert_eq!(
            with("remote owners=silica.system.Manager:observe+update").err(),
            Some("a service that may control or update services does not name them (`controls=`)")
        );
        assert_eq!(with("remote owners=silica.net.Tcp:listen=80").err(), Some("a service's owners= gives owners a TCP port"));
        assert_eq!(with("remote owners=silica.net.Tcp:connect=80").err(), Some("a service's owners= gives owners a TCP port"));
        assert_eq!(with("remote owners=silica.log.Reader,silica.log.Reader").err(), Some("a service's owners= names a protocol twice"));
        assert_eq!(with("remote owners=silica.block.Partitions:list").err(), Some("a service needs a protocol no service provides"));
        assert_eq!(with("remote owners=silica.system.Manager:root").err(), Some("a need names a scope its protocol does not have"));
        // Started after what its owners are given.
        let s = parse("remote owners=silica.log.Reader\nlog provides=silica.log.Reader\n").unwrap();
        assert_eq!(order(&s), Ok(alloc::vec![1, 0]));
    }

    #[test]
    fn control_names_declared_services_or_the_list_is_refused() {
        assert!(parse(LIST).is_ok());
        assert_eq!(
            parse("a needs=silica.system.Manager:control\n").err(),
            Some("a service that may control or update services does not name them (`controls=`)")
        );
        assert_eq!(
            parse("a needs=silica.system.Manager:observe+update\n").err(),
            Some("a service that may control or update services does not name them (`controls=`)")
        );
        assert_eq!(
            parse("a needs=silica.system.Manager:control controls=b\n").err(),
            Some("a service's `controls=` names a service that is not declared")
        );
        assert!(parse("a needs=silica.system.Manager:observe+power\n").is_ok(), "no reach, no list");
    }

    /// The rule of [`reaches`]: `*` updates only what governs nothing
    /// beyond itself, so no update hands on authority the caller was not
    /// given (an `update` with `controls=*` updated the shell and got its
    /// console, device control and every scope: the review of
    /// audit-control); a name reaches what it names, but never the
    /// machine for an update.
    #[test]
    fn an_update_hands_on_no_authority_the_caller_was_not_given() {
        let s = parse(LIST).unwrap();
        let (shell, admin) = (by_name(&s, "shell"), by_name(&s, "admin"));
        let can = |c: &Service, t: &str, update| reaches(c, by_name(&s, t), update);
        assert!(can(admin, "httpd", true), "a service that governs nothing");
        for t in ["shell", "console", "netd", "entropy", "vault", "devmgr", "admin"] {
            assert!(!can(admin, t, true), "`*` updated {t}, which governs more than itself");
        }
        assert!(!can(shell, "devmgr", true), "the machine is never updated, though named");
        // Control is not an update: `*` restarts what is neither the
        // machine's nor holding secrets; a name reaches those.
        assert!(can(admin, "netd", false) && can(admin, "shell", false));
        assert!(!can(admin, "devmgr", false) && !can(admin, "entropy", false) && !can(admin, "vault", false), "`*` controls no key");
        assert!(can(shell, "devmgr", false));
        assert!(!can(by_name(&s, "httpd"), "httpd", false), "no controls=, no reach");
    }
}
