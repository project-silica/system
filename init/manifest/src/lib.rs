#![no_std]

extern crate alloc;

use alloc::vec::Vec;

pub const ROOT_PROTOCOL: &str = "silica.system.Manager";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    Boot,
    Desktop,
    Check(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpu {
    Fixed(u32),
    Any,
    All,
}

#[derive(Clone, Debug)]
pub struct Service {
    pub name: &'static str,
    pub program: &'static str,
    pub memory: u8,
    pub prefer_contiguous: bool,
    pub provides: Option<&'static str>,
    pub needs: Vec<&'static str>,
    pub scopes: Vec<u64>,
    pub machine: bool,
    pub seed: bool,
    pub keeps: bool,
    pub ends: bool,
    pub sets_time: bool,
    pub up: bool,
    pub secrets: bool,
    pub files: Vec<&'static str>,
    pub key: bool,
    pub logs: u32,
    pub start: Start,
    pub restart: bool,
    pub cpu: Cpu,
    pub deadline: Option<(u64, u64)>,
    pub controls: Option<&'static str>,
    pub owners: Vec<&'static str>,
    pub owner_scopes: Vec<u64>,
}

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

fn deadline_of(text: &str) -> Option<(u64, u64)> {
    let (time, period) = text.split_once('/')?;
    let ns = |t: &str| t.parse::<u64>().ok()?.checked_mul(1000);
    Some((ns(time)?, ns(period)?)).filter(|(time, period)| *time > 0 && time < period)
}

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
        let device = |s: &Service| s.needs.iter().zip(&s.scopes).filter(|(n, _)| **n == "silica.device.Manager").fold(0, |a, (_, b)| a | b);
        if device(&s) & silica_protocols::scope::DEVICE_DELEGATE != 0 && s.provides != Some("silica.block.Partitions") {
            return Err("a service that does not provide silica.block.Partitions is given `delegate`");
        }
        if device(&s) & silica_protocols::scope::DEVICE_BLOCK != 0
            && out.iter().filter(|o| device(o) & silica_protocols::scope::DEVICE_BLOCK != 0).count()
                >= silica_protocols::driver_badge::BLOCK_PROGRAMS
        {
            return Err("more programs are given the device manager's `block` than a block driver has shares for");
        }
        if out.len() == 63 {
            return Err("more than 63 services");
        }
        out.push(s);
    }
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
    for s in &out {
        let reaching = silica_protocols::scope::SYSTEM_CONTROL | silica_protocols::scope::SYSTEM_UPDATE;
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

const GOVERNING: [&str; 5] =
    ["silica.system.Manager", "silica.device.Manager", "silica.block.Partitions", "silica.fs.Volumes", "silica.console.Terminal"];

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
        assert!(can(admin, "netd", false) && can(admin, "shell", false));
        assert!(!can(admin, "devmgr", false) && !can(admin, "entropy", false) && !can(admin, "vault", false), "`*` controls no key");
        assert!(can(shell, "devmgr", false));
        assert!(!can(by_name(&s, "httpd"), "httpd", false), "no controls=, no reach");
    }
}
