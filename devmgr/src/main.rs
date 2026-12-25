#![no_std]
#![no_main]

mod phys;
mod power;

use devmgr::hotplug;
use libsys::root::{KIND_DEVICE, KIND_FIRMWARE, ROOT_MAGIC, RootInfo};
use libsys::{self as sys, Cap, ObjectType, Rights, Wait};
use phys::DeviceMemory;
use silica_driver::pci::{self, Config};
use silica_formats::{acpi, ramdisk};
use silica_proc::{Child, FAULT_BADGE, Grant, Parent, Program, Restarts, spawn};
use silica_rt::alloc::collections::BTreeMap;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, Object, OwnedObject};
use silica_rt::mmio::Mmio;
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

use silica_protocols::device::{PciAddress, manager};
use silica_protocols::{paging, scope};

silica_rt::main!(main);

const RW: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);
const GRANT_ENDPOINT: u64 = 0;
const GRANT_SYSTEM: u64 = 1;
const GRANT_INFO: u64 = 2;
const GRANT_DEVICES: u64 = 3;
const GRANT_IRQS: u64 = 4;
const GRANT_PORTS: u64 = 5;
const GRANT_WATCHDOG: u64 = 6;
const GRANT_SCHED: u64 = 7;
const GRANT_FIRST_RAMDISK: u64 = 8;
pub const CLIENTS: u64 = 1 << 32;
const LINES_PER_DEVICE: u32 = 8;

fn granted(n: u64) -> Cap {
    Cap(slots::FIRST_GRANT + n)
}

struct Function {
    id: u32,
    config: Config,
    config_frame: Cap,
    vendor: u16,
    device: u16,
    class: (u8, u8, u8),
    bars: [Option<pci::Bar>; 6],
    vectors: u16,
    lines: Option<(u32, u32)>,
    starts: u32,
    restarts: Restarts,
    waiting: Option<&'static str>,
    log: Option<(Object, Handle)>,
}

struct Running<'a> {
    name: &'a str,
    id: u64,
    function: usize,
    child: Child,
    service: OwnedObject,
    events: OwnedObject,
    _sched: Option<OwnedObject>,
    gone: Vec<(u64, u64, Handle)>,
    opened: bool,
    opens: u64,
    starting: u64,
}

const DMA_FAULT: u64 = 1 << 34;
const SERVING: u64 = ((1 << 23) - 1) << 40;

struct Manager {
    info: &'static RootInfo,
    memory: DeviceMemory,
    tables: BTreeMap<u64, usize>,
    archive: &'static [u8],
    parent: Parent,
    functions: Vec<Function>,
    running: Vec<Running<'static>>,
    free_lines: Vec<(u32, u32)>,
    next_line: u32,
    next_id: u64,
    listing: Vec<manager::Device<'static>>,
    described: silica_rt::alloc::string::String,
    ports: Vec<(hotplug::Port, u64, u16, u8)>,
    bridges: Vec<(u32, u8, u8)>,
    settling: Vec<(usize, u64, bool)>,
    arrivals: u64,
    departures: u64,
    longest_turn: u64,
    table: Vec<(Match, &'static str)>,
    writes: Vec<(&'static str, Vec<ConfigWrite>)>,
    no_dma: Vec<&'static str>,
    configs: BTreeMap<u32, (Config, Cap)>,
    watchers: Vec<(u64, manager::Class, Handle)>,
    watchdog_news: bool,
    watchdog_told: bool,
    caller: u64,
    tpm_mmio: Option<u64>,
    tpm: Option<Tpm>,
    published: Vec<Published>,
    next_child_id: u32,
}

struct Published {
    id: u32,
    owner: u64,
    class: manager::Class,
    driver: &'static str,
    endpoint: Handle,
    gone: Vec<(u64, u64, Handle)>,
    opens: u64,
}

const CHILD_DEVICE_BASE: u32 = 0x8000_0001;
const MAX_CHILDREN_PER_BUS: usize = 32;

fn child_driver_name(name: &str) -> &'static str {
    match name {
        "usbhid" => "usbhid",
        "usbkbd" => "usbkbd",
        "usbmouse" => "usbmouse",
        "usbtablet" => "usbtablet",
        "usbblk" => "usbblk",
        "usbaudio" => "usbaudio",
        "usbnet" => "usbnet",
        "uvc" => "uvc",
        "virtio-gpu" => "virtio-gpu",
        _ => "usb-device",
    }
}

fn may_publish_class(class: manager::Class) -> bool {
    matches!(
        class,
        manager::Class::Input
            | manager::Class::Block
            | manager::Class::Audio
            | manager::Class::Camera
            | manager::Class::Gpu
            | manager::Class::Network
            | manager::Class::Port
    )
}

struct Tpm {
    base: u64,
    driver: &'static str,
    service: OwnedObject,
    child: Option<(Child, u64)>,
    restarts: Restarts,
    waiting: bool,
    starts: u32,
}

const TPM_SCOPES: u64 = 0xF;
const TPM_DEVICE_ID: u32 = 0x00FF_0000;

fn may_see(caller: u64, class: manager::Class) -> bool {
    let s = scope_of(class);
    s != 0 && (scope::has(caller, s) || (class != manager::Class::Watchdog && scope::has(caller, scope::DEVICE_LIST)))
}

fn scope_of(class: manager::Class) -> u64 {
    match class {
        manager::Class::Block => scope::DEVICE_BLOCK,
        manager::Class::Network => scope::DEVICE_NETWORK,
        manager::Class::Display => scope::DEVICE_DISPLAY,
        manager::Class::Port => scope::DEVICE_PORT,
        manager::Class::Input => scope::DEVICE_INPUT,
        manager::Class::Entropy => scope::DEVICE_ENTROPY,
        manager::Class::Watchdog => scope::DEVICE_WATCHDOG,
        manager::Class::Tpm => scope::DEVICE_TPM,
        manager::Class::Audio => scope::DEVICE_AUDIO,
        manager::Class::Usb => scope::DEVICE_BUS,
        manager::Class::Camera => scope::DEVICE_CAMERA,
        manager::Class::Gpu => scope::DEVICE_GPU,
        _ => 0,
    }
}

fn function_of(id: u32, config: Config, config_frame: Cap) -> Function {
    let mut bars = [None; 6];
    let mut i = 0;
    while i < 6 {
        let wide = config.bar_address(i).is_some_and(|(_, wide)| wide);
        bars[i] = config.probe_bar(i);
        i += if wide { 2 } else { 1 };
    }
    Function {
        id,
        config,
        config_frame,
        vendor: config.vendor(),
        device: config.device(),
        class: config.class(),
        bars,
        vectors: config.msix().map_or_else(|| u16::from(config.msi().is_some()), |m| m.vectors),
        lines: None,
        starts: 0,
        restarts: Restarts::default(),
        waiting: None,
        log: None,
    }
}

fn class_of(f: &Function) -> Option<manager::Class> {
    match (f.class.0, f.class.1, f.class.2, f.vendor, f.device) {
        (0x01, ..) => Some(manager::Class::Block),
        (0x02, ..) => Some(manager::Class::Network),
        (0x03, ..) => Some(manager::Class::Display),
        (0x04, ..) => Some(manager::Class::Audio),
        (0x07, ..) => Some(manager::Class::Port),
        (0x09, ..) => Some(manager::Class::Input),
        (0x0C, 0x03, 0x30, ..) => Some(manager::Class::Usb),
        (_, _, _, 0x1AF4, 0x1044) => Some(manager::Class::Entropy),
        (_, _, _, 0x1AF4, 0x1059) => Some(manager::Class::Audio),
        (_, _, _, 0x8086, 0x25AB) => Some(manager::Class::Watchdog),
        _ => None,
    }
}

impl manager::Server<Handle> for Manager {
    fn list<'a>(&'a mut self, class: manager::Class, from: u32) -> manager::ListReply<'a> {
        self.listing.clear();
        if !may_see(self.caller, class) {
            return manager::ListReply { devices: silica_idl_rt::Array::new(&self.listing), next: 0 };
        }
        if class == manager::Class::Tpm {
            if let Some(tpm) = &self.tpm
                && tpm.child.is_some()
                && from == 0
            {
                self.listing.push(manager::Device { id: TPM_DEVICE_ID, class, driver: tpm.driver });
            }
            return manager::ListReply { devices: silica_idl_rt::Array::new(&self.listing), next: 0 };
        }
        let functions = &self.functions;
        let pci_of_class = self
            .running
            .iter()
            .map(|r| (functions[r.function].id, class_of(&functions[r.function]), r.name))
            .filter(|(_, c, _)| *c == Some(class))
            .map(|(id, _, driver)| (id, driver));
        let child_of_class = self.published.iter().filter(|p| p.class == class).map(|p| (p.id, p.driver));
        let of_class = pci_of_class.chain(child_of_class);
        if class == manager::Class::Watchdog && of_class.clone().next().is_none() {
            self.watchdog_news = false;
        }
        let listing = &mut self.listing;
        let next = paging::part(
            of_class,
            from,
            |(_, driver)| paging::record(4 + 4 + paging::text(driver.len())),
            |(id, driver)| listing.push(manager::Device { id, class, driver }),
        );
        manager::ListReply { devices: silica_idl_rt::Array::new(&self.listing), next }
    }

    fn open(&mut self, id: u32, gone: Option<Handle>) -> Result<manager::OpenReply<Handle>, manager::Error> {
        if id == TPM_DEVICE_ID {
            if !scope::has(self.caller, scope::DEVICE_TPM) {
                return Err(manager::Error::Refused);
            }
            let Some(tpm) = &self.tpm else {
                return Err(manager::Error::NoSuchDevice);
            };
            let _ = gone;
            let slot = free_slot().ok_or(manager::Error::NoRoom)?;
            let badge = TPM_SCOPES << scope::SHIFT | (self.caller & 0xFFFF_FFFF);
            if sys::cap_derive(slots::SPACE, slot, tpm.service.cap(), Rights(Rights::WRITE.0 | Rights::GRANT.0), badge).is_err() {
                release_slot(slot);
                return Err(manager::Error::NoRoom);
            }
            return Ok(manager::OpenReply { driver: Handle::new(Cap(slot)) });
        }
        let consumer = silica_protocols::driver_badge::consumer_of_caller(self.caller).ok_or(manager::Error::Refused)?;
        self.open_charged(id, gone, |opens| silica_protocols::driver_badge::of(consumer, opens)).map(|driver| manager::OpenReply { driver })
    }

    fn open_for(&mut self, id: u32, client: u32, gone: Option<Handle>) -> Result<manager::OpenForReply<Handle>, manager::Error> {
        if !scope::has(self.caller, scope::DEVICE_DELEGATE) {
            return Err(manager::Error::Refused);
        }
        let delegator = silica_protocols::driver_badge::consumer_of_caller(self.caller).ok_or(manager::Error::Refused)?;
        if client as u64 > silica_protocols::driver_badge::MOST {
            return Err(manager::Error::Refused);
        }
        let badge = silica_protocols::driver_badge::delegated(delegator, client as u64);
        self.open_charged(id, gone, |_| badge).map(|driver| manager::OpenForReply { driver })
    }

    fn restart(&mut self, id: u32) -> Result<manager::RestartReply, manager::Error> {
        if !scope::has(self.caller, scope::DEVICE_CONTROL) {
            return Err(manager::Error::Refused);
        }
        if id == TPM_DEVICE_ID {
            let tpm = self.tpm.as_mut().ok_or(manager::Error::NoSuchDevice)?;
            println!("devmgr: restarting {} for the TPM, as asked", tpm.driver);
            if let Some((child, _)) = tpm.child.take()
                && child.destroy().is_err()
            {
                println!("ERROR: devmgr: cannot take back the memory of {}", tpm.driver);
            }
            self.spawn_tpm();
            return Ok(manager::RestartReply {});
        }
        let at = self.running.iter().position(|r| self.functions[r.function].id == id).ok_or(manager::Error::NoSuchDevice)?;
        let r = self.running.remove(at);
        let (driver, function) = (r.name, r.function);
        println!("devmgr: restarting {driver} for {}, as asked", PciAddress(id));
        if !self.stop(r) {
            println!("ERROR: devmgr: cannot take back the memory of {driver}");
        }
        self.start(function, driver).map_err(|e| {
            println!("ERROR: devmgr: {} is not driven: {e}", PciAddress(id));
            manager::Error::NoSuchDevice
        })?;
        Ok(manager::RestartReply {})
    }

    fn watch(&mut self, class: manager::Class, changed: Handle) -> manager::WatchReply {
        if may_see(self.caller, class) {
            let caller = self.caller;
            self.watchers.retain(|(c, k, _)| (*c, *k) != (caller, class));
            self.watchers.push((caller, class, changed));
        }
        manager::WatchReply {}
    }

    fn describe<'a>(&'a mut self, id: u32, from: u32) -> Result<manager::DescribeReply<'a>, manager::Error> {
        if !scope::has(self.caller, scope::DEVICE_CONTROL) {
            return Err(manager::Error::Refused);
        }
        let functions = &self.functions;
        let r = self.running.iter().find(|r| functions[r.function].id == id).ok_or(manager::Error::NoSuchDevice)?;
        let name = silica_rt::alloc::format!("{}@{}", r.name, PciAddress(id));
        let mut all = silica_rt::alloc::string::String::new();
        silica_proc::report(&mut all, &name, r.child.space()).map_err(|_| manager::Error::NoSuchDevice)?;
        self.described.clear();
        let mut next = 0;
        for (n, line) in all.lines().enumerate().skip(from as usize) {
            if self.described.len() + line.len() + 1 > 3000 {
                next = n as u32;
                break;
            }
            self.described.push_str(line);
            self.described.push('\n');
        }
        Ok(manager::DescribeReply { text: &self.described, next })
    }

    fn publish(&mut self, class: manager::Class, driver: &str, endpoint: Handle) -> Result<manager::PublishReply, manager::Error> {
        if !scope::has(self.caller, scope::DEVICE_BUS) || !may_publish_class(class) {
            return Err(manager::Error::Refused);
        }
        let owner = self.caller & 0xFFFF_FFFF;
        let Some(running) = self.running.iter().find(|r| r.id == owner) else {
            return Err(manager::Error::Refused);
        };
        if running.name == "virtio-gpu" && class != manager::Class::Gpu {
            return Err(manager::Error::Refused);
        }
        if self.published.iter().filter(|p| p.owner == owner).count() >= MAX_CHILDREN_PER_BUS {
            return Err(manager::Error::NoRoom);
        }
        let id = self.next_child_id;
        self.next_child_id = self.next_child_id.wrapping_add(1).max(CHILD_DEVICE_BASE);
        let name = child_driver_name(driver);
        self.published.push(Published { id, owner, class, driver: name, endpoint, gone: Vec::new(), opens: 0 });
        self.changed_class(class);
        Ok(manager::PublishReply { id })
    }

    fn unpublish(&mut self, id: u32) -> Result<manager::UnpublishReply, manager::Error> {
        if !scope::has(self.caller, scope::DEVICE_BUS) {
            return Err(manager::Error::Refused);
        }
        let owner = self.caller & 0xFFFF_FFFF;
        let at = self.published.iter().position(|p| p.id == id && p.owner == owner).ok_or(manager::Error::NoSuchDevice)?;
        let child = self.published.remove(at);
        for (_, _, g) in child.gone {
            let _ = sys::signal(g.cap());
        }
        self.changed_class(child.class);
        Ok(manager::UnpublishReply {})
    }
}

impl Manager {
    fn open_charged(&mut self, id: u32, gone: Option<Handle>, badge: impl Fn(u64) -> u64) -> Result<Handle, manager::Error> {
        let caller = self.caller;
        if id >= CHILD_DEVICE_BASE {
            let child = self.published.iter_mut().find(|p| p.id == id).ok_or(manager::Error::NoSuchDevice)?;
            if !scope::has(caller, scope_of(child.class)) {
                return Err(manager::Error::Refused);
            }
            if child.opens >= silica_protocols::driver_badge::OPENS - 1 {
                return Err(manager::Error::NoRoom);
            }
            let badge = badge(child.opens + 1);
            let holder = silica_protocols::driver_badge::holder(badge);
            if let Some(g) = &gone {
                let object = |h: &Handle| sys::inspect_slot(slots::SPACE, h.cap().0).ok().flatten().map(|s| s.object);
                let new = object(g);
                child.gone.retain(|(c, _, old)| !(*c == caller && (new.is_some() && object(old) == new || !held(old))));
                let (by_caller, by_holder) = child
                    .gone
                    .iter()
                    .filter(|(c, _, _)| *c == caller)
                    .fold((0, 0), |(a, b), (_, h, _)| (a + 1, b + usize::from(*h == holder)));
                if by_caller >= GONE_PER_CALLER || by_holder >= GONE_PER_HOLDER {
                    return Err(manager::Error::NoRoom);
                }
            }
            let slot = free_slot().ok_or(manager::Error::NoRoom)?;
            let rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
            let pre_badged = matches!(sys::inspect_slot(slots::SPACE, child.endpoint.cap().0), Ok(Some(s)) if s.badge != 0);
            let derive_badge = if pre_badged { 0 } else { badge };
            if sys::cap_derive(slots::SPACE, slot, child.endpoint.cap(), rights, derive_badge).is_err() {
                release_slot(slot);
                return Err(manager::Error::NoRoom);
            }
            child.opens += 1;
            if let Some(g) = gone {
                child.gone.push((caller, holder, g));
            }
            return Ok(Handle::new(Cap(slot)));
        }
        let functions = &self.functions;
        let r = self.running.iter_mut().find(|r| functions[r.function].id == id).ok_or(manager::Error::NoSuchDevice)?;
        let class = class_of(&functions[r.function]);
        if !class.is_some_and(|c| scope_of(c) != 0 && scope::has(caller, scope_of(c))) {
            return Err(manager::Error::Refused);
        }
        if r.opens >= silica_protocols::driver_badge::OPENS - 1 {
            return Err(manager::Error::NoRoom);
        }
        let badge = badge(r.opens + 1);
        let holder = silica_protocols::driver_badge::holder(badge);
        if let Some(g) = &gone {
            let object = |h: &Handle| sys::inspect_slot(slots::SPACE, h.cap().0).ok().flatten().map(|s| s.object);
            let new = object(g);
            r.gone.retain(|(c, _, old)| !(*c == caller && (new.is_some() && object(old) == new || !held(old))));
            let (by_caller, by_holder) =
                r.gone.iter().filter(|(c, _, _)| *c == caller).fold((0, 0), |(a, b), (_, h, _)| (a + 1, b + usize::from(*h == holder)));
            if by_caller >= GONE_PER_CALLER || by_holder >= GONE_PER_HOLDER {
                return Err(manager::Error::NoRoom);
            }
        }
        let slot = free_slot().ok_or(manager::Error::NoRoom)?;
        let rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
        if sys::cap_derive(slots::SPACE, slot, r.service.cap(), rights, badge).is_err() {
            release_slot(slot);
            return Err(manager::Error::NoRoom);
        }
        r.opens += 1;
        if let Some(g) = gone {
            r.gone.push((caller, holder, g));
        }
        r.opened = true;
        if class == Some(manager::Class::Watchdog) {
            self.watchdog_news = false;
        }
        Ok(Handle::new(Cap(slot)))
    }
}

#[cfg(feature = "harness")]
fn inject_plan(driver: &str) -> u32 {
    for choice in silica_rt::options().split_ascii_whitespace().filter_map(|w| w.strip_prefix("inject=")) {
        let Some((name, rest)) = choice.split_once(':') else { continue };
        if name != driver {
            continue;
        }
        let (fault, n) = match rest.split_once('@') {
            Some((fault, n)) => (fault, n.parse().unwrap_or(1)),
            None => (rest, 1),
        };
        match silica_driver::inject::Fault::named(fault.as_bytes()) {
            Some(f) => return f.plan(n),
            None => println!("devmgr: inject: no fault named {fault}"),
        }
    }
    0
}

#[derive(Clone, Copy, Debug)]
enum Match {
    Id(u16, u16),
    Class(u8, u8, u8),
    Acpi([u8; 4]),
}

fn drivers(archive: &'static [u8]) -> Vec<(Match, &'static str)> {
    driver_lines(archive).into_iter().map(|(m, program, _)| (m, program)).collect()
}

fn no_dma_drivers(archive: &'static [u8]) -> Vec<&'static str> {
    driver_lines(archive).into_iter().filter(|(_, _, no_dma)| *no_dma).map(|(_, program, _)| program).collect()
}

fn driver_lines(archive: &'static [u8]) -> Vec<(Match, &'static str, bool)> {
    let mut table = Vec::new();
    let Some(text) = ramdisk::find(archive, "drivers").and_then(|b| core::str::from_utf8(b).ok()) else { return table };
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match driver_line(line) {
            Some(entry) => table.push(entry),
            None => println!("devmgr: the archive's driver list has a line it cannot read: {line}"),
        }
    }
    table
}

fn driver_line(line: &'static str) -> Option<(Match, &'static str, bool)> {
    let hex16 = |s: &str| u16::from_str_radix(s, 16).ok().filter(|_| s.len() == 4);
    let hex8 = |s: &str| u8::from_str_radix(s, 16).ok().filter(|_| s.len() == 2);
    let mut w = line.split_ascii_whitespace();
    let m = match (w.next()?, w.next()?) {
        ("pci", id) => id.split_once(':').and_then(|(v, d)| Some(Match::Id(hex16(v)?, hex16(d)?)))?,
        ("class", c) => {
            let mut p = c.split('.');
            Match::Class(hex8(p.next()?)?, hex8(p.next()?)?, hex8(p.next()?)?)
        }
        ("acpi", tag) if tag.len() == 4 => {
            let b = tag.as_bytes();
            Match::Acpi([b[0], b[1], b[2], b[3]])
        }
        _ => return None,
    };
    let program = w.next()?;
    let rest: Vec<&str> = w.collect();
    let configs = rest.iter().filter(|x| x.starts_with("config=")).count();
    let no_dma = rest.iter().filter(|x| **x == "nodma").count();
    if configs + no_dma != rest.len() || configs > 1 || no_dma > 1 || (no_dma == 1 && !matches!(m, Match::Id(..) | Match::Acpi(..))) {
        return None;
    }
    Some((m, program, no_dma == 1))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConfigWrite {
    offset: u16,
    bytes: u8,
    value: u32,
}

fn config_writes(archive: &'static [u8]) -> Vec<(&'static str, Vec<ConfigWrite>)> {
    let mut all = Vec::new();
    let Some(text) = ramdisk::find(archive, "drivers").and_then(|b| core::str::from_utf8(b).ok()) else { return all };
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut w = line.split_ascii_whitespace().skip(2);
        let Some(program) = w.next() else { continue };
        let Some(spec) = w.find_map(|c| c.strip_prefix("config=")) else { continue };
        let writes: Option<Vec<ConfigWrite>> = spec
            .split(',')
            .map(|one| {
                let mut p = one.split(':');
                let offset = u16::from_str_radix(p.next()?, 16).ok()?;
                let bytes = u8::from_str_radix(p.next()?, 16).ok()?;
                let value = u32::from_str_radix(p.next()?, 16).ok()?;
                p.next().is_none().then_some(ConfigWrite { offset, bytes, value })
            })
            .collect();
        match writes {
            Some(writes) => all.push((program, writes)),
            None => println!("devmgr: the archive's driver list declares writes it cannot read: {line}"),
        }
    }
    all
}

fn write_allowed(w: ConfigWrite, caps: &[(u8, usize)]) -> bool {
    let (at, n) = (w.offset as usize, w.bytes as usize);
    let length = |id: u8| match id {
        0x01 => 8,
        0x05 => 24,
        0x10 => 60,
        0x11 => 12,
        _ => 16,
    };
    matches!(n, 1 | 2 | 4)
        && at.is_multiple_of(n)
        && at >= 0x40
        && at + n <= 0x100
        && caps.iter().all(|&(id, cap)| at + n <= cap || at >= cap + length(id))
}

fn driver_for(f: &Function, table: &[(Match, &'static str)]) -> Option<&'static str> {
    let by_id = table.iter().find(|(m, _)| matches!(m, Match::Id(v, d) if (*v, *d) == (f.vendor, f.device)));
    let by_class = || table.iter().find(|(m, _)| matches!(m, Match::Class(c, s, p) if (*c, *s, *p) == f.class));
    by_id.or_else(by_class).map(|(_, program)| *program)
}

impl Manager {
    fn read(&mut self, at: u64, buf: &mut [u8]) -> bool {
        let mut done = 0;
        while done < buf.len() {
            let (page, off) = ((at + done as u64) & !0xFFF, ((at + done as u64) & 0xFFF) as usize);
            let mapped = match self.tables.get(&page) {
                Some(m) => *m,
                None => {
                    let Ok(m) = self.memory.frame(page, 12).and_then(|f| mem::map(f, 12, Rights::READ)) else { return false };
                    self.tables.insert(page, m);
                    m
                }
            };
            let n = (4096 - off).min(buf.len() - done);
            #[allow(unsafe_code)]
            let src = unsafe { core::slice::from_raw_parts((mapped + off) as *const u8, n) };
            buf[done..done + n].copy_from_slice(src);
            done += n;
        }
        true
    }

    fn config_space(&mut self, ecam: u64, id: u32) -> Option<(Config, Cap)> {
        if let Some(c) = self.configs.get(&id) {
            return Some(*c);
        }
        let frame = self.memory.frame(ecam + ((id as u64 & 0xFFFF) << 12), 12).ok()?;
        let at = mem::map(frame, 12, RW).ok()?;
        #[allow(unsafe_code)]
        let space = unsafe { Mmio::new(at, 4096) };
        self.configs.insert(id, (Config::new(space), frame));
        Some((Config::new(space), frame))
    }

    fn arm_ports(&mut self, sender: Cap) {
        for k in 0..self.ports.len() {
            let (id, config) = (self.ports[k].0.id, self.ports[k].0.config);
            let armed = (|| {
                let msix = config.msix().ok_or("it has no MSI-X")?;
                let bar = config.probe_bar(msix.bar as usize).ok_or("its MSI-X table is in no BAR")?;
                let frame = self.memory.frame(bar.base, bar.bits.max(12)).map_err(|_| "its MSI-X table is not in device memory")?;
                let at = mem::map(frame, bar.bits.max(12), RW).map_err(|_| "its MSI-X table cannot be mapped")?;
                #[allow(unsafe_code)]
                let table = unsafe { Mmio::new(at, 1 << bar.bits.max(12)) };
                let entry = table.part(msix.offset as usize, 16).ok_or("its MSI-X table lies outside its BAR")?;
                if self.next_line as u64 >= sys::IRQ_LINES {
                    return Err("no interrupt lines are left");
                }
                let line = self.next_line;
                let (address, data) = sys::irq_bind_msi(granted(GRANT_IRQS), line, sender, granted(GRANT_DEVICES), id)
                    .map_err(|_| "its interrupt cannot be bound")?;
                self.next_line += 1;
                entry.write32(12, 1);
                entry.write32(0, address as u32);
                entry.write32(4, (address >> 32) as u32);
                entry.write32(8, data as u32);
                entry.write32(12, 0);
                self.ports[k].0.arm();
                Ok(())
            })();
            match armed {
                Ok(()) => println!("devmgr: {} takes devices while the system runs", PciAddress(id)),
                Err(e) => println!("devmgr: {} could take devices while the system runs, but {e}", PciAddress(id)),
            }
        }
    }

    fn slots_changed(&mut self) {
        for k in 0..self.ports.len() {
            match self.ports[k].0.changed() {
                Some(hotplug::Change::Arrived) => self.arrived(k),
                Some(hotplug::Change::Leaving) => self.left(k, false),
                Some(hotplug::Change::Left) => self.left(k, true),
                Some(hotplug::Change::Replaced) => {
                    println!("devmgr: {}: its device was taken out and one put in since it was last asked", PciAddress(self.ports[k].0.id));
                    self.forget_slot(k);
                    self.arrived(k);
                }
                None => {}
            }
        }
    }

    fn arrived(&mut self, k: usize) {
        self.settling.retain(|s| s.0 != k);
        self.ports[k].0.power(true);
        self.arrivals += 1;
        self.settling.push((k, silica_rt::clock().now() + 1_000_000_000, false));
    }

    fn slots_due(&mut self) -> Option<u64> {
        let now = silica_rt::clock().now();
        let mut ready = Vec::new();
        let mut next: Option<u64> = None;
        let ports = &self.ports;
        self.settling.retain_mut(|(k, until, linked)| {
            if !*linked {
                if ports[*k].0.link_up() {
                    *linked = true;
                    *until = now + 100_000_000;
                } else if now > *until {
                    println!("devmgr: {}: a device arrived, but its link never came up", PciAddress(ports[*k].0.id));
                    return false;
                } else {
                    let look = if ports[*k].0.link_interrupt { *until + 1 } else { (now + 5_000_000).min(*until + 1) };
                    next = Some(next.map_or(look, |n| n.min(look)));
                    return true;
                }
            }
            if now >= *until {
                ready.push(*k);
                return false;
            }
            next = Some(next.map_or(*until, |n| n.min(*until)));
            true
        });
        for k in ready {
            self.found(k);
        }
        next
    }

    fn found(&mut self, k: usize) {
        let arrival = self.arrivals;
        let (bus, ecam, segment) = (self.ports[k].0.secondary, self.ports[k].1, self.ports[k].2);
        for dev in 0..32u32 {
            let mut functions = 1;
            let mut function = 0;
            while function < functions {
                let id = (segment as u32) << 16 | (bus as u32) << 8 | dev << 3 | function;
                function += 1;
                let Some((config, frame)) = self.config_space(ecam, id) else { continue };
                if config.vendor() == pci::NO_DEVICE {
                    continue;
                }
                if function == 1 && config.multifunction() {
                    functions = 8;
                }
                if let Some(index) = self.functions.iter().position(|g| g.id == id) {
                    self.forget_function(index);
                }
                if let Err((bar, bits, memory, prefetchable)) = self.ports[k].0.place(&config) {
                    println!(
                        "devmgr: {}: its BAR {bar} (2^{bits} bytes) does not fit the port's windows (memory {memory:x?}, prefetchable {prefetchable:x?}); left alone",
                        PciAddress(id)
                    );
                    continue;
                }
                silence_found(&config);
                let f = function_of(id, config, frame);
                let index = match self.functions.iter().position(|g| g.id == id) {
                    Some(i) => {
                        self.functions[i] = f;
                        i
                    }
                    None => {
                        self.functions.push(f);
                        self.functions.len() - 1
                    }
                };
                let f = &self.functions[index];
                let driver = driver_for(f, &self.table);
                println!(
                    "devmgr: {} {:04x}:{:04x} class {:02x}.{:02x}.{:02x} arrived: {}",
                    PciAddress(id),
                    f.vendor,
                    f.device,
                    f.class.0,
                    f.class.1,
                    f.class.2,
                    driver.unwrap_or("no driver")
                );
                if let Some(d) = driver
                    && let Err(e) = self.start(index, d)
                {
                    println!("ERROR: devmgr: {} is not driven: {e}", PciAddress(id));
                }
                let lines = self.functions[index].lines;
                println!(
                    "devmgr: {}: arrival {arrival} in the slot, {}, {} lines free, longest turn {} ms",
                    PciAddress(self.ports[k].0.id),
                    match lines {
                        Some((first, n)) => silica_rt::alloc::format!("interrupt lines {first} to {}", first + n - 1),
                        None => silica_rt::alloc::string::String::from("no interrupt lines"),
                    },
                    self.lines_free(),
                    self.longest_turn / 1_000_000
                );
            }
        }
    }

    fn lines_free(&self) -> u64 {
        (sys::IRQ_LINES - self.next_line as u64) + self.free_lines.iter().map(|(_, n)| *n as u64).sum::<u64>()
    }

    fn forget_function(&mut self, index: usize) {
        while let Some(at) = self.running.iter().position(|r| r.function == index) {
            let r = self.running.remove(at);
            let (driver, id) = (r.name, self.functions[index].id);
            if !self.stop(r) {
                println!("ERROR: devmgr: cannot take back the memory of {driver}");
            }
            println!("devmgr: {} was taken out; {driver} ended", PciAddress(id));
        }
        let f = &mut self.functions[index];
        f.waiting = None;
        if let Some(lines) = f.lines.take() {
            self.free_lines.push(lines);
        }
        let bars = f.bars;
        for bar in bars.iter().flatten() {
            let (base, bits) = if bar.bits < 12 { (bar.base & !0xFFF, 12) } else { (bar.base, bar.bits) };
            #[allow(unsafe_code)]
            unsafe {
                self.memory.release(base, bits)
            };
        }
        if let Some((ring, _wake)) = self.functions[index].log.take() {
            #[allow(unsafe_code)]
            unsafe {
                ring.destroy()
            };
        }
        self.functions[index].bars = [None; 6];
    }

    fn forget_slot(&mut self, k: usize) {
        self.settling.retain(|s| s.0 != k);
        let (first, last) = (self.ports[k].0.secondary, self.ports[k].0.subordinate);
        let segment = self.ports[k].2;
        for index in 0..self.functions.len() {
            if PciAddress(self.functions[index].id).on_buses(segment, first..=last) {
                self.forget_function(index);
            }
        }
        self.ports[k].0.empty();
    }

    fn left(&mut self, k: usize, gone: bool) {
        self.forget_slot(k);
        if gone {
            self.departures += 1;
            println!(
                "devmgr: {}: departure {} from the slot, {} lines free, longest turn {} ms",
                PciAddress(self.ports[k].0.id),
                self.departures,
                self.lines_free(),
                self.longest_turn / 1_000_000
            );
        }
        self.ports[k].0.power(false);
    }

    fn start_again(&mut self, index: usize, driver: &'static str) {
        let device = PciAddress(self.functions[index].id);
        match self.start(index, driver) {
            Ok(()) => println!("devmgr: {driver} for {device} started again"),
            Err(e) => {
                let now = silica_rt::clock().now();
                let due = self.functions[index].restarts.failed(now);
                self.functions[index].waiting = Some(driver);
                println!("ERROR: devmgr: {device} is not driven: {e}; tried again in {} ms", (due - now) / 1_000_000);
            }
        }
    }

    fn restart_due(&mut self) -> Option<u64> {
        let now = silica_rt::clock().now();
        for index in 0..self.functions.len() {
            let f = &self.functions[index];
            if let Some(driver) = f.waiting
                && f.restarts.due <= now
            {
                self.functions[index].waiting = None;
                self.start_again(index, driver);
            }
        }
        if self.tpm.as_ref().is_some_and(|t| t.waiting && t.restarts.due <= now) {
            self.spawn_tpm();
        }
        let tpm = self.tpm.as_ref().filter(|t| t.waiting).map(|t| t.restarts.due);
        self.functions.iter().filter(|f| f.waiting.is_some()).map(|f| f.restarts.due).chain(tpm).min()
    }

    fn probe_ecam(&mut self, addr: u64, bits: u8, check: impl FnOnce(Mmio) -> bool) -> Option<bool> {
        let frame = self.memory.frame(addr, bits).ok()?;
        let found = mem::Lent::map(frame, bits, Rights::READ).ok().map(|mapped| check(mapped.region()));
        #[allow(unsafe_code)]
        unsafe {
            self.memory.release(addr, bits);
        }
        found
    }

    fn bus_has_device(&mut self, ecam: u64, segment: u16, bus: u8) -> bool {
        let Some(bus_base) = ecam.checked_add((bus as u64) << 20) else {
            return false;
        };
        if let Some(found) = self.probe_ecam(bus_base, 20, |m| (0..32usize).any(|dev| m.read16(dev << 15) != pci::NO_DEVICE)) {
            return found;
        }
        for dev in 0..32u32 {
            let id = (segment as u32) << 16 | (bus as u32) << 8 | dev << 3;
            if let Some((config, _)) = self.configs.get(&id) {
                if config.vendor() != pci::NO_DEVICE {
                    return true;
                }
                continue;
            }
            let Some(page) = bus_base.checked_add((dev as u64) << 15) else {
                break;
            };
            if self.probe_ecam(page, 12, |m| m.read16(0) != pci::NO_DEVICE) == Some(true) {
                return true;
            }
        }
        false
    }

    fn scan(&mut self, ecam: u64, segment: u16, bus: u8, last_bus: u8, depth: u8, visited: &mut [bool; 256]) {
        if visited[bus as usize] {
            return;
        }
        visited[bus as usize] = true;
        for dev in 0..32u32 {
            let mut functions = 1;
            let mut function = 0;
            while function < functions {
                let id = (segment as u32) << 16 | (bus as u32) << 8 | dev << 3 | function;
                function += 1;
                let Some((config, config_frame)) = self.config_space(ecam, id) else { continue };
                if config.vendor() == pci::NO_DEVICE {
                    continue;
                }
                if function == 1 && config.multifunction() {
                    functions = 8;
                }
                if config.header() == 1 {
                    let behind = config.secondary_bus();
                    let r = config.registers();
                    self.bridges.push((id, r.read8(0x19), r.read8(0x1A)));
                    if behind > bus && behind <= last_bus && depth < 16 {
                        self.scan(ecam, segment, behind, last_bus, depth + 1, visited);
                    }
                    if let Some(port) = hotplug::Port::of(id, config) {
                        self.ports.push((port, ecam, segment, last_bus));
                    }
                }
                silence_found(&config);
                self.functions.push(function_of(id, config, config_frame));
            }
        }
    }

    fn enumerate(&mut self) -> Result<(), &'static str> {
        let rsdp = self.info.rsdp;
        let mut read = |a: u64, b: &mut [u8]| self.read(a, b);
        let (mcfg, len) = acpi::find_table(&mut read, rsdp, b"MCFG").ok_or("the firmware has no MCFG table: no PCI configuration space")?;
        let mut visited_segments: BTreeMap<u16, [bool; 256]> = BTreeMap::new();
        for i in 0..(len as u64).saturating_sub(44) / 16 {
            let mut e = [0u8; 16];
            if !self.read(mcfg + 44 + i * 16, &mut e) {
                return Err("the MCFG table cannot be read");
            }
            let base = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
            let (segment, first, last) = (u16::from_le_bytes([e[8], e[9]]), e[10], e[11]);
            if first > last {
                continue;
            }
            let mut visited = visited_segments.remove(&segment).unwrap_or([false; 256]);
            self.scan(base, segment, first, last, 0, &mut visited);
            for bus in first..=last {
                if !visited[bus as usize] && self.bus_has_device(base, segment, bus) {
                    self.scan(base, segment, bus, last, 0, &mut visited);
                }
            }
            visited_segments.insert(segment, visited);
        }
        let bridges = core::mem::take(&mut self.bridges);
        self.ports.retain(|(p, _, segment, last)| {
            let bus = (p.id >> 8) as u8;
            let others: Vec<(u8, u8)> =
                bridges.iter().filter(|(b, _, _)| *b >> 16 == *segment as u32 && *b != p.id).map(|(_, sec, sub)| (*sec, *sub)).collect();
            let ok = hotplug::buses_valid(bus, p.secondary, p.subordinate, *last, &others);
            if !ok {
                println!(
                    "devmgr: {} says the buses behind it are {} to {}, which are not its own; it takes no devices",
                    PciAddress(p.id),
                    p.secondary,
                    p.subordinate
                );
            }
            ok
        });
        self.bridges = bridges;
        let mut read_tpm = |a: u64, b: &mut [u8]| self.read(a, b);
        if let Some((tpm_addr, tpm_len)) = acpi::find_table(&mut read_tpm, rsdp, b"TPM2")
            && tpm_len >= 52
        {
            let mut hdr = [0u8; 52];
            if self.read(tpm_addr, &mut hdr) {
                let ctrl_area = u64::from_le_bytes([hdr[40], hdr[41], hdr[42], hdr[43], hdr[44], hdr[45], hdr[46], hdr[47]]);
                let start_method = u32::from_le_bytes([hdr[48], hdr[49], hdr[50], hdr[51]]);
                match start_method {
                    7 => {
                        if ctrl_area != 0 {
                            self.tpm_mmio = Some(ctrl_area & !0xFFF);
                        } else {
                            println!("devmgr: ACPI TPM2 StartMethod 7 has ControlAreaAddress 0; TPM not started");
                        }
                    }
                    8 => {
                        println!(
                            "devmgr: ACPI TPM2 uses StartMethod 8 (CRB with ACPI _DSM Start), which is not supported; TPM not started"
                        );
                    }
                    other => {
                        println!("devmgr: ACPI TPM2 uses unsupported StartMethod {other}; TPM not started");
                    }
                }
            }
        }
        Ok(())
    }

    fn start_tpm(&mut self) {
        let Some(base) = self.tpm_mmio else { return };
        let Some(&(_, driver)) = self.table.iter().find(|(m, _)| matches!(m, Match::Acpi(t) if t == b"TPM2")) else { return };
        let Ok(service) = OwnedObject::new(ObjectType::Endpoint, 0) else {
            println!("ERROR: devmgr: no memory for the TPM's endpoint");
            return;
        };
        self.tpm = Some(Tpm { base, driver, service, child: None, restarts: Restarts::default(), waiting: false, starts: 0 });
        self.spawn_tpm();
    }

    fn spawn_tpm(&mut self) {
        let Some((base, driver, service, starts)) = self.tpm.as_ref().map(|t| (t.base, t.driver, t.service.cap(), t.starts)) else {
            return;
        };
        self.next_id += 1;
        let id = self.next_id;
        let started = (|| {
            let image = ramdisk::find(self.archive, driver).ok_or("its driver is not in the boot archive")?;
            let frame = self.memory.frame(base, 12).map_err(|_| "its registers are not in the machine's device memory")?;
            let events = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| "no memory for its events")?;
            let mut grants = [Grant::none(); silica_driver::grant::COUNT];
            grants[silica_driver::grant::BAR0 as usize] = Grant::lend(frame, RW);
            grants[silica_driver::grant::SERVICE as usize] =
                Grant::lend(service, Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0));
            let program = Program {
                grants: &grants,
                args: [TPM_DEVICE_ID as u64, base, 0, 0, starts as u64, 0, 0, 0],
                aspace_bits: 18,
                space_bits: 10,
                stack_bits: 18,
                events: Some(events.cap()),
                isolated: true,
                ..Program::new(image, id)
            };
            spawn(&self.parent, &program).map_err(|_| "it could not be started")
        })();
        let now = silica_rt::clock().now();
        let Some(tpm) = self.tpm.as_mut() else { return };
        match started {
            Ok(child) => {
                println!("devmgr: the TPM at {base:#x}: {driver}");
                tpm.child = Some((child, id));
                tpm.starts += 1;
                tpm.restarts.started(now);
                tpm.waiting = false;
                self.watchers.retain(|(_, c, n)| *c != manager::Class::Tpm || sys::signal(n.cap()).is_ok());
            }
            Err(e) => {
                let due = tpm.restarts.failed(now);
                tpm.waiting = true;
                println!(
                    "ERROR: devmgr: the TPM at {base:#x} is not driven: {e}; tried again in {} ms",
                    due.saturating_sub(now) / 1_000_000
                );
            }
        }
    }

    fn tpm_report(&mut self, msg: &sys::Message) -> bool {
        let Some(tpm) = self.tpm.as_mut() else { return false };
        let Some((child, id)) = tpm.child.as_mut() else { return false };
        if msg.badge & !FAULT_BADGE != *id {
            return false;
        }
        let fault = msg.badge & FAULT_BADGE != 0;
        let label = msg.info.label();
        if fault && child.answer_peer_fault(msg) {
            return true;
        }
        if fault {
            println!("devmgr: {} for the TPM faulted: address {:#x}, instruction {:#x}", tpm.driver, msg.words[1], msg.words[0]);
        } else if label == EXIT_LABEL {
            println!("devmgr: {} for the TPM ended with status {}", tpm.driver, msg.words[0] as i64);
        } else {
            return true;
        }
        if let Some((child, _)) = tpm.child.take()
            && child.destroy().is_err()
        {
            println!("ERROR: devmgr: cannot take back the memory of {}", tpm.driver);
        }
        let now = silica_rt::clock().now();
        let due = tpm.restarts.failed(now);
        if due > now {
            println!(
                "devmgr: {} for the TPM has failed {} times in a row; started again in {} ms",
                tpm.driver,
                tpm.restarts.streak,
                (due - now) / 1_000_000
            );
            tpm.waiting = true;
        } else {
            self.spawn_tpm();
        }
        true
    }

    fn start(&mut self, index: usize, driver: &'static str) -> Result<(), &'static str> {
        let config = self.functions[index].config;
        let r = self.start_driver(index, driver);
        if r.is_err() {
            silence(&config);
        }
        r
    }

    fn start_driver(&mut self, index: usize, driver: &'static str) -> Result<(), &'static str> {
        let dma = !self.no_dma.contains(&driver);
        let attached = dma.then(|| sys::device_attach(granted(GRANT_DEVICES), self.functions[index].id, Cap::NONE));
        #[cfg(not(feature = "harness"))]
        match attached {
            Some(Err(sys::Error::Unsupported)) => {
                return Err("its DMA cannot be confined on this machine, and only a test image trusts a driver with all of memory");
            }
            Some(Err(e)) => {
                println!("devmgr: the kernel did not say whether {} can be confined: {e:?}", PciAddress(self.functions[index].id));
                return Err("the kernel did not say whether its DMA can be confined");
            }
            _ => {}
        }
        #[cfg(feature = "harness")]
        let _ = attached;
        let f = &self.functions[index];
        let image = ramdisk::find(self.archive, driver).ok_or("its driver is not in the boot archive")?;
        let (id, config) = (f.id, f.config);
        let (first_line, lines, reused) = match f.lines {
            Some((first, n)) => (first, n, None),
            None => {
                let lines = (f.vectors as u32).min(LINES_PER_DEVICE);
                match self.free_lines.iter().position(|&(_, n)| n >= lines) {
                    Some(k) => (self.free_lines[k].0, lines, Some(k)),
                    None if self.next_line as u64 + lines as u64 > sys::IRQ_LINES => {
                        return Err("the machine has no interrupt lines left for it");
                    }
                    None => (self.next_line, lines, None),
                }
            }
        };
        let mut grants = [Grant::none(); silica_driver::grant::COUNT];
        let mut frames = [None; 6];
        let mut handed_bar_handles: Vec<Handle> = Vec::new();
        for (i, bar) in f.bars.iter().enumerate() {
            let Some(bar) = bar else { continue };
            let (base, bits) = if bar.bits < 12 {
                let page = bar.base & !0xFFF;
                let shares = self.functions.iter().flat_map(|g| g.bars.iter().flatten()).any(|b| {
                    (b.base, b.bits) != (bar.base, bar.bits) && b.base < page + 0x1000 && b.base.saturating_add(1 << b.bits) > page
                });
                if shares {
                    return Err("its registers share a page with another device's, which cannot be handed out on their own");
                }
                (page, 12)
            } else {
                (bar.base, bar.bits)
            };
            if driver == "virtio-gpu" && bits >= 24 && handed_bar_handles.is_empty() {
                #[allow(unsafe_code)]
                let halves =
                    unsafe { self.memory.halves(base, bits) }.map_err(|_| "its host-visible BAR is not in the machine's device memory")?;
                for (half, at) in halves.into_iter().zip([silica_driver::grant::BAR0 + i as u64, silica_driver::grant::WINDOW_UPPER]) {
                    handed_bar_handles.push(Handle::new(half));
                    grants[at as usize] = Grant::give(half);
                }
            } else {
                let frame = self.memory.frame(base, bits).map_err(|_| "its registers are not in the machine's device memory")?;
                grants[silica_driver::grant::BAR0 as usize + i] = Grant::lend(frame, RW);
                if let Some(slot) = frames.get_mut(i) {
                    let page_off = if bar.bits < 12 { (bar.base & 0xFFF) as usize } else { 0 };
                    *slot = Some((frame, bits, page_off));
                }
            }
        }
        let f = &self.functions[index];
        let service = OwnedObject::new(ObjectType::Endpoint, 0).map_err(|_| "no memory for its service endpoint")?;
        grants[silica_driver::grant::SERVICE as usize] =
            Grant::lend(service.cap(), Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0));
        grants[silica_driver::grant::IDENTITY as usize] =
            Grant::badged(granted(GRANT_DEVICES), Rights::ALL, id as u64 | (id as u64 + 1) << 32);
        if dma && self.info.dma_top != 0 {
            grants[silica_driver::grant::DMA_FAULTS as usize] = Grant::badged(slots::EVENTS, Rights::WRITE, DMA_FAULT);
        }
        let next_run_id = self.next_id + 1;
        if class_of(f) == Some(manager::Class::Usb) || driver == "virtio-gpu" {
            let bus_badge = CLIENTS | (scope::DEVICE_BUS << scope::SHIFT) | (next_run_id & 0xFFFF_FFFF);
            grants[silica_driver::grant::BUS as usize] =
                Grant::badged(granted(GRANT_ENDPOINT), Rights(Rights::WRITE.0 | Rights::GRANT.0), bus_badge);
        }
        if lines != 0 {
            grants[silica_driver::grant::INTERRUPTS as usize] =
                Grant::badged(granted(GRANT_IRQS), Rights::ALL, first_line as u64 | (first_line as u64 + lines as u64) << 32);
        }
        grants[silica_driver::grant::CONFIG as usize] = Grant::lend(f.config_frame, Rights::READ);
        let mut display = [0u64; 3];
        let fb = self.info.framebuffer;
        if class_of(f) == Some(manager::Class::Display) && fb[0] != 0 {
            let bar = f.bars.iter().position(|b| b.is_some_and(|b| b.base == fb[0]));
            match bar {
                Some(bar) => display = [fb[1] | fb[2] << 32, fb[3] | fb[4] << 32, bar as u64],
                None if driver == "fbdisplay" => return Err("the firmware's framebuffer does not start a BAR of this display"),
                None => {}
            }
        }
        let registers = config.registers();
        if let Some((_, writes)) = self.writes.iter().find(|(p, _)| *p == driver) {
            let caps: Vec<(u8, usize)> = config.capabilities().collect();
            if !writes.iter().all(|w| write_allowed(*w, &caps)) {
                return Err("its declaration asks to write configuration registers that are not its device's own");
            }
            for w in writes {
                match w.bytes {
                    1 => registers.write8(w.offset as usize, w.value as u8),
                    2 => registers.write16(w.offset as usize, w.value as u16),
                    _ => registers.write32(w.offset as usize, w.value),
                }
            }
        }
        registers.write16(4, (registers.read16(4) & !pci::COMMAND_MASTER) | pci::COMMAND_MEMORY | pci::COMMAND_NO_INTX);
        if !dma && registers.read16(4) & pci::COMMAND_MASTER != 0 {
            return Err("its device kept bus mastering on, and its driver is trusted only because it does no DMA");
        }
        if let Some(msix) = config.msix() {
            let control = registers.read16(msix.cap + 2);
            registers.write16(msix.cap + 2, control | 1 << 15 | 1 << 14);
            match frames.get(msix.bar as usize).copied().flatten() {
                Some((frame, bits, page_off)) => mask_msix_table(frame, bits, page_off + msix.offset as usize, msix.vectors as usize)?,
                None => return Err("its MSI-X table is in no memory BAR"),
            }
            registers.write16(msix.cap + 2, (registers.read16(msix.cap + 2) | 1 << 15) & !(1 << 14));
        }
        self.next_id += 1;
        #[cfg(feature = "harness")]
        let inject = if f.starts == 0 { inject_plan(driver) } else { 0 };
        #[cfg(not(feature = "harness"))]
        let inject = 0u32;
        let starts = f.starts;
        let log = self.log_of(index, driver);
        let events = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| "no memory for its driver's notification")?;
        let mut msi_bound = false;
        if config.msix().is_none()
            && let Some(msi) = config.msi()
            && lines > 0
        {
            let msi_slot = free_slot().ok_or("no capability slot for its MSI interrupt")?;
            sys::cap_derive(slots::SPACE, msi_slot, events.cap(), Rights::WRITE, pci::MSI_SIGNAL).map_err(|_| {
                release_slot(msi_slot);
                "cannot derive its MSI notification capability"
            })?;
            let msi_handle = Handle::new(Cap(msi_slot));
            let (addr, data) = sys::irq_bind_msi(granted(GRANT_IRQS), first_line, msi_handle.cap(), granted(GRANT_DEVICES), id)
                .map_err(|_| "its MSI interrupt cannot be bound")?;
            if !msi.is_64bit && (addr >> 32) != 0 {
                let _ = sys::irq_unbind(granted(GRANT_IRQS), first_line);
                return Err("its 32-bit MSI capability cannot hold a 64-bit MSI address");
            }
            let ctrl = registers.read16(msi.cap + 2) & !(0b111 << 4);
            let pvm = ctrl & (1 << 8) != 0;
            let mask_off = if msi.is_64bit { 16 } else { 12 };
            if pvm && msi.cap + mask_off + 4 > registers.len().min(0x100) {
                let _ = sys::irq_unbind(granted(GRANT_IRQS), first_line);
                return Err("its MSI per-vector mask register lies outside configuration space");
            }
            registers.write16(msi.cap + 2, ctrl & !1);
            registers.write32(msi.cap + 4, addr as u32);
            if msi.is_64bit {
                registers.write32(msi.cap + 8, (addr >> 32) as u32);
                registers.write16(msi.cap + 12, data as u16);
            } else {
                registers.write16(msi.cap + 8, data as u16);
            }
            if pvm {
                registers.write32(msi.cap + mask_off, 0);
            }
            registers.write16(msi.cap + 2, ctrl | 1);
            msi_bound = true;
        }
        if dma {
            registers.write16(4, registers.read16(4) | pci::COMMAND_MEMORY | pci::COMMAND_MASTER | pci::COMMAND_NO_INTX);
        }
        let sched = OwnedObject::new(ObjectType::SchedContext, 0)
            .ok()
            .and_then(|sc| sys::sched_fair(sc.cap(), sys::SCHED_DEFAULT_WEIGHT, 0, granted(GRANT_SCHED)).ok().map(|()| sc));
        let free = SERVING & !self.running.iter().fold(0, |taken, r| taken | r.starting);
        let starting = free.isolate_lowest_one();
        let program = Program {
            grants: &grants,
            args: [
                id as u64,
                first_line as u64,
                lines as u64,
                self.info.dma_top,
                starts as u64 | (inject as u64) << 32,
                display[0],
                display[1],
                display[2],
            ],
            aspace_bits: 18,
            space_bits: 10,
            stack_bits: 18,
            events: Some(events.cap()),
            sched: sched.as_ref().map(OwnedObject::cap),
            log,
            says_serving: (starting != 0).then_some((slots::EVENTS, starting)),
            ..Program::new(image, self.next_id)
        };
        let child = spawn(&self.parent, &program).map_err(|e| {
            if msi_bound {
                let _ = sys::irq_unbind(granted(GRANT_IRQS), first_line);
            }
            silence(&config);
            let command = config.registers().read16(4);
            println!(
                "devmgr: cannot start {driver}: {e:?}; {} left with bus mastering {} (command {command:#06x})",
                PciAddress(id),
                if command & pci::COMMAND_MASTER != 0 { "on" } else { "off" }
            );
            "its driver could not be started"
        })?;
        if self.functions[index].lines.is_none() {
            match reused {
                Some(k) => {
                    let (first, n) = self.free_lines[k];
                    if n == lines {
                        self.free_lines.swap_remove(k);
                    } else {
                        self.free_lines[k] = (first + lines, n - lines);
                    }
                }
                None => self.next_line += lines,
            }
            self.functions[index].lines = Some((first_line, lines));
        }
        let f = &mut self.functions[index];
        f.starts += 1;
        f.restarts.started(silica_rt::clock().now());
        f.waiting = None;
        self.running.push(Running {
            name: driver,
            id: self.next_id,
            function: index,
            child,
            service,
            events,
            _sched: sched,
            gone: Vec::new(),
            opened: false,
            opens: 0,
            starting,
        });
        self.changed(index);
        Ok(())
    }

    fn serving(&mut self, bits: u64) {
        let mut now = Vec::new();
        for r in self.running.iter_mut().filter(|r| r.starting & bits != 0) {
            r.starting = 0;
            now.push(r.function);
        }
        for index in now {
            self.changed(index);
        }
    }
}

impl Manager {
    fn changed(&mut self, index: usize) {
        let Some(class) = class_of(&self.functions[index]) else { return };
        self.changed_class(class);
    }

    fn changed_class(&mut self, class: manager::Class) {
        self.watchers.retain(|(_, c, n)| *c != class || sys::signal(n.cap()).is_ok());
        self.watchdog_news |= class == manager::Class::Watchdog;
    }

    fn tell_watchdog(&mut self) {
        if !self.watchdog_news || self.watchdog_told {
            return;
        }
        self.watchdog_told = true;
        if sys::signal(granted(GRANT_WATCHDOG)).is_err() {
            self.watchdog_news = false;
        }
    }

    fn log_of(&mut self, index: usize, driver: &str) -> Option<(Cap, Cap)> {
        if self.functions[index].log.is_none() {
            let ring = Object::new(ObjectType::Frame, silica_rt::log::BITS).ok()?;
            let slot = free_slot()?;
            if sys::cap_derive(slots::SPACE, slot, ring.cap(), RW, 0).is_err() {
                release_slot(slot);
                return None;
            }
            let name = silica_rt::alloc::format!("{driver}@{}", PciAddress(self.functions[index].id));
            let mut system = silica_protocols::system::manager::Client::<Channel, Handle>::from(Channel::new(granted(GRANT_SYSTEM)));
            let wake = system.add_log(&name, Handle::new(Cap(slot))).ok()?.wake;
            self.functions[index].log = Some((ring, wake));
        }
        self.functions[index].log.as_ref().map(|(ring, wake)| (ring.cap(), wake.cap()))
    }

    fn stop(&mut self, r: Running<'static>) -> bool {
        let config = self.functions[r.function].config;
        silence(&config);
        let ok = r.child.destroy().is_ok();
        for (_, _, g) in r.gone {
            let _ = sys::signal(g.cap());
        }
        let mut i = 0;
        while i < self.published.len() {
            if self.published[i].owner == r.id {
                let child = self.published.remove(i);
                for (_, _, g) in child.gone {
                    let _ = sys::signal(g.cap());
                }
                self.changed_class(child.class);
            } else {
                i += 1;
            }
        }
        self.changed(r.function);
        ok
    }

    fn end_drivers(&mut self, listener: &mut Listener) {
        let mut asked = Vec::new();
        for r in &self.running {
            if class_of(&self.functions[r.function]) != Some(manager::Class::Block) {
                continue;
            }
            match signal_bits(r.events.cap(), silica_rt::END) {
                Ok(()) => asked.push(r.id),
                Err(e) => println!("devmgr: cannot ask {} to end: {e:?}", r.name),
            }
        }
        println!("devmgr: {} disk drivers asked to end, {} drivers in all", asked.len(), self.running.len());
        let deadline = silica_rt::clock().now() + END_NS;
        while !asked.is_empty() && silica_rt::clock().now() < deadline {
            let Ok(msg) = listener.recv(Wait::Until(deadline)) else { break };
            if msg.signals().is_none() && msg.badge >= CLIENTS && msg.badge & FAULT_BADGE == 0 {
                self.caller = msg.badge;
                listener.answer(&msg, |request, caps, reply, reply_caps| manager::dispatch(self, request, caps, reply, reply_caps));
                continue;
            }
            if msg.badge & FAULT_BADGE != 0
                && let Some(at) = self.running.iter().position(|r| r.id == msg.badge & !FAULT_BADGE)
                && self.running[at].child.answer_peer_fault(&msg)
            {
                continue;
            }
            let Some(k) = asked.iter().position(|id| *id == msg.badge & !FAULT_BADGE) else { continue };
            asked.swap_remove(k);
            let Some(at) = self.running.iter().position(|r| r.id == msg.badge & !FAULT_BADGE) else { continue };
            let r = self.running.remove(at);
            let device = PciAddress(self.functions[r.function].id);
            if msg.badge & FAULT_BADGE == 0 && msg.info.label() == EXIT_LABEL && msg.words[0] == 0 {
                println!("devmgr: {} for {device} ended in order", r.name);
            } else {
                println!("devmgr: {} for {device} did not end in order (status {})", r.name, msg.words[0] as i64);
            }
            self.stop(r);
        }
        while let Some(r) = self.running.pop() {
            if asked.contains(&r.id) {
                println!("devmgr: {} did not end within {} ms; ended where it stood", r.name, END_NS / 1_000_000);
            }
            self.stop(r);
        }
    }
}

const END_NS: u64 = 8_000_000_000;

fn signal_bits(cap: Cap, bits: u64) -> Result<(), sys::Error> {
    let slot = free_slot().ok_or(sys::Error::NoMemory)?;
    let made = sys::cap_derive(slots::SPACE, slot, cap, Rights::WRITE, bits).and_then(|()| sys::signal(Cap(slot)));
    #[allow(unsafe_code)]
    let _ = unsafe { sys::cap_delete(Cap(slot)) };
    release_slot(slot);
    made
}

fn map_archive(frames: u64) -> Result<&'static [u8], &'static str> {
    if frames == 0 {
        println!("devmgr: lent no drivers' archive: no driver is started");
        return Ok(&[]);
    }
    if frames != 1 {
        return Err("not lent the drivers' archive");
    }
    let frame = granted(GRANT_FIRST_RAMDISK);
    let bits = match sys::inspect_slot(slots::SPACE, frame.0) {
        Ok(Some(s)) if s.ty == ObjectType::Frame => s.bits,
        _ => return Err("not lent the drivers' archive"),
    };
    let at = mem::map(frame, bits, Rights::READ).map_err(|_| "cannot map the drivers' archive")?;
    #[allow(unsafe_code)]
    let whole = unsafe { core::slice::from_raw_parts(at as *const u8, 1usize << bits) };
    let len = whole.get(16..24).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))) as usize;
    let archive = whole.get(..len).ok_or("the drivers' archive is longer than its frame")?;
    ramdisk::check(archive, ramdisk::crc32c_update).map_err(|e| {
        println!("devmgr: the drivers' archive is refused: {e}");
        "the drivers' archive is not one"
    })?;
    Ok(archive)
}

fn main(process: &ProcessInfo) -> i64 {
    match run(process) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: devmgr: {e}");
            1
        }
    }
}

fn run(process: &ProcessInfo) -> Result<core::convert::Infallible, &'static str> {
    let bits = match sys::inspect_slot(slots::SPACE, granted(GRANT_INFO).0) {
        Ok(Some(s)) if s.ty == ObjectType::Frame => s.bits,
        _ => return Err("not started with the machine's description"),
    };
    let at = mem::map(granted(GRANT_INFO), bits, Rights::READ).map_err(|_| "cannot map the machine's description")?;
    #[allow(unsafe_code)]
    let info: &'static RootInfo = unsafe { &*(at as *const RootInfo) };
    if info.magic != ROOT_MAGIC || (1usize << bits) < core::mem::size_of::<RootInfo>() {
        return Err("the machine's description is not one");
    }
    let (ramdisk_frames, untypeds) = (process.args[0], process.args[1]);
    let archive = map_archive(ramdisk_frames)?;
    let mut memory = DeviceMemory::new();
    let device = info.untyped[..info.untyped_count as usize].iter().filter(|d| d.kind == KIND_DEVICE || d.kind == KIND_FIRMWARE);
    for (i, d) in device.enumerate() {
        if (i as u64) < untypeds {
            memory.add(d.base, d.bits, granted(GRANT_FIRST_RAMDISK + ramdisk_frames + i as u64));
        }
    }
    #[cfg(feature = "harness")]
    {
        #[allow(unsafe_code)]
        let info_bytes = unsafe { core::slice::from_raw_parts(at as *const u8, 1usize << bits) };
        find_in_lent(archive, info_bytes, &mut memory, info);
    }
    let events = granted(GRANT_ENDPOINT);
    match sys::inspect_slot(slots::SPACE, events.0) {
        Ok(Some(s)) if s.ty == ObjectType::Endpoint && s.rights.has(Rights(Rights::READ.0 | Rights::WRITE.0)) => {}
        _ => return Err("not given an endpoint to receive on and hand out"),
    }
    let scratch = mem::reserve(1 << 21, 1 << 21).ok_or("no address space to start drivers with")?;
    let parent = Parent { fault: events, ..Parent::of(process, events, scratch) };
    let mut m = Manager {
        info,
        memory,
        tables: BTreeMap::new(),
        archive,
        parent,
        functions: Vec::new(),
        running: Vec::new(),
        next_line: info.msi_first as u32,
        free_lines: Vec::new(),
        next_id: 0,
        listing: Vec::new(),
        described: silica_rt::alloc::string::String::new(),
        ports: Vec::new(),
        bridges: Vec::new(),
        settling: Vec::new(),
        arrivals: 0,
        departures: 0,
        longest_turn: 0,
        table: drivers(archive),
        writes: config_writes(archive),
        no_dma: no_dma_drivers(archive),
        configs: BTreeMap::new(),
        watchers: Vec::new(),
        watchdog_news: true,
        watchdog_told: false,
        caller: 0,
        tpm_mmio: None,
        tpm: None,
        published: Vec::new(),
        next_child_id: CHILD_DEVICE_BASE,
    };
    m.enumerate()?;
    let table = m.table.clone();
    if table.is_empty() {
        println!("devmgr: the boot archive lists no drivers");
    }
    #[cfg(feature = "harness")]
    if info.dma_top == 0 {
        println!("devmgr: this machine cannot confine DMA: every driver started here is trusted with all of memory");
    }
    #[cfg(not(feature = "harness"))]
    if info.dma_top == 0 {
        println!("devmgr: this machine cannot confine DMA: no driver that does DMA is started (only a test image runs one unconfined)");
    }
    let happened = slots::EVENTS;
    let sender = |bits: u64| -> Result<Cap, &'static str> {
        let slot = free_slot().ok_or("no capability slots left")?;
        sys::cap_derive(slots::SPACE, slot, happened, Rights::WRITE, bits).map_err(|_| "cannot make a notification sender")?;
        Ok(Cap(slot))
    };
    let button = match power::Button::new(&mut m, granted(GRANT_PORTS), granted(GRANT_IRQS), sender(power::BUTTON)?) {
        Ok(b) => {
            println!("devmgr: the power button is armed");
            Some(b)
        }
        Err(e) => {
            println!("devmgr: no power button: {e}");
            None
        }
    };
    let mut failed = false;
    let mut wanted = Vec::new();
    for (i, f) in m.functions.iter().enumerate() {
        let driver = driver_for(f, &table);
        println!(
            "devmgr: {} {:04x}:{:04x} class {:02x}.{:02x}.{:02x}, {} interrupts: {}",
            PciAddress(f.id),
            f.vendor,
            f.device,
            f.class.0,
            f.class.1,
            f.class.2,
            f.vectors,
            driver.unwrap_or("no driver")
        );
        wanted.extend(driver.map(|d| (i, d)));
    }
    for (i, driver) in wanted {
        if let Err(e) = m.start(i, driver) {
            println!("ERROR: devmgr: {} is not driven: {e}", PciAddress(m.functions[i].id));
            failed = true;
        }
    }
    m.start_tpm();
    if failed {
        println!("ERROR: devmgr: not every device has its driver");
    }
    m.arm_ports(sender(hotplug::HOTPLUG)?);
    m.slots_changed();
    let mut listener = Listener::new(events);
    let mut going_down = false;
    let mut took = silica_rt::clock().now();
    loop {
        let restart = m.restart_due();
        let slots = m.slots_due();
        let now = silica_rt::clock().now();
        m.longest_turn = m.longest_turn.max(now - took);
        let next = match (restart, slots) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        m.tell_watchdog();
        let got = listener.recv_listening(happened, next.map_or(Wait::Forever, Wait::Until));
        took = silica_rt::clock().now();
        let answering = matches!(&got, Ok(msg) if msg.signals().is_none()
            && msg.badge >= CLIENTS && msg.badge & FAULT_BADGE == 0 && scope::has(msg.badge, scope::DEVICE_WATCHDOG));
        m.watchdog_told &= answering;
        if matches!(got, Err(sys::Error::Timeout)) {
            continue;
        }
        let Ok(msg) = got else { return Err("its endpoint was taken away") };
        if let Some(bits) = msg.signals() {
            if bits & silica_rt::END != 0 {
                println!("devmgr: asked to end: its drivers end in order");
                m.end_drivers(&mut listener);
                silica_rt::exit(0);
            }
            if bits & hotplug::HOTPLUG != 0 {
                m.slots_changed();
            }
            if bits & DMA_FAULT != 0 {
                println!("devmgr: IOMMU refused a DMA access from a confined device");
            }
            if bits & SERVING != 0 {
                m.serving(bits & SERVING);
            }
            if bits & power::BUTTON != 0
                && let Some(b) = &button
                && b.pressed()
            {
                if going_down {
                    println!("devmgr: the power button was pressed again; the machine is already going down");
                    continue;
                }
                println!("devmgr: the power button was pressed: shutting down");
                let mut system = silica_protocols::system::manager::Client::<Channel, Handle>::from(Channel::new(granted(GRANT_SYSTEM)));
                match system.shutdown(false) {
                    Ok(_) => going_down = true,
                    Err(e) => println!("ERROR: devmgr: the service manager would not shut down: {e:?}"),
                }
            }
            continue;
        }
        if msg.badge >= CLIENTS && msg.badge & FAULT_BADGE == 0 {
            m.caller = msg.badge;
            listener.answer(&msg, |request, caps, reply, reply_caps| manager::dispatch(&mut m, request, caps, reply, reply_caps));
            continue;
        }
        if m.tpm_report(&msg) {
            continue;
        }
        let fault = msg.badge & FAULT_BADGE != 0;
        let Some(at) = m.running.iter().position(|r| msg.badge & !FAULT_BADGE == r.id) else { continue };
        let label = msg.info.label();
        if fault && m.running[at].child.answer_peer_fault(&msg) {
            continue;
        }
        let r = m.running.remove(at);
        let (driver, function) = (r.name, r.function);
        let device = PciAddress(m.functions[function].id);
        let mut again = false;
        let ended_well = if label == EXIT_LABEL && !fault {
            let status = msg.words[0] as i64;
            println!("devmgr: {driver} for {device} ended with status {status}");
            status == 0
        } else if label == silica_rt::AGAIN_LABEL && !fault {
            println!("devmgr: {driver} for {device} ended to be started again");
            again = r.opened;
            again
        } else if fault {
            let kind = match label - sys::FAULT_LABEL {
                1 => "touched memory it may not (page fault)",
                2 => "ran an instruction it may not",
                _ => "raised a processor exception",
            };
            println!("devmgr: {driver} for {device} {kind}: address {:#x}, instruction {:#x}", msg.words[1], msg.words[0]);
            false
        } else {
            m.running.insert(at, r);
            continue;
        };
        if !m.stop(r) {
            println!("ERROR: devmgr: cannot take back the memory of {driver}");
        }
        if again {
            m.start_again(function, driver);
            continue;
        }
        if ended_well {
            continue;
        }
        let now = silica_rt::clock().now();
        let due = m.functions[function].restarts.failed(now);
        if due > now {
            println!(
                "devmgr: {driver} for {device} has failed {} times in a row; started again in {} ms",
                m.functions[function].restarts.streak,
                (due - now) / 1_000_000
            );
            m.functions[function].waiting = Some(driver);
            continue;
        }
        m.start_again(function, driver);
    }
}

fn mask_msix_table(frame: Cap, bits: u8, offset: usize, vectors: usize) -> Result<(), &'static str> {
    let size = 1usize.checked_shl(bits as u32).ok_or("its MSI-X BAR size is invalid")?;
    let table_end = vectors.checked_mul(16).and_then(|bytes| offset.checked_add(bytes)).ok_or("its MSI-X table lies outside its BAR")?;
    if table_end > size {
        return Err("its MSI-X table lies outside its BAR");
    }
    let mapped = mem::Lent::map(frame, bits, RW).map_err(|_| "its MSI-X table cannot be mapped")?;
    let table = mapped.region();
    for v in 0..vectors {
        let entry = table.part(offset + v * 16, 16).ok_or("its MSI-X table lies outside its BAR")?;
        entry.write32(12, 1);
        entry.write32(0, 0);
        entry.write32(4, 0);
        entry.write32(8, 0);
    }
    Ok(())
}

fn silence_found(config: &Config) {
    let iommu = matches!(config.class(), (0x08, 0x06, _));
    if config.registers().read8(0x0E) & 0x7F == 0 && !iommu {
        silence(config);
    }
}

fn silence(config: &Config) {
    let registers = config.registers();
    registers.write16(4, registers.read16(4) & !pci::COMMAND_MASTER);
    if let Some(msix) = config.msix() {
        registers.write16(msix.cap + 2, registers.read16(msix.cap + 2) & !(1 << 15));
    }
    if let Some(msi) = config.msi() {
        registers.write16(msi.cap + 2, registers.read16(msi.cap + 2) & !1);
    }
    if registers.read16(4) & pci::COMMAND_MASTER != 0 {
        println!("ERROR: devmgr: a device kept bus mastering after it was switched off");
    }
}

#[cfg(feature = "harness")]
fn find_in_lent(archive: &[u8], info: &[u8], memory: &mut DeviceMemory, root: &RootInfo) {
    let hex = |s: &str| -> Option<Vec<u8>> {
        let b = s.as_bytes();
        (b.len() % 2 == 0 && !b.is_empty())
            .then(|| b.chunks(2).map(|p| u8::from_str_radix(core::str::from_utf8(p).ok()?, 16).ok()).collect())
            .flatten()
    };
    let mut ranges: Vec<(u64, u64, &str)> = root.untyped[..root.untyped_count as usize]
        .iter()
        .filter(|d| d.kind == KIND_FIRMWARE)
        .map(|d| (d.base, 1u64 << d.bits, "the firmware's memory"))
        .collect();
    for w in silica_rt::options().split_ascii_whitespace().filter_map(|w| w.strip_prefix("find_device=")) {
        let range = w.split_once('+').and_then(|(b, l)| Some((u64::from_str_radix(b, 16).ok()?, u64::from_str_radix(l, 16).ok()?)));
        let Some((base, len)) = range else {
            println!("devmgr: find: {w} is not <base>+<length> in hexadecimal");
            continue;
        };
        let mut readable = 0;
        for page in (base & !0xFFF..base.saturating_add(len)).step_by(4096) {
            if memory.frame(page, 12).is_ok() {
                readable += 1;
                #[allow(unsafe_code)]
                unsafe {
                    memory.release(page, 12)
                };
            }
        }
        println!("devmgr: find: of the device memory at {w}, this program can read {readable} pages");
        ranges.push((base & !0xFFF, len, "the named device memory"));
    }
    for word in silica_rt::options().split_ascii_whitespace().filter_map(|w| w.strip_prefix("find=")) {
        let Some(needle) = hex(word) else {
            println!("devmgr: find: {word} is not hexadecimal bytes");
            continue;
        };
        let has = |hay: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        let mut found = if has(archive) {
            Some("the drivers' archive")
        } else if has(info) {
            Some("the kernel's RootInfo")
        } else {
            None
        };
        'ranges: for &(base, len, what) in &ranges {
            if found.is_some() {
                break;
            }
            let mut carry: Vec<u8> = Vec::new();
            for page in (base..base.saturating_add(len)).step_by(4096) {
                let Ok(at) = memory.frame(page, 12).and_then(|fr| mem::map(fr, 12, Rights::READ)) else {
                    carry.clear();
                    continue;
                };
                let mut window = core::mem::take(&mut carry);
                #[allow(unsafe_code)]
                unsafe {
                    window.extend_from_slice(core::slice::from_raw_parts(at as *const u8, 4096));
                    memory.release(page, 12);
                }
                if has(&window) {
                    found = Some(what);
                    break 'ranges;
                }
                let keep = needle.len().saturating_sub(1).min(window.len());
                carry = window[window.len() - keep..].to_vec();
            }
        }
        match found {
            Some(where_) => println!("devmgr: find: {word} is in what this program was lent, in {where_}"),
            None => println!("devmgr: find: {word} is not in what this program was lent"),
        }
    }
}

const GONE_PER_CALLER: usize = 64;
const GONE_PER_HOLDER: usize = 16;

fn held(h: &Handle) -> bool {
    matches!(sys::inspect_slot(slots::SPACE, h.cap().0), Ok(Some(_)))
}
