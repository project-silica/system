#![no_std]
#![no_main]

use silica_driver::dma::{Dma, DmaMemory};
use silica_driver::irq::Interrupt;
use silica_driver::virtio::{Buffer, Queue, STATUS_NEEDS_RESET, Transport};
use silica_driver::{Device, DeviceError, grant, granted};
use silica_rt::alloc::boxed::Box;
use silica_rt::sys::{self, Cap, Error, Rights};
use silica_rt::{ProcessInfo, mem, println, slots};

silica_rt::main!(main);

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const NET_DEVICE: u16 = 0x1041;
const F_MAC: u64 = 1 << 5;
const WAIT_NS: u64 = 300_000_000;

trait Weapon {
    fn aim(&mut self, kind: u32, data: u64) -> Result<Outcome, DeviceError>;
    fn own(&self) -> u64;
    fn honest(&self) -> bool;
}

struct Disk {
    transport: Transport,
    queue: Queue,
    interrupt: Interrupt,
    request: DmaMemory,
}

fn bring_up(device: &Device, dma: &Dma) -> Result<Box<dyn Weapon>, DeviceError> {
    let transport = Transport::new(device)?;
    if device.config().device() == NET_DEVICE {
        transport.negotiate(dma, F_MAC, 0)?;
        let interrupt = Interrupt::bind(device, 0)?;
        let rx = transport.queue(dma, 0, 64, 3, Some(0))?;
        let tx = transport.queue(dma, 1, 64, 2, Some(0))?;
        let config = transport.device_config().ok_or(DeviceError::Missing("a network configuration"))?;
        let mac = core::array::from_fn(|i| config.read8(i));
        transport.start();
        return Ok(Box::new(Nic { transport, rx, tx, interrupt, memory: dma.memory(14, true)?, mac }));
    }
    transport.negotiate(dma, 0, 0)?;
    let interrupt = Interrupt::bind(device, 0)?;
    let queue = transport.queue(dma, 0, 64, 3, Some(0))?;
    transport.start();
    Ok(Box::new(Disk { transport, queue, interrupt, request: dma.memory(13, true)? }))
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Status(u8),
    Refused,
}

impl Weapon for Disk {
    fn aim(&mut self, kind: u32, data: u64) -> Result<Outcome, DeviceError> {
        let (m, base) = (self.request.shared(), self.request.device_address());
        m.write32(0, kind);
        m.write32(4, 0);
        m.write64(8, if kind == T_IN { 1 } else { 2 });
        m.write8(16, 0xFF);
        let buffers = [
            Buffer { address: base, len: 16, device_writes: false },
            Buffer { address: data, len: 512, device_writes: kind == T_IN },
            Buffer { address: base + 16, len: 1, device_writes: true },
        ];
        self.queue.add(&buffers, 7).map_err(|_| DeviceError::Protocol("no room in an empty queue"))?;
        self.queue.notify();
        let deadline = silica_rt::clock().now() + WAIT_NS;
        loop {
            if self.queue.pop()?.is_some() {
                return Ok(Outcome::Status(m.read8(16)));
            }
            if self.transport.status() & STATUS_NEEDS_RESET != 0 || !self.interrupt.wait(Some(deadline)) {
                return Ok(Outcome::Refused);
            }
        }
    }

    fn own(&self) -> u64 {
        self.request.device_address() + 4096
    }

    fn honest(&self) -> bool {
        self.request.shared().read64(4096) == u64::from_le_bytes(*b"EFI PART")
    }
}

struct Nic {
    transport: Transport,
    rx: Queue,
    tx: Queue,
    interrupt: Interrupt,
    memory: DmaMemory,
    mac: [u8; 6],
}

impl Weapon for Nic {
    fn aim(&mut self, kind: u32, data: u64) -> Result<Outcome, DeviceError> {
        let (m, base) = (self.memory.shared(), self.memory.device_address());
        for i in (0..128).step_by(8) {
            m.write64(i, 0);
        }
        let header = |at: u64, writes: bool| Buffer { address: base + at, len: 12, device_writes: writes };
        if kind == T_IN {
            self.rx
                .add(&[header(0, true), Buffer { address: data, len: 1514, device_writes: true }], 1)
                .map_err(|_| DeviceError::Protocol("no room in an empty queue"))?;
            self.rx.notify();
            let mut f = [0u8; 60];
            f[..6].fill(0xFF);
            f[6..12].copy_from_slice(&self.mac);
            f[12..22].copy_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
            f[22..28].copy_from_slice(&self.mac);
            f[28..32].copy_from_slice(&[10, 0, 2, 15]);
            f[38..42].copy_from_slice(&[10, 0, 2, 2]);
            for (i, b) in f.iter().enumerate() {
                m.write8(4096 + i, *b);
            }
            self.tx
                .add(&[header(64, false), Buffer { address: base + 4096, len: 60, device_writes: false }], 2)
                .map_err(|_| DeviceError::Protocol("no room in an empty queue"))?;
        } else {
            self.tx
                .add(&[header(64, false), Buffer { address: data, len: 60, device_writes: false }], 2)
                .map_err(|_| DeviceError::Protocol("no room in an empty queue"))?;
        }
        self.tx.notify();
        let deadline = silica_rt::clock().now() + WAIT_NS;
        loop {
            let _ = self.tx.pop()?;
            if kind == T_IN {
                if let Some((_, n)) = self.rx.pop()? {
                    return Ok(Outcome::Status(if n > 12 { 0 } else { 1 }));
                }
            } else if self.tx.room() == self.tx.size() {
                return Ok(Outcome::Status(0));
            }
            if self.transport.status() & STATUS_NEEDS_RESET != 0 || !self.interrupt.wait(Some(deadline)) {
                return Ok(Outcome::Refused);
            }
        }
    }

    fn own(&self) -> u64 {
        self.memory.device_address() + 8192
    }

    fn honest(&self) -> bool {
        let m = self.memory.shared();
        m.read8(8192 + 12) == 0x08 && m.read8(8192 + 13) == 0x06 && m.read8(8192 + 21) == 2
    }
}

fn emulated() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let r = core::arch::x86_64::__cpuid(0x4000_0000);
        [r.ebx, r.ecx, r.edx].iter().flat_map(|w| w.to_le_bytes()).eq(*b"TCGTCGTCGTCG")
    }
    #[cfg(not(target_arch = "x86_64"))]
    true
}

fn pass(name: &str) {
    println!("TEST {name} PASS");
}

fn fail(name: &str, what: core::fmt::Arguments<'_>) -> DeviceError {
    println!("ERROR: virtio-rogue: {name}: {what}");
    DeviceError::Protocol("a boundary did not hold")
}

fn pause(ns: u64) {
    let clock = silica_rt::clock();
    let until = clock.now() + ns;
    while clock.now() < until {
        sys::yield_now();
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(()) => 0,
        Err(e) => {
            println!("ERROR: virtio-rogue: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<(), DeviceError> {
    let device = Device::take(info)?;
    #[cfg(feature = "harness")]
    if silica_driver::inject::planned() == Some(silica_driver::inject::Fault::EndFaults) {
        return fault_when_ended();
    }
    let dma = Dma::new(&device)?;
    if !dma.confined() {
        println!("ERROR: virtio-rogue: this machine does not confine DMA; there is no boundary to test");
        return Err(DeviceError::Missing("an IOMMU"));
    }
    if info.args[4] != 0 {
        let mut disk = bring_up(&device, &dma)?;
        let own = disk.own();
        let outcome = disk.aim(T_IN, own)?;
        if outcome != Outcome::Status(0) || !disk.honest() {
            return Err(fail("rogue_restart", format_args!("the restarted driver's read came back {outcome:?}")));
        }
        pass("rogue_restart");
        return Ok(());
    }

    let (identity, lines) = (granted(grant::IDENTITY), granted(grant::INTERRUPTS));
    let other = device.id ^ 8;
    let notification = mem::Object::new(sys::ObjectType::Notification, 0)?;
    let space = mem::alloc(16)?;
    let slot = silica_rt::ipc::free_slot().ok_or(Error::NoMemory)?;
    sys::retype_io_space(space, 16, slots::SPACE, slot)?;
    match sys::device_attach(identity, other, Cap(slot)) {
        Err(Error::BadArg) => pass("rogue_other_device"),
        r => return Err(fail("rogue_other_device", format_args!("attaching another device gave {r:?}"))),
    }
    match sys::irq_bind_msi(lines, device.lines.start, notification.cap(), identity, other) {
        Err(Error::BadArg) => {}
        r => return Err(fail("rogue_other_interrupt", format_args!("an interrupt for another device gave {r:?}"))),
    }
    match sys::irq_bind_msi(lines, device.lines.end, notification.cap(), identity, device.id) {
        Err(Error::BadArg) => pass("rogue_other_interrupt"),
        r => return Err(fail("rogue_other_interrupt", format_args!("a line outside its own gave {r:?}"))),
    }
    let page = mem::Memory::new(12)?;
    match sys::frame_address(identity, page.frame()) {
        Err(Error::Unsupported) => pass("rogue_physical_address"),
        r => return Err(fail("rogue_physical_address", format_args!("asking for a physical address gave {r:?}"))),
    }
    let copy = silica_rt::ipc::free_slot().ok_or(Error::NoMemory)?;
    sys::cap_derive(slots::SPACE, copy, page.frame(), Rights::READ, 0)?;
    match sys::map(Cap(slot), Cap(copy), device.dma_top as usize, Rights::READ) {
        Err(Error::BadArg) => pass("rogue_address_above_the_top"),
        r => return Err(fail("rogue_address_above_the_top", format_args!("mapping above the top gave {r:?}"))),
    }

    let mut disk = bring_up(&device, &dma)?;
    let own = disk.own();
    if disk.aim(T_IN, own)? != Outcome::Status(0) {
        return Err(fail("rogue_setup", format_args!("an honest read failed")));
    }
    let outcome = disk.aim(T_IN, 0x10_0000)?;
    println!("virtio-rogue: told the device to write at 0x100000: {outcome:?}");
    pause(50_000_000);
    let first = dma.refused();
    let mut disk = bring_up(&device, &dma)?;
    let outcome = disk.aim(T_OUT, 0x20_0000)?;
    println!("virtio-rogue: told the device to read at 0x200000: {outcome:?}");
    pause(50_000_000);
    let second = dma.refused();
    if first == 0 || second <= first {
        return Err(fail(
            "rogue_faults_reported",
            format_args!("refused accesses counted: {first} after the first, {second} after the second"),
        ));
    }
    let mut disk = bring_up(&device, &dma)?;
    let read_only = dma.memory(12, false)?;
    read_only.shared().write64(0, 0x5EA1_ED00_5EA1_ED00);
    let outcome = disk.aim(T_IN, read_only.device_address())?;
    println!("virtio-rogue: told the device to write its read-only page at {:#x}: {outcome:?}", read_only.device_address());
    pause(50_000_000);
    if read_only.shared().read64(0) != 0x5EA1_ED00_5EA1_ED00 {
        return Err(fail("rogue_write_read_only", format_args!("the device wrote memory mapped for reading only ({outcome:?})")));
    }
    pass("rogue_write_read_only");
    let mut disk = bring_up(&device, &dma)?;
    let lent = dma.memory(12, true)?;
    let shared = dma.share(lent.frame(), 12, true)?;
    let address = shared.address;
    if disk.aim(T_IN, address)? != Outcome::Status(0) {
        return Err(fail("rogue_write_withdrawn", format_args!("the device could not write memory it was lent")));
    }
    dma.unshare(shared);
    lent.shared().write64(0, 0x5EA1_ED00_5EA1_ED00);
    let outcome = disk.aim(T_IN, address)?;
    println!("virtio-rogue: told the device to write at {address:#x}, which it was lent before: {outcome:?}");
    pause(50_000_000);
    if lent.shared().read64(0) != 0x5EA1_ED00_5EA1_ED00 {
        return Err(fail("rogue_write_withdrawn", format_args!("the device wrote memory that was withdrawn ({outcome:?})")));
    }
    pass("rogue_write_withdrawn");
    let mut disk = bring_up(&device, &dma)?;
    let own = disk.own();
    if disk.aim(T_IN, own)? != Outcome::Status(0) || !disk.honest() {
        return Err(fail("rogue_recovers", format_args!("the device does not work after a reset")));
    }
    pass("rogue_recovers");

    let faults = mem::Object::new(sys::ObjectType::Notification, 0)?;
    dma.watch_faults(&device, faults.cap())?;
    let before = dma.refused();
    let mut disk = bring_up(&device, &dma)?;
    for i in 0..40u64 {
        if disk.aim(T_IN, 0x40_0000 + i * 0x1000)? == Outcome::Refused {
            disk = bring_up(&device, &dma)?;
        }
        pause(5_000_000);
    }
    let told = sys::recv(faults.cap(), sys::Wait::Poll).is_ok();
    let flood = dma.refused().saturating_sub(before);
    let mut disk = bring_up(&device, &dma)?;
    let outcome = disk.aim(T_IN, 0x3F_0000)?;
    println!("virtio-rogue: after the flood, told the device to write at 0x3f0000: {outcome:?}");
    pause(50_000_000);
    let told_after = sys::recv(faults.cap(), sys::Wait::Poll).is_ok();
    let after = dma.refused().saturating_sub(before + flood);
    println!(
        "virtio-rogue: the flood: its attacher told {told}, {flood} reported; the refusal after it: told {told_after}, {after} reported"
    );
    if !told || !(1..=4).contains(&flood) || !told_after || after == 0 {
        return Err(fail(
            "rogue_faults_reported",
            format_args!("the flood: told {told}, {flood} reported; the refusal after it: told {told_after}, {after} reported"),
        ));
    }
    pass("rogue_faults_reported");

    let (line, entry) = device.msix_entry(0)?;
    let forge = |address: u64, data: u32| {
        entry.write32(12, 1);
        entry.write32(0, address as u32);
        entry.write32(4, (address >> 32) as u32);
        entry.write32(8, data);
        entry.write32(12, 0);
    };
    let mut disk = bring_up(&device, &dma)?;
    let own = disk.own();
    let (address, data) = (entry.read32(0) as u64 | (entry.read32(4) as u64) << 32, entry.read32(8));
    let intels = address >> 20 == 0xFEE && address >> 4 & 1 != 0;
    if !intels && data == 9 {
        return Err(fail("rogue_interrupt_other_entry", format_args!("interrupt 9 is this device's own; another must be tried")));
    }
    forge(0xFEE0_0000, 0x30 + line);
    let outcome = disk.aim(T_IN, own)?;
    println!("virtio-rogue: made the device send an old-format interrupt to its own vector: {outcome:?}");
    pause(50_000_000);
    if emulated() {
        let mut disk = bring_up(&device, &dma)?;
        let _ = dma.refused();
        if intels {
            forge(0xFEE0_0000 | 9 << 5 | 1 << 4, 0)
        } else if cfg!(target_arch = "riscv64") {
            let last = sys::IRQ_LINES as u32 - 1;
            forge(address + (u64::from(last - data) << 12), last)
        } else {
            forge(address, 9)
        }
        let outcome = disk.aim(T_IN, own)?;
        println!("virtio-rogue: made the device raise interrupt 9: {outcome:?}");
        pause(50_000_000);
    } else {
        println!("virtio-rogue: interrupt 9 is tried under QEMU's emulated processor only (its KVM path asserts)");
    }
    let mut disk = bring_up(&device, &dma)?;
    if disk.aim(T_IN, own)? != Outcome::Status(0) {
        return Err(fail("rogue_interrupt_recovers", format_args!("the device's interrupt does not work once bound again")));
    }

    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let copy = silica_rt::ipc::free_slot().ok_or(DeviceError::Missing("a free slot"))?;
    let log = sys::cap_derive(slots::SPACE, copy, slots::LOG, rw, 0)
        .ok()
        .and_then(|()| mem::peer(Cap(copy), silica_rt::log::BITS, rw).ok())
        .ok_or_else(|| fail("rogue_log_ring", format_args!("the driver has no log ring to break")))?;
    let _ = sys::signal(slots::LOG_WAKE);
    let clock = silica_rt::clock();
    let until = clock.now() + 1_000_000_000;
    while log.read32(32) != log.read32(0) && clock.now() < until {
        sys::yield_now();
    }
    log.write32(0, log.read32(32).wrapping_add(1_000_000));
    let _ = sys::signal(slots::LOG_WAKE);
    pause(100_000_000);
    println!("virtio-rogue: the log ring was broken on purpose (this line is skipped with it)");

    println!("virtio-rogue: writing configuration space; a fault is expected");
    device.config().registers().write16(4, 0);
    Err(fail("rogue_config_space", format_args!("the driver wrote its device's configuration space")))
}

#[cfg(feature = "harness")]
fn fault_when_ended() -> Result<(), DeviceError> {
    let signals = silica_driver::irq::Signals::new()?;
    println!("virtio-rogue: waiting to be asked to end");
    while signals.wait(None).is_none_or(|bits| bits & silica_rt::END == 0) {}
    println!("virtio-rogue: asked to end; reading pages a peer took back, a new one each time");
    let frame = mem::Object::new(sys::ObjectType::Frame, 12)?;
    loop {
        let slot = silica_rt::ipc::free_slot().ok_or(DeviceError::Missing("a free slot"))?;
        sys::cap_derive(slots::SPACE, slot, frame.cap(), Rights::READ, 0)?;
        let copy = silica_rt::ipc::Handle::new(Cap(slot));
        let page = mem::peer(copy.cap(), 12, Rights::READ)?;
        drop(copy);
        let _ = page.read32(0);
    }
}
