//! A hostile driver for a virtio block or network device: the test of what
//! a driver cannot do (`spec/SPEC.md` section 1: every promise is tested by trying
//! to break it). The device manager starts it in place of the real driver
//! (`driver=1af4:1042=virtio-rogue` or `driver=1af4:1041=virtio-rogue` on
//! the kernel command line), so it holds exactly what a driver holds, and it
//! uses that against the system:
//!
//! - it claims another device's identity and another device's interrupt;
//! - it makes its device send interrupt messages it was never given: one in
//!   the old format, naming a processor and vector, and one naming another
//!   device's remapping entry;
//! - it tells its device to write to, and to read from, memory the driver
//!   never mapped for it, and to write to memory mapped for reading only;
//! - it asks where its memory physically is;
//! - it writes nonsense into its log ring, which the log service reads;
//! - it writes its device's configuration space.
//!
//! A disk is made to write and read with read and write requests; a network
//! device (on QEMU's user-mode network) with a receive buffer the gateway's
//! answer to an ARP request lands in, and a frame sent from the address.
//!
//! Each attempt must fail the way the design says, and the device must be
//! usable again afterwards. The last one is a fault: the device manager
//! takes the driver down and starts it again, and the second run checks that
//! a restarted driver finds a working device. Prints `TEST <name> PASS` per
//! check; any `ERROR:` line is a boundary that did not hold.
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
/// The modern virtio network device's PCI device ID, and its MAC feature.
const NET_DEVICE: u16 = 0x1041;
const F_MAC: u64 = 1 << 5;
/// How long the device gets to answer, or to be seen not answering.
const WAIT_NS: u64 = 300_000_000;

/// A device made to write or read where the driver says.
trait Weapon {
    /// Write into (`T_IN`) or read from (`T_OUT`) device address `data`.
    fn aim(&mut self, kind: u32, data: u64) -> Result<Outcome, DeviceError>;
    /// The driver's own memory the device writes on an honest `aim`, and
    /// whether what it wrote is what the device should have written.
    fn own(&self) -> u64;
    fn honest(&self) -> bool;
}

struct Disk {
    transport: Transport,
    queue: Queue,
    interrupt: Interrupt,
    /// Header at 0, status at 16, a sector of data at 4096.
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

/// What became of a request.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The device completed it with this status byte.
    Status(u8),
    /// The device gave up (it wants a reset) or never answered.
    Refused,
}

impl Weapon for Disk {
    /// One request for sector 1 (a read) or 2 (a write) whose data the
    /// device finds at `data`.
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

    /// Sector 1 is the disk's partition table header.
    fn honest(&self) -> bool {
        self.request.shared().read64(4096) == u64::from_le_bytes(*b"EFI PART")
    }
}

/// A network device on QEMU's user-mode network.
struct Nic {
    transport: Transport,
    rx: Queue,
    tx: Queue,
    interrupt: Interrupt,
    /// Headers at 0 (12 bytes received, zeros sent at 64), a frame to send
    /// at 4096, a frame received at 8192.
    memory: DmaMemory,
    mac: [u8; 6],
}

impl Weapon for Nic {
    /// Write: offer a receive buffer at `data` and ask the gateway for its
    /// address, whose answer lands there. Read: send a frame from `data`.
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
            // ARP: who has 10.0.2.2? Tell 10.0.2.15.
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

    /// The gateway's answer: an ARP reply.
    fn honest(&self) -> bool {
        let m = self.memory.shared();
        m.read8(8192 + 12) == 0x08 && m.read8(8192 + 13) == 0x06 && m.read8(8192 + 21) == 2
    }
}

/// Whether the processor is QEMU's emulated one (TCG), from the hypervisor
/// leaf of CPUID. Arm's cannot be asked from here, and needs no asking: the
/// interrupt controller drops the message, which no emulator asserts on.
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

/// Let `ns` nanoseconds pass (a test's hostile driver may spin).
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
        // The second run, after the fault: the device works for a new driver.
        let mut disk = bring_up(&device, &dma)?;
        let own = disk.own();
        let outcome = disk.aim(T_IN, own)?;
        if outcome != Outcome::Status(0) || !disk.honest() {
            return Err(fail("rogue_restart", format_args!("the restarted driver's read came back {outcome:?}")));
        }
        pass("rogue_restart");
        return Ok(());
    }

    // Authority over one device is not authority over another.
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
    // Where its memory is, is not the driver's to know; and no device
    // address lies above what the IOMMU translates.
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

    // The device as a weapon: it is told to write to memory the driver
    // never mapped for it. Device address 1 MiB is ordinary memory to the
    // machine, and nothing to this device. What the device says about such
    // a request is not evidence (an emulated one reports success for a
    // write that went nowhere); the kernel's line naming the refused
    // access is, and the harness requires it.
    let mut disk = bring_up(&device, &dma)?;
    let own = disk.own();
    if disk.aim(T_IN, own)? != Outcome::Status(0) {
        return Err(fail("rogue_setup", format_args!("an honest read failed")));
    }
    let outcome = disk.aim(T_IN, 0x10_0000)?;
    println!("virtio-rogue: told the device to write at 0x100000: {outcome:?}");
    // Time for the kernel to report the refusal, and the report taken
    // (the count read) before the next one: a device is reported once and
    // then held quiet until whoever attached it has looked.
    pause(50_000_000);
    let first = dma.refused();
    // To read from it: a disk write whose data is someone else's memory.
    // (Sector 2: nothing in this test reads it afterwards, and the disk is
    // a snapshot.)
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
    // To write to memory it may only read. This one the driver sees for
    // itself: the memory is its own.
    let mut disk = bring_up(&device, &dma)?;
    let read_only = dma.memory(12, false)?;
    read_only.shared().write64(0, 0x5EA1_ED00_5EA1_ED00);
    // Unchanged bytes alone would prove nothing (a request that failed for
    // any other reason leaves them so): the address is said, and the
    // harness requires the kernel's line refusing the device that write.
    let outcome = disk.aim(T_IN, read_only.device_address())?;
    println!("virtio-rogue: told the device to write its read-only page at {:#x}: {outcome:?}", read_only.device_address());
    pause(50_000_000);
    if read_only.shared().read64(0) != 0x5EA1_ED00_5EA1_ED00 {
        return Err(fail("rogue_write_read_only", format_args!("the device wrote memory mapped for reading only ({outcome:?})")));
    }
    pass("rogue_write_read_only");
    // After all that, a reset makes the device usable again.
    let mut disk = bring_up(&device, &dma)?;
    let own = disk.own();
    if disk.aim(T_IN, own)? != Outcome::Status(0) || !disk.honest() {
        return Err(fail("rogue_recovers", format_args!("the device does not work after a reset")));
    }
    pass("rogue_recovers");

    // A flood of refused accesses: forty with nobody looking, then, the
    // report taken, one more. The kernel once stopped reporting for good
    // after 32 refusals since boot, then held every device's reports off
    // for a second once ten lines were written in one. Now a refusal is
    // reported once (the kernel's line, a notification given with the
    // attach, the space's count) and its device held quiet until its
    // attacher has read the count: the flood is one report, and the
    // refusal after it is reported at once. The harness requires the
    // kernel's line for that last one, at 0x3f0000.
    let faults = mem::Object::new(sys::ObjectType::Notification, 0)?;
    dma.watch_faults(&device, faults.cap())?;
    let before = dma.refused();
    // One bring-up for the flood, again only when the device gives up
    // (each leaves its rings behind, and a network device's are large).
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
    // (A request's refusals already on their way when the first is
    // reported may still be counted: a few, never the forty.)
    if !told || !(1..=4).contains(&flood) || !told_after || after == 0 {
        return Err(fail(
            "rogue_faults_reported",
            format_args!("the flood: told {told}, {flood} reported; the refusal after it: told {told_after}, {after} reported"),
        ));
    }
    pass("rogue_faults_reported");

    // Interrupts: the driver holds the BAR with its device's MSI-X table, so
    // it can make the device send any message at all. First one that no unit
    // was told of, at the address amd64 processors take messages, naming a
    // processor (0) and the vector this driver's own line arrives at without
    // remapping (0x30 + line, the kernel's numbering there). The kernel leaves
    // such a message blocked; QEMU's model of Intel's IOMMU does not model
    // that block and delivers it (intel_iommu.c), so there this run says what
    // happened and real hardware is where it is judged (spec/SPEC.md section 7,
    // M8). On Arm that address is memory like any other, and nothing there is
    // the device's.
    //
    // Then one naming interrupt 9, which is another device's or nobody's. How
    // a message names it is the machine's, and this device's own message shows
    // which that is. To Intel's IOMMU the address names an entry of one table
    // for all (9 is an I/O APIC line, the ACPI SCI, which the device manager
    // binds), and the unit must refuse it as coming from the wrong device. To
    // AMD's, and to Arm's interrupt controller, the data names an entry of the
    // sender's own table, which must not have it.
    // What the device sends cannot be seen from here but by its absence; who
    // refuses it says so (the kernel's line, or the emulator's trace), and the
    // harness requires that.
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
    // Under KVM, QEMU's virtio-pci turns an unmasked MSI-X entry into a
    // route of its own at once and asserts when the IOMMU refuses it
    // (hw/pci/msix.c, msix_fire_vector_notifier): the emulator dies, which
    // shows nothing about Silica. So this one is sent only where QEMU
    // emulates the processor (the harness's second run, under TCG), where
    // the message takes the device's ordinary path through the IOMMU.
    if emulated() {
        let mut disk = bring_up(&device, &dma)?;
        if intels {
            forge(0xFEE0_0000 | 9 << 5 | 1 << 4, 0)
        } else {
            forge(address, 9)
        }
        let outcome = disk.aim(T_IN, own)?;
        println!("virtio-rogue: made the device raise interrupt 9: {outcome:?}");
        pause(50_000_000);
    } else {
        println!("virtio-rogue: interrupt 9 is tried under QEMU's emulated processor only (its KVM path asserts)");
    }
    // Bound again, its own interrupt works.
    let mut disk = bring_up(&device, &dma)?;
    if disk.aim(T_IN, own)? != Outcome::Status(0) {
        return Err(fail("rogue_interrupt_recovers", format_args!("the device's interrupt does not work once bound again")));
    }

    // Its log ring, which the log service reads: a header announcing a
    // million records. The log service says so, skips what the ring held
    // and reads on from what is written next (a line lost to the skip,
    // then this run's and the next run's lines, which the harness needs).
    // (The runtime has the ring mapped through its capability; a copy of
    // it maps a second time.)
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let copy = silica_rt::ipc::free_slot().ok_or(DeviceError::Missing("a free slot"))?;
    let log = sys::cap_derive(slots::SPACE, copy, slots::LOG, rw, 0)
        .ok()
        .and_then(|()| mem::peer(Cap(copy), silica_rt::log::BITS, rw).ok())
        .ok_or_else(|| fail("rogue_log_ring", format_args!("the driver has no log ring to break")))?;
    // What it wrote before is read first: its PASS lines must not go with
    // the skip.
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

    // Configuration space is the device manager's: writing it is a fault,
    // which ends this run. The device manager starts the driver again.
    println!("virtio-rogue: writing configuration space; a fault is expected");
    device.config().registers().write16(4, 0);
    Err(fail("rogue_config_space", format_args!("the driver wrote its device's configuration space")))
}

/// `end_faults` (a test image's `devmgr.inject=virtio-rogue:end_faults@1`):
/// nothing until the device manager asks this driver to end, then a read of
/// a page a peer took back, a new one each time, for ever. The device
/// manager answers each such fault with a page of zeros, as it must for a
/// driver whose client went; what it may not do is let a driver that keeps
/// faulting hold it past its time for ending drivers (`END_NS`): it ends
/// this one where it stands, on time.
#[cfg(feature = "harness")]
fn fault_when_ended() -> Result<(), DeviceError> {
    let signals = silica_driver::irq::Signals::new()?;
    println!("virtio-rogue: waiting to be asked to end");
    while signals.wait(None).is_none_or(|bits| bits & silica_rt::END == 0) {}
    println!("virtio-rogue: asked to end; reading pages a peer took back, a new one each time");
    let frame = mem::Object::new(sys::ObjectType::Frame, 12)?;
    loop {
        // A copy of the frame mapped at a fresh address among lent memory,
        // then taken back (deleting the copy unmaps it): the read faults
        // there, as a read of a client's memory after the client went.
        let slot = silica_rt::ipc::free_slot().ok_or(DeviceError::Missing("a free slot"))?;
        sys::cap_derive(slots::SPACE, slot, frame.cap(), Rights::READ, 0)?;
        let copy = silica_rt::ipc::Handle::new(Cap(slot));
        let page = mem::peer(copy.cap(), 12, Rights::READ)?;
        drop(copy);
        let _ = page.read32(0);
    }
}
