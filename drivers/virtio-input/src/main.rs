//! The virtio input device driver (virtio 1.2, section 5.8).
//!
//! Provides `silica.input.Device` v3 for virtio keyboards, relative pointers
//! (mice), absolute tablets/touchscreens, and composite HID devices. Linux
//! evdev codes are translated once here into `silica_input::Event` 8-byte
//! tagged records so nothing above the driver knows Linux's event numbers.
//! Key repeats (`value >= 2`) and unknown event types are dropped.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use silica_driver::dma::{Dma, DmaMemory};
use silica_driver::irq::{Interrupt, Signals};
use silica_driver::virtio::{Buffer, F_RING_EVENT_IDX, Queue, Transport};
use silica_driver::{Device, DeviceError, grant, granted};
use silica_idl_rt::CapList;
use silica_input::{Event, RING_RECORDS};
use silica_protocols::input::device::{self, ConnectReply, DescribeReply, Error, Kind};
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::mmio::Mmio;
use silica_rt::ring::Producer;
use silica_rt::sys::{self, ObjectType, Rights};
use silica_rt::{ProcessInfo, mem, println, slots};
use virtio_input::evdev::{
    self, ABS_X, ABS_Y, AxisRange, CFG_ABS_INFO, CFG_EV_BITS, CFG_ID_NAME, Capabilities, EV_ABS, EV_KEY, EV_REL, REL_X, REL_Y, Translator,
};
use virtio_input::keys;

silica_rt::main!(main);

/// The notification bit of the event queue's interrupt.
const INTERRUPT: u64 = 2;
/// The notification bit of the configuration interrupt, on an entry of its own.
const CONFIG: u64 = 4;
/// Event buffers kept with the device.
const BUFFERS: u16 = 64;
/// Event records kept while no client is connected: what is typed before the
/// console has attached (at boot, typed by a test or a person who did not
/// wait for the prompt) is given to it when it does.
const EARLY: usize = 64;

struct Probed {
    kind: Kind,
    name: [u8; 64],
    name_len: usize,
    abs_x: AxisRange,
    abs_y: AxisRange,
}

impl Probed {
    fn default_keyboard() -> Self {
        Self { kind: Kind::Keyboard, name: [0; 64], name_len: 0, abs_x: AxisRange::DEFAULT, abs_y: AxisRange::DEFAULT }
    }
}

fn query_ev_bits(config: &Mmio, subsel: u8, out: &mut [u8; 128]) -> usize {
    if config.len() < 8 {
        return 0;
    }
    config.write8(0, CFG_EV_BITS);
    config.write8(1, subsel);
    let max = config.len().saturating_sub(8).min(out.len());
    let size = (config.read8(2) as usize).min(max);
    for (i, b) in out.iter_mut().enumerate().take(size) {
        *b = config.read8(8 + i);
    }
    size
}

fn query_abs_range(config: &Mmio, axis: u8) -> AxisRange {
    if config.len() < 16 {
        return AxisRange::DEFAULT;
    }
    config.write8(0, CFG_ABS_INFO);
    config.write8(1, axis);
    if config.read8(2) < 8 {
        return AxisRange::DEFAULT;
    }
    let min = i32::from_le_bytes([config.read8(8), config.read8(9), config.read8(10), config.read8(11)]);
    let max = i32::from_le_bytes([config.read8(12), config.read8(13), config.read8(14), config.read8(15)]);
    AxisRange::new(min, max)
}

fn probe_config(config: Mmio) -> Probed {
    let mut probed = Probed::default_keyboard();
    if config.len() < 8 {
        return probed;
    }
    // Device name (`VIRTIO_INPUT_CFG_ID_NAME`).
    config.write8(0, CFG_ID_NAME);
    config.write8(1, 0);
    let max_name = config.len().saturating_sub(8).min(probed.name.len());
    let mut name_len = (config.read8(2) as usize).min(max_name);
    for (i, b) in probed.name.iter_mut().enumerate().take(name_len) {
        *b = config.read8(8 + i);
    }
    while name_len > 0 && probed.name[name_len - 1] == 0 {
        name_len -= 1;
    }
    probed.name_len = name_len;

    // Supported event bitmaps (`VIRTIO_INPUT_CFG_EV_BITS`).
    let mut bitmap = [0u8; 128];
    let mut caps = Capabilities::default();

    let key_size = query_ev_bits(&config, EV_KEY as u8, &mut bitmap);
    let key_bits = &bitmap[..key_size];
    for code in 0..(key_size * 8).min(256) {
        if evdev::bitmap_has(key_bits, code as u16) && keys::usage(code as u16).is_some() {
            caps.has_keys = true;
            break;
        }
    }
    for code in keys::EV_BTN_LEFT..=keys::EV_BTN_EXTRA {
        if evdev::bitmap_has(key_bits, code) {
            caps.has_buttons = true;
            break;
        }
    }

    let rel_size = query_ev_bits(&config, EV_REL as u8, &mut bitmap);
    let rel_bits = &bitmap[..rel_size];
    caps.has_rel_xy = evdev::bitmap_has(rel_bits, REL_X) || evdev::bitmap_has(rel_bits, REL_Y);
    caps.has_any_rel = rel_bits.iter().any(|&b| b != 0);

    let abs_size = query_ev_bits(&config, EV_ABS as u8, &mut bitmap);
    let abs_bits = &bitmap[..abs_size];
    caps.has_abs_xy = evdev::bitmap_has(abs_bits, ABS_X) || evdev::bitmap_has(abs_bits, ABS_Y);

    if caps.has_abs_xy {
        probed.abs_x = query_abs_range(&config, ABS_X as u8);
        probed.abs_y = query_abs_range(&config, ABS_Y as u8);
    }
    probed.kind = evdev::classify(caps);
    probed
}

const fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Keyboard => "keyboard",
        Kind::Pointer => "pointer",
        Kind::Tablet => "tablet",
        Kind::Composite => "composite",
        Kind::Gamepad => "gamepad",
        Kind::Touchscreen => "touchscreen",
        Kind::Unknown(_) => "input",
    }
}

struct InputDevice {
    queue: Queue,
    /// One 8-byte event per buffer, written by the device.
    events: DmaMemory,
    kind: Kind,
    name: [u8; 64],
    name_len: usize,
    translator: Translator,
    /// The client's ring and what to signal, once connected.
    client: Option<(Handle, Producer<8>, Handle)>,
    /// Where the client's ring is mapped: let go of with the client.
    mapped: Option<mem::Lent>,
    /// Events that came before any client, oldest first.
    early: [[u8; 8]; EARLY],
    early_len: usize,
    _interrupt: Interrupt,
    _config: Option<Interrupt>,
    transport: Transport,
    /// The configuration interrupt shares the queue's.
    config_shared: bool,
}

impl device::Server<Handle> for InputDevice {
    fn describe<'a>(&'a mut self) -> DescribeReply<'a> {
        DescribeReply { kind: self.kind, name: self.name_str() }
    }

    fn connect(&mut self, ring: Handle, events: Handle) -> Result<ConnectReply, Error> {
        // One client: another may take over only once it has gone.
        self.forget_gone_client();
        if self.client.is_some() {
            return Err(Error::InUse);
        }
        match sys::inspect_slot(slots::SPACE, ring.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.bits == 12 && s.rights.has(Rights(3)) => {}
            _ => return Err(Error::BadMemory),
        }
        // Where lent memory goes: memory the client takes back reads as zeros.
        let mapped = mem::Lent::map(ring.cap(), 12, Rights(3)).map_err(|_| Error::BadMemory)?;
        let mut producer = Producer::new(mapped.region(), RING_RECORDS).ok_or(Error::BadMemory)?;
        // What arrived before anyone listened goes first, in order.
        let mut added = false;
        for record in &self.early[..self.early_len] {
            added |= producer.push(record).is_ok();
        }
        self.early_len = 0;
        if added && producer.wake_needed() {
            let _ = sys::signal(events.cap());
        }
        self.client = Some((ring, producer, events));
        self.mapped = Some(mapped);
        Ok(ConnectReply {})
    }
}

impl InputDevice {
    fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).ok().filter(|s| !s.is_empty()).unwrap_or(kind_label(self.kind))
    }

    /// Forget a client that has ended (or taken its ring back): its ring's
    /// capability went with it, and what arrives until the next one connects
    /// (a console or compositor restarting) waits in `early` instead of going
    /// into memory nobody reads.
    fn forget_gone_client(&mut self) {
        if let Some((ring, _, _)) = &self.client
            && !matches!(sys::inspect_slot(slots::SPACE, ring.cap().0), Ok(Some(_)))
        {
            self.client = None;
            self.mapped = None;
        }
    }

    fn offer(&mut self, slot: u16) {
        let b = Buffer { address: self.events.device_address() + slot as u64 * 8, len: 8, device_writes: true };
        let _ = self.queue.add(&[b], slot as u64);
    }
}

impl Events for InputDevice {
    fn call(
        &mut self,
        _badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        device::dispatch(self, request, caps, reply, reply_caps)
    }

    fn signals(&mut self, bits: u64) {
        // A device that gave up asks to be reset: nothing it says now is
        // believed, and with no request timeout here nothing else would see it.
        let shared = self.config_shared && bits & INTERRUPT != 0;
        if (bits & CONFIG != 0 || shared) && self.transport.needs_reset() {
            println!("ERROR: virtio-input: the device asks to be reset; giving up on it");
            self.transport.fail();
            silica_rt::exit(2);
        }
        let mut added = false;
        self.forget_gone_client();
        loop {
            let (slot, written) = match self.queue.pop() {
                Ok(Some(done)) => done,
                Ok(None) => break,
                Err(e) => {
                    println!("ERROR: virtio-input: {e:?}; giving up on the device");
                    silica_rt::exit(2);
                }
            };
            let Ok(slot) = u16::try_from(slot) else { continue };
            if slot >= BUFFERS {
                continue;
            }
            let e = self.events.shared();
            let base = slot as usize * 8;
            let (ev_type, code, value) = (e.read16(base), e.read16(base + 2), e.read32(base + 4));
            self.offer(slot);
            if written < 8 {
                continue;
            }
            let client = &mut self.client;
            let early = &mut self.early;
            let early_len = &mut self.early_len;
            self.translator.feed(ev_type, code, value, |ev: Event| {
                let record = ev.encode();
                // A client that does not keep up loses the newest events, and so
                // do events arriving before there is one, past the first EARLY.
                if let Some((_, ring, _)) = client {
                    added |= ring.push(&record).is_ok();
                } else if *early_len < EARLY {
                    early[*early_len] = record;
                    *early_len += 1;
                }
            });
        }
        self.queue.notify();
        if added
            && let Some((_, ring, events)) = &self.client
            && ring.wake_needed()
        {
            let _ = sys::signal(events.cap());
        }
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: virtio-input: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let dma = Dma::new(&device)?;
    let transport = Transport::new(&device)?;
    transport.negotiate(&dma, F_RING_EVENT_IDX, 0)?;
    let signals = Signals::new()?;
    let interrupt = Interrupt::bind_to(&device, 0, signals.sender(INTERRUPT)?)?;
    let mut queue = transport.queue(&dma, 0, BUFFERS, 1, Some(0))?;
    let config_vector = Transport::config_vector(&device, 1);
    let config_irq = if config_vector != 0 { Some(Interrupt::bind_to(&device, config_vector, signals.sender(CONFIG)?)?) } else { None };
    transport.config_interrupt(config_vector)?;
    // Enable kernel watched interrupts only when the event queue owns a
    // dedicated (non-shared) MSI-X vector; shared/legacy vectors keep normal
    // interrupt delivery so config-change interrupts are never suppressed.
    if config_vector != 0 {
        let _ = queue.watch(&interrupt);
    }
    let probed = transport.device_config().map_or_else(Probed::default_keyboard, probe_config);
    let events = dma.memory(12, true)?;
    let mut input = InputDevice {
        queue,
        events,
        kind: probed.kind,
        name: probed.name,
        name_len: probed.name_len,
        translator: Translator::new(probed.abs_x, probed.abs_y),
        client: None,
        mapped: None,
        early: [[0; 8]; EARLY],
        early_len: 0,
        _interrupt: interrupt,
        _config: config_irq,
        transport,
        config_shared: config_vector == 0,
    };
    for slot in 0..BUFFERS.min(input.queue.size()) {
        input.offer(slot);
    }
    input.transport.start();
    input.queue.notify();
    println!("virtio-input: {} ({})", input.name_str(), kind_label(input.kind));
    serve_events(granted(grant::SERVICE), signals.listen(), &mut input)
}
