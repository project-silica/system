//! xHCI 1.2 USB Host Controller + USB HID (keyboard, relative mouse, wheel,
//! tablet, multi-tier hub, hotplug) driver for Silica OS.
//!
//! Supports Intel Tiger Lake-LP (`8086:a0ed`, 64B contexts, scratchpad buffers,
//! USBLEGSUP BIOS handoff, MSI via `pci::MSI_SIGNAL`, USB 3.2 Warm Port Reset)
//! and QEMU (`qemu-xhci`, MSI-X, 32B/64B contexts). Publishes each USB HID
//! interface independently under `Class::Input` via pre-badged endpoint caps.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use silica_driver::dma::{self, Dma, DmaMemory};
#[cfg(feature = "harness")]
use silica_driver::inject::{self, Fault};
use silica_driver::irq::{Interrupt, Signals};
use silica_driver::pci::MSI_SIGNAL;
use silica_driver::{Device, DeviceError, grant, granted};
use silica_idl_rt::{Array, CapList, Header, ReplyBuf, Status, refusal, status_reply};
use silica_input::{Event, RING_RECORDS};
use silica_protocols::camera::device::{
    self as camera, CloseStreamReply, DelegateReply as CamDelegateReply, Error as CamError, InfoReply as CamInfoReply,
    InfoRequest as CamInfoRequest, ModesReply, ModesRequest, NextFrameReply, OpenStreamReply as CamOpenStreamReply,
    StartReply as CamStartReply, StopReply as CamStopReply,
};
use silica_protocols::device::manager;
use silica_protocols::input::device::{self as input, ConnectReply, DescribeReply, Error as InputError, Kind};
use silica_rt::ipc::{Channel, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{self, OwnedObject};
use silica_rt::mmio::Mmio;
use silica_rt::ring::Producer;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use uvc::{
    CameraCore, DELEGATED_BADGE_BIT as UVC_DELEGATED_BIT, MAX_CAMERA_RING_BITS, MIN_CAMERA_RING_BITS, PacketOutcome, UvcDescriptor,
    UvcProbeCommit, VS_COMMIT_CONTROL, VS_PROBE_CONTROL, delegated_badge as uvc_delegated_badge,
};
use xhci::hid::{BadgeRouter, HidDecoder, HidKind, HidMap, parse_report_descriptor};
use xhci::regs::*;
use xhci::trb::*;
use xhci::usb::*;

silica_rt::main!(main);

/// Signal bit for MSI-X vector 0 (bit 1 is `pci::MSI_SIGNAL`).
const XHCI_IRQ: u64 = 1 << 2;
/// Kernel `CapNotice` signal bit for revoked delegated camera grants or client video rings.
const SIG_CAMERA_GRANT_REVOKED: u64 = 1 << 3;
/// Badge bit distinguishing `silica.camera.Device` endpoints from HID `silica.input.Device` badges.
const BADGE_CAMERA_BIT: u64 = 1 << 62;

/// Isochronous IN DMA layout per UVC camera (64 KiB = `2^16` B):
/// - `0x0000..0x0400`: 64-TRB Isoch IN Transfer Ring (`64 * 16 = 1024 B`).
/// - `0x0400..0xC400`: 16 x 3072 B isochronous packet buffers (`49152 B`).
const ISOCH_DMA_BITS: u8 = 16;
const ISOCH_RING_TRBS: usize = 64;
const ISOCH_BUF_OFF: usize = 0x0400;
const ISOCH_BUF_SLOTS: usize = 16;
const ISOCH_SLOT_BYTES: usize = 3072;

const MAX_ACTIVE_DEVICES: usize = 16;
const MAX_CONSECUTIVE_EP_ERRORS: u8 = 8;

/// Per-device 8 KiB (`0x2000`) DMA layout:
/// - `0x0000..0x0800`: Output Device Context (32 * 64 B = 2048 B)
/// - `0x0800..0x0C00`: EP0 Transfer Ring (64 TRBs * 16 B = 1024 B)
/// - `0x0C00..0x0E00`: Hub Status Change Interrupt Ring (32 TRBs * 16 B = 512 B)
/// - `0x0E00..0x1000`: Hub Status Change Buffers (16 B stride)
/// - `0x1000..0x2000`: 4 HID Interrupt slots (`0x0400` each: 512 B ring + 512 B buffers)
const OFF_EP0_RING: usize = 0x0800;
const EP0_RING_TRBS: usize = 64;
const OFF_HUB_RING: usize = 0x0C00;
const OFF_HUB_BUF: usize = 0x0E00;
const OFF_HID_BASE: usize = 0x1000;
const HID_SLOT_STRIDE: usize = 0x0400;
const HID_BUF_REL_OFF: usize = 0x0200;
const INTR_RING_TRBS: usize = 32;
const HID_BUF_LEN: usize = 64;
const HID_BUF_SLOTS: usize = 8;

fn sleep_ns(ns: u64) {
    let target = silica_rt::clock().now().saturating_add(ns);
    let _ = silica_driver::settle(ns.saturating_add(5_000_000), "usb delay", || Ok(silica_rt::clock().now() >= target));
}

fn write64_lohi(mmio: &Mmio, off: usize, val: u64) {
    mmio.write32(off, val as u32);
    mmio.write32(off + 4, (val >> 32) as u32);
}

fn write_words(mem: &Mmio, off: usize, words: &[u32]) {
    for (i, &w) in words.iter().enumerate() {
        mem.write32(off + i * 4, w);
    }
}

fn write_trb(mem: &Mmio, ring_off: usize, idx: usize, trb: Trb) {
    let off = ring_off + idx * 16;
    let w = trb.to_words();
    write_words(mem, off, &w[..3]);
    dma::write_barrier();
    mem.write32(off + 12, w[3]);
}

fn read_trb(mem: &Mmio, ring_off: usize, idx: usize) -> Trb {
    let off = ring_off + idx * 16;
    let control = mem.read32(off + 12);
    dma::read_barrier();
    Trb::from_words([mem.read32(off), mem.read32(off + 4), mem.read32(off + 8), control])
}

fn zero_range(mem: &Mmio, off: usize, len: usize) {
    for p in (off..off + len).step_by(4) {
        mem.write32(p, 0);
    }
}

fn push_ring_trb(ring: &mut ProducerRing, mem: &Mmio, ring_off: usize, trb: Trb) -> Enqueued {
    let enq = ring.push(trb);
    if let Some((link_idx, link_trb)) = enq.wrap_link {
        write_trb(mem, ring_off, link_idx, link_trb);
    }
    write_trb(mem, ring_off, enq.index, enq.trb);
    enq
}

fn trb_index_in_ring(trb_ptr: u64, ring_base: u64, cap: usize) -> Option<usize> {
    let delta = trb_ptr.checked_sub(ring_base)?;
    if delta.is_multiple_of(16) && (delta / 16) < cap as u64 { Some((delta / 16) as usize) } else { None }
}

fn derive_ep_cap(from: Cap, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    let rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
    if sys::cap_derive(slots::SPACE, slot, from, rights, badge).is_ok() {
        Some(Handle::new(Cap(slot)))
    } else {
        release_slot(slot);
        None
    }
}

fn watch_camera_cap(watched: Cap, listen: Cap) -> Option<Handle> {
    let slot = free_slot()?;
    let notice = Handle::new(Cap(slot));
    if sys::cap_notice(watched, listen, notice.cap(), SIG_CAMERA_GRANT_REVOKED).is_err() {
        return None;
    }
    Some(notice)
}

fn zero_lent_ring(mapped: &mem::Lent, bytes: usize) {
    let region = mapped.region();
    let zeros = [0u8; 4096];
    let mut off = 0usize;
    while off < bytes {
        let chunk = (bytes - off).min(zeros.len());
        region.write_bytes(off, &zeros[..chunk]);
        off += chunk;
    }
}

const fn hid_kind_to_proto(k: HidKind) -> Kind {
    match k {
        HidKind::Keyboard => Kind::Keyboard,
        HidKind::Pointer => Kind::Pointer,
        HidKind::Tablet => Kind::Tablet,
        HidKind::Composite => Kind::Composite,
    }
}

struct SlotDma {
    mem: DmaMemory,
    in_use: bool,
}

/// Physical USB topology + xHCI Transaction Translator (TT) context for one device.
#[derive(Clone, Copy, Debug)]
struct DeviceTopology {
    root_port: u8,
    route_string: u32,
    /// `0` for root-port-attached devices; `1..=5` for devices behind hubs.
    hub_depth: u8,
    /// Physical upstream hub Slot ID (`0` if attached directly to a root port).
    parent_hub_slot: u8,
    /// Physical 1-based port on `parent_hub_slot` (`0` if attached directly to a root port).
    parent_hub_port: u8,
    /// Nearest upstream High-Speed hub Slot ID for LS/FS split transactions (`0` otherwise).
    tt_hub_slot: u8,
    /// Downstream port on `tt_hub_slot` (`0` otherwise).
    tt_port: u8,
    /// Whether `tt_hub_slot` has Multi-TT enabled (`false` otherwise).
    tt_mtt: bool,
}

impl DeviceTopology {
    const fn root(root_port: u8) -> Self {
        Self { root_port, route_string: 0, hub_depth: 0, parent_hub_slot: 0, parent_hub_port: 0, tt_hub_slot: 0, tt_port: 0, tt_mtt: false }
    }

    /// Compute the child topology for a device at `child_speed` attached to `port`
    /// (1-based) of `parent` (with `parent_slot`, `parent_speed`, `parent_mtt`).
    const fn behind_hub(
        parent: &Self,
        parent_slot: u8,
        parent_speed: UsbSpeed,
        parent_mtt: bool,
        port: u8,
        child_speed: UsbSpeed,
    ) -> Option<Self> {
        let child_depth = parent.hub_depth + 1;
        let Some(route_string) = extend_route_string(parent.route_string, child_depth, port) else {
            return None;
        };
        let (tt_hub_slot, tt_port, tt_mtt) = if child_speed.needs_split_tt() {
            if matches!(parent_speed, UsbSpeed::High) {
                (parent_slot, port, parent_mtt)
            } else {
                // Full-Speed hub behind a High-Speed hub inherits its parent's TT.
                (parent.tt_hub_slot, parent.tt_port, parent.tt_mtt)
            }
        } else {
            (0, 0, false)
        };
        Some(Self {
            root_port: parent.root_port,
            route_string,
            hub_depth: child_depth,
            parent_hub_slot: parent_slot,
            parent_hub_port: port,
            tt_hub_slot,
            tt_port,
            tt_mtt,
        })
    }
}

struct IntrEp {
    ep_addr: u8,
    dci: u8,
    req_len: u16,
    ring_off: usize,
    buf_off: usize,
    buf_stride: usize,
    ring: ProducerRing,
    trb_buf: [u8; INTR_RING_TRBS],
    errors: u8,
    stopped: bool,
    /// Deferred recovery requested from `handle_transfer_event`:
    /// `Some(true)` = STALL (also send `CLEAR_FEATURE(ENDPOINT_HALT)`),
    /// `Some(false)` = non-STALL bus error (babble / transaction error).
    needs_recovery: Option<bool>,
    needs_quiesce: bool,
}

impl IntrEp {
    fn new(ep_addr: u8, dci: u8, req_len: u16, ring_off: usize, buf_off: usize, buf_stride: usize, dev_base: u64) -> Self {
        Self {
            ep_addr,
            dci,
            req_len,
            ring_off,
            buf_off,
            buf_stride,
            ring: ProducerRing::new(dev_base + ring_off as u64, INTR_RING_TRBS),
            trb_buf: [0; INTR_RING_TRBS],
            errors: 0,
            stopped: false,
            needs_recovery: None,
            needs_quiesce: false,
        }
    }

    fn enqueue(&mut self, mem: &Mmio, dev_base: u64, buf_slot: usize) {
        let addr = dev_base + (self.buf_off + buf_slot * self.buf_stride) as u64;
        let enq = push_ring_trb(&mut self.ring, mem, self.ring_off, Trb::normal(addr, self.req_len as u32, true, true));
        self.trb_buf[enq.index] = buf_slot as u8;
    }

    fn prime(&mut self, mem: &Mmio, dev_base: u64, count: usize) {
        for b in 0..count {
            self.enqueue(mem, dev_base, b);
        }
    }
}

/// Active input client ring attachment.
/// Field declaration order ensures `prod` drops before `_mapped`, which drops before `ring_cap`.
struct ClientConn {
    prod: Producer<8>,
    _mapped: mem::Lent,
    ring_cap: Handle,
    events_cap: Handle,
}

/// Per-HID-interface publication and input ring state.
struct HidClient {
    badge: u64,
    hid_kind: HidKind,
    label: String,
    published_id: Option<u32>,
    ep_cap: Option<Handle>,
    conn: Option<ClientConn>,
    early: Vec<[u8; 8]>,
    events_added: bool,
}

impl HidClient {
    fn new(hid_kind: HidKind, dev_name: &[u8]) -> Self {
        let label = core::str::from_utf8(dev_name).ok().filter(|s| !s.is_empty()).unwrap_or(hid_kind.meta().1);
        Self {
            badge: 0,
            hid_kind,
            label: String::from(label),
            published_id: None,
            ep_cap: None,
            conn: None,
            early: Vec::new(),
            events_added: false,
        }
    }

    fn forget_gone(&mut self) {
        if let Some(conn) = &self.conn
            && !matches!(sys::inspect_slot(slots::SPACE, conn.ring_cap.cap().0), Ok(Some(_)))
        {
            self.conn = None;
        }
    }

    fn push(&mut self, ev: Event) {
        let rec = ev.encode();
        self.forget_gone();
        if let Some(conn) = &mut self.conn {
            self.events_added |= conn.prod.push(&rec).is_ok();
        } else if self.early.len() < 64 {
            self.early.push(rec);
        }
    }

    fn wake_if_needed(&mut self) {
        if core::mem::take(&mut self.events_added)
            && let Some(conn) = &self.conn
            && conn.prod.wake_needed()
        {
            let _ = sys::signal(conn.events_cap.cap());
        }
    }

    fn connect(&mut self, ring: Handle, events: Handle) -> Result<ConnectReply, InputError> {
        self.forget_gone();
        if self.conn.is_some() {
            return Err(InputError::InUse);
        }
        let valid_frame = matches!(
            sys::inspect_slot(slots::SPACE, ring.cap().0),
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.bits == 12 && s.rights.has(Rights(3))
        );
        if !valid_frame {
            return Err(InputError::BadMemory);
        }
        let mapped = mem::Lent::map(ring.cap(), 12, Rights(3)).map_err(|_| InputError::BadMemory)?;
        let mut prod = Producer::new(mapped.region(), RING_RECORDS).ok_or(InputError::BadMemory)?;
        let mut pushed_early = false;
        for rec in self.early.drain(..) {
            pushed_early |= prod.push(&rec).is_ok();
        }
        if pushed_early && prod.wake_needed() {
            let _ = sys::signal(events.cap());
        }
        self.conn = Some(ClientConn { prod, _mapped: mapped, ring_cap: ring, events_cap: events });
        Ok(ConnectReply {})
    }

    fn revoke_and_detach(&mut self, bus: &mut manager::Client<Channel, Handle>) {
        if let Some(id) = self.published_id.take() {
            let _ = bus.unpublish(id);
            println!("xhci: unpublished {} ({id:#x}, badge {})", self.hid_kind.meta().0, self.badge);
        }
        if let Some(cap) = self.ep_cap.take() {
            let _ = cap.revoke();
        }
        self.conn = None;
        self.events_added = false;
        self.early.clear();
    }
}

struct ActiveHid {
    ep: IntrEp,
    decoder: HidDecoder,
    client: HidClient,
}

struct HubState {
    ep: IntrEp,
    num_ports: u8,
    pwr_on_2_pwr_good_2ms: u8,
    mtt: bool,
}

struct CameraDelegationWatch {
    id: u32,
    watch: Handle,
    _notice: Option<Handle>,
}

impl CameraDelegationWatch {
    fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.watch.cap().0), Ok(Some(s)) if s.ty == ObjectType::Notification)
    }
}

struct CameraRingConn {
    ring_cap: Handle,
    _ring_notice: Option<Handle>,
    ready_cap: Handle,
    mapped: mem::Lent,
    ring_bytes: usize,
}

impl CameraRingConn {
    fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.ring_cap.cap().0), Ok(Some(s)) if s.ty == ObjectType::Frame)
    }
}

/// Active USB Video Class (UVC) camera state owned by one USB device slot.
struct ActiveCamera {
    cam_id: u16,
    core: CameraCore,
    published_id: Option<u32>,
    ep_cap: Option<Handle>,
    isoch_dma: DmaMemory,
    isoch_ring: ProducerRing,
    isoch_dci: Option<u8>,
    isoch_trb_buf: [u8; ISOCH_RING_TRBS],
    isoch_pkt_bytes: u32,
    isoch_bw_cost: u32,
    ring_conn: Option<CameraRingConn>,
    delegations: Vec<CameraDelegationWatch>,
    frame_scratch: Vec<u8>,
}

struct UsbDevice {
    slot_id: u8,
    topo: DeviceTopology,
    speed: UsbSpeed,
    dma_idx: usize,
    ep0_ring: ProducerRing,
    hids: [Option<ActiveHid>; MAX_HID_INTERFACES],
    hub: Option<HubState>,
    camera: Option<ActiveCamera>,
}

struct Xhci {
    regs: Mmio,
    caps: CapParams,
    dma: Dma,
    signals: Signals,
    _msix: Option<Interrupt>,
    dcbaa: DmaMemory,
    _keep: Vec<DmaMemory>,
    cmd_mem: DmaMemory,
    cmd_ring: ProducerRing,
    ev_mem: DmaMemory,
    ev_ring: EventRing,
    input_ctx: DmaMemory,
    ctrl_buf: DmaMemory,
    dma_pool: Vec<SlotDma>,
    devices: Vec<UsbDevice>,
    usb3_ports: [bool; 256],
    pending_ports: [bool; 256],
    pending_hubs: Vec<u8>,
    pending_ep_work: bool,
    shutdown_requested: bool,
    hid_endpoint: OwnedObject,
    bus: manager::Client<Channel, Handle>,
    router: BadgeRouter,
    bw: PeriodicBandwidthTracker,
    next_cam_id: u16,
}

impl Xhci {
    fn ring_doorbell(&self, slot_id: u8, dci: u8) {
        dma::write_barrier();
        self.regs.write32(self.caps.doorbell(slot_id), dci as u32);
    }

    fn ack_interrupt(&self) {
        let sts = self.regs.read32(self.caps.op(OP_USBSTS));
        if sts & (USBSTS_HSE | USBSTS_HCE) != 0 {
            println!("ERROR: xhci: fatal host controller error (USBSTS={sts:#x}); restarting");
            silica_rt::exit(2);
        }
        if sts & (USBSTS_EINT | USBSTS_PCD) != 0 {
            self.regs.write32(self.caps.op(OP_USBSTS), sts & (USBSTS_EINT | USBSTS_PCD));
        }
        self.regs.write32(self.caps.intr0(INTR_IMAN), IMAN_IP | IMAN_IE);
    }

    fn alloc_slot_dma(&mut self) -> Result<usize, DeviceError> {
        if let Some(i) = self.dma_pool.iter().position(|s| !s.in_use) {
            self.dma_pool[i].in_use = true;
            zero_range(&self.dma_pool[i].mem.shared(), 0, self.dma_pool[i].mem.len());
            return Ok(i);
        }
        if self.dma_pool.len() >= MAX_ACTIVE_DEVICES {
            return Err(DeviceError::Missing("xHCI device slot pool exhausted"));
        }
        let mem = self.dma.memory(13, true)?;
        self.dma_pool.push(SlotDma { mem, in_use: true });
        Ok(self.dma_pool.len() - 1)
    }

    fn prep_input_from_slot(&self, dma_idx: usize) -> (Mmio, usize) {
        let ctx_size = self.caps.ctx_size();
        let in_mem = self.input_ctx.shared();
        let out_mem = self.dma_pool[dma_idx].mem.shared();
        zero_range(&in_mem, 0, 33 * ctx_size);
        let slot_in = input_ctx_offset(ctx_size, 0);
        for i in 0..8 {
            in_mem.write32(slot_in + i * 4, out_mem.read32(i * 4));
        }
        (in_mem, slot_in)
    }

    fn wait_event<T>(&mut self, what: &'static str, mut check: impl FnMut(EventTrb) -> (bool, Option<T>)) -> Result<T, DeviceError> {
        let deadline = silica_rt::clock().now().saturating_add(silica_driver::io_limit(2_000_000_000));
        let mut done = None;
        loop {
            self.drain_events(|ev| {
                let (consumed, res) = check(ev);
                if res.is_some() {
                    done = res;
                }
                consumed
            });
            if let Some(val) = done {
                return Ok(val);
            }
            if silica_rt::clock().now() >= deadline {
                return Err(DeviceError::Timeout(what));
            }
            let wait_until = (silica_rt::clock().now() + 25_000_000).min(deadline);
            if let Some(bits) = self.signals.wait(Some(wait_until))
                && bits & silica_rt::END != 0
            {
                self.shutdown_requested = true;
            }
        }
    }

    fn run_command(&mut self, trb: Trb, what: &'static str) -> Result<(u8, u8), DeviceError> {
        #[cfg(feature = "harness")]
        if inject::due() == Some(Fault::Stuck) && inject::pending(Fault::Stuck) {
            let _ = push_ring_trb(&mut self.cmd_ring, &self.cmd_mem.shared(), 0, trb);
            return Err(DeviceError::Timeout(what));
        }
        let enq = push_ring_trb(&mut self.cmd_ring, &self.cmd_mem.shared(), 0, trb);
        self.ring_doorbell(0, 0);
        let (cc, slot_id) = self.wait_event(what, |ev| match ev {
            EventTrb::CommandCompletion { cmd_trb_ptr, completion_code, slot_id } if cmd_trb_ptr == enq.trb_addr => {
                (true, Some((completion_code, slot_id)))
            }
            _ => (false, None),
        })?;
        if cc == CC_SUCCESS { Ok((cc, slot_id)) } else { Err(DeviceError::Refused(what, cc as u64)) }
    }

    fn control_transfer(&mut self, dev_idx: usize, setup: [u8; 8], data_in: bool, data_len: u16) -> Result<usize, DeviceError> {
        let len = (data_len as usize).min(self.ctrl_buf.len());
        let slot_id = self.devices[dev_idx].slot_id;
        let dma_idx = self.devices[dev_idx].dma_idx;
        let ring_mem = self.dma_pool[dma_idx].mem.shared();

        let trt = if len == 0 {
            TRT_NO_DATA
        } else if data_in {
            TRT_IN_DATA
        } else {
            TRT_OUT_DATA
        };

        let _ = push_ring_trb(&mut self.devices[dev_idx].ep0_ring, &ring_mem, OFF_EP0_RING, Trb::setup(setup, trt));
        if len > 0 {
            let _ = push_ring_trb(
                &mut self.devices[dev_idx].ep0_ring,
                &ring_mem,
                OFF_EP0_RING,
                Trb::data_stage(self.ctrl_buf.device_address(), len as u32, data_in),
            );
        }
        let status_dir_in = len == 0 || !data_in;
        let status_enq = push_ring_trb(&mut self.devices[dev_idx].ep0_ring, &ring_mem, OFF_EP0_RING, Trb::status_stage(status_dir_in));
        self.ring_doorbell(slot_id, 1);

        let mut data_residual = 0u32;
        let cc = self.wait_event("USB control transfer", |ev| {
            if let EventTrb::Transfer { trb_ptr, residual, completion_code, dci: 1, slot_id: s } = ev
                && s == slot_id
            {
                if trb_ptr == status_enq.trb_addr || (completion_code != CC_SHORT_PACKET && completion_code != CC_SUCCESS) {
                    return (true, Some(completion_code));
                }
                data_residual = residual;
                return (true, None);
            }
            (false, None)
        })?;

        if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
            dma::read_barrier();
            return Ok(len.saturating_sub(data_residual as usize));
        }

        // Recover EP0 from any Halted completion (STALL, USB Transaction Error, or Babble)
        // via Reset Endpoint -> Set TR Dequeue Pointer with the ring's exact current DCS bit.
        if matches!(cc, CC_STALL | CC_USB_TRANSACTION_ERROR | CC_BABBLE) && self.run_command(Trb::reset_ep(slot_id, 1), "Reset EP0").is_ok()
        {
            let ep0 = self.devices[dev_idx].ep0_ring;
            let set_dq = Trb::set_tr_dequeue(ep0.enqueue_addr(), ep0.cycle, slot_id, 1);
            let _ = self.run_command(set_dq, "Set EP0 Dequeue");
        }
        Err(DeviceError::Refused("USB control transfer", cc as u64))
    }

    fn control_read(&mut self, dev_idx: usize, setup: [u8; 8], out: &mut [u8]) -> Result<usize, DeviceError> {
        let take = self.control_transfer(dev_idx, setup, true, out.len() as u16)?.min(out.len());
        self.ctrl_buf.shared().read_bytes(0, &mut out[..take]);
        Ok(take)
    }

    fn control_write(&mut self, dev_idx: usize, setup: [u8; 8], data: &[u8]) -> Result<usize, DeviceError> {
        let len = data.len().min(self.ctrl_buf.len());
        self.ctrl_buf.shared().write_bytes(0, &data[..len]);
        dma::write_barrier();
        self.control_transfer(dev_idx, setup, false, len as u16)
    }

    fn control_no_data(&mut self, dev_idx: usize, setup: [u8; 8]) -> Result<(), DeviceError> {
        self.control_transfer(dev_idx, setup, false, 0).map(|_| ())
    }

    fn drain_events(&mut self, mut intercept: impl FnMut(EventTrb) -> bool) {
        self.ack_interrupt();
        let ev_mem = self.ev_mem.shared();
        for _ in 0..256 {
            let trb = read_trb(&ev_mem, 0, self.ev_ring.dequeue_index());
            let Some(ev) = self.ev_ring.try_pop(trb) else {
                break;
            };
            if intercept(ev) {
                continue;
            }
            match ev {
                EventTrb::PortStatusChange { port_id, .. } => {
                    if let Some(slot) = self.pending_ports.get_mut(port_id as usize) {
                        *slot = true;
                    }
                }
                EventTrb::Transfer { trb_ptr, residual, completion_code, dci, slot_id } => {
                    self.handle_transfer_event(slot_id, dci, trb_ptr, residual, completion_code);
                }
                EventTrb::CommandCompletion { .. } | EventTrb::Other { .. } => {}
            }
        }
        // Always write ERDP with EHB=1 to clear Event Handler Busy even on spurious IRQs.
        write64_lohi(&self.regs, self.caps.intr0(INTR_ERDP), self.ev_ring.erdp_value());
    }

    fn handle_transfer_event(&mut self, slot_id: u8, dci: u8, trb_ptr: u64, residual: u32, cc: u8) {
        #[cfg(feature = "harness")]
        if inject::due() == Some(Fault::Garbage) && inject::pending(Fault::Garbage) {
            return;
        }
        let Some(dev_idx) = self.devices.iter().position(|d| d.slot_id == slot_id) else {
            return;
        };
        let dma_idx = self.devices[dev_idx].dma_idx;

        // 1. Hub Status Change Interrupt Endpoint.
        if let Some(hub) = &mut self.devices[dev_idx].hub
            && hub.ep.dci == dci
        {
            if hub.ep.stopped {
                return;
            }
            if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                hub.ep.errors = 0;
                if !self.pending_hubs.contains(&slot_id) {
                    self.pending_hubs.push(slot_id);
                }
                if let Some(ti) = trb_index_in_ring(trb_ptr, hub.ep.ring.base_addr, INTR_RING_TRBS) {
                    let bs = hub.ep.trb_buf[ti] as usize;
                    let mem = self.dma_pool[dma_idx].mem.shared();
                    let dev_base = self.dma_pool[dma_idx].mem.device_address();
                    hub.ep.enqueue(&mem, dev_base, bs);
                    self.ring_doorbell(slot_id, dci);
                }
            } else if cc == CC_STOPPED || cc == CC_STOPPED_LEN_INVALID {
                hub.ep.stopped = true;
            } else {
                hub.ep.errors = hub.ep.errors.saturating_add(1);
                if hub.ep.errors >= MAX_CONSECUTIVE_EP_ERRORS {
                    hub.ep.stopped = true;
                } else if matches!(cc, CC_STALL | CC_USB_TRANSACTION_ERROR | CC_BABBLE) {
                    hub.ep.needs_recovery = Some(cc == CC_STALL);
                    self.pending_ep_work = true;
                }
            }
            return;
        }

        // 1b. UVC Camera Isochronous IN Endpoint.
        if let Some(cam) = &mut self.devices[dev_idx].camera
            && cam.isoch_dci == Some(dci)
        {
            if let Some(ti) = trb_index_in_ring(trb_ptr, cam.isoch_ring.base_addr, ISOCH_RING_TRBS) {
                let bs = cam.isoch_trb_buf[ti] as usize;
                let pkt_len = cam.isoch_pkt_bytes as usize;
                let n = if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                    pkt_len.saturating_sub(residual as usize).min(ISOCH_SLOT_BYTES)
                } else {
                    0
                };
                if n > 0
                    && bs < ISOCH_BUF_SLOTS
                    && let Some(stream) = cam.core.stream.as_mut()
                    && stream.running
                {
                    let isoch_mem = cam.isoch_dma.shared();
                    let mut pkt = [0u8; ISOCH_SLOT_BYTES];
                    dma::read_barrier();
                    isoch_mem.read_bytes(ISOCH_BUF_OFF + bs * ISOCH_SLOT_BYTES, &mut pkt[..n]);
                    let slot_bytes = stream.slot_bytes as usize;
                    if cam.frame_scratch.len() < slot_bytes {
                        cam.frame_scratch.resize(slot_bytes, 0);
                    }
                    if let PacketOutcome::FrameReady { bytes, seq } =
                        stream.reassembler.push_packet(&pkt[..n], &mut cam.frame_scratch[..slot_bytes])
                    {
                        let now_ns = silica_rt::clock().now();
                        if let Some((slot_idx, _meta)) = cam.core.publish_frame(bytes, seq, now_ns)
                            && let Some(conn) = &cam.ring_conn
                        {
                            let dst_off = (slot_idx as usize).saturating_mul(slot_bytes);
                            let copy_len = (bytes as usize).min(slot_bytes);
                            if dst_off.checked_add(copy_len).is_some_and(|e| e <= conn.ring_bytes) {
                                conn.mapped.region().write_bytes(dst_off, &cam.frame_scratch[..copy_len]);
                                let _ = sys::signal(conn.ready_cap.cap());
                            }
                        }
                    }
                }
                // Re-arm Isoch IN TRB cleanly while stream is still running.
                if cam.core.stream.as_ref().is_some_and(|s| s.running) && bs < ISOCH_BUF_SLOTS {
                    let isoch_mem = cam.isoch_dma.shared();
                    let buf_addr = cam.isoch_dma.device_address() + (ISOCH_BUF_OFF + bs * ISOCH_SLOT_BYTES) as u64;
                    let trb = Trb::isoch(buf_addr, cam.isoch_pkt_bytes, 0, 0, true, true, None);
                    let enq = push_ring_trb(&mut cam.isoch_ring, &isoch_mem, 0, trb);
                    cam.isoch_trb_buf[enq.index] = bs as u8;
                    self.ring_doorbell(slot_id, dci);
                }
            }
            return;
        }

        // 2. HID Interrupt IN Endpoint.
        let Some(hid_pos) = self.devices[dev_idx].hids.iter().position(|h| h.as_ref().is_some_and(|x| x.ep.dci == dci)) else {
            return;
        };
        let Some(hid) = &mut self.devices[dev_idx].hids[hid_pos] else {
            return;
        };
        if hid.ep.stopped {
            return;
        }
        let Some(ti) = trb_index_in_ring(trb_ptr, hid.ep.ring.base_addr, INTR_RING_TRBS) else {
            return;
        };
        let bs = hid.ep.trb_buf[ti] as usize;

        if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
            hid.ep.errors = 0;
            let n = (hid.ep.req_len as usize).saturating_sub(residual as usize).min(HID_BUF_LEN);
            let mem = self.dma_pool[dma_idx].mem.shared();
            let dev_base = self.dma_pool[dma_idx].mem.device_address();
            let mut report = [0u8; HID_BUF_LEN];
            if n > 0 && bs < HID_BUF_SLOTS {
                dma::read_barrier();
                mem.read_bytes(hid.ep.buf_off + bs * HID_BUF_LEN, &mut report[..n]);
            }
            hid.ep.enqueue(&mem, dev_base, bs);
            dma::write_barrier();
            self.regs.write32(self.caps.doorbell(slot_id), dci as u32);
            if n > 0 {
                let client = &mut hid.client;
                hid.decoder.decode_report(&report[..n], |ev| client.push(ev));
            }
        } else if cc == CC_STOPPED || cc == CC_STOPPED_LEN_INVALID {
            hid.ep.stopped = true;
        } else {
            hid.ep.errors = hid.ep.errors.saturating_add(1);
            if hid.ep.errors >= MAX_CONSECUTIVE_EP_ERRORS {
                hid.ep.stopped = true;
                hid.ep.needs_quiesce = true;
                self.pending_ep_work = true;
            } else if matches!(cc, CC_STALL | CC_USB_TRANSACTION_ERROR | CC_BABBLE) {
                hid.ep.needs_recovery = Some(cc == CC_STALL);
                self.pending_ep_work = true;
            }
        }
    }

    fn recover_interrupt_endpoint(&mut self, dev_idx: usize, is_hub: bool, hid_pos: usize, stalled: bool) -> Result<(), DeviceError> {
        let slot_id = self.devices[dev_idx].slot_id;
        let dma_idx = self.devices[dev_idx].dma_idx;
        let (ep_addr, dci, ring_off, prime_count) = if is_hub {
            let Some(hub) = &self.devices[dev_idx].hub else {
                return Ok(());
            };
            (hub.ep.ep_addr, hub.ep.dci, hub.ep.ring_off, 2)
        } else {
            let Some(hid) = &self.devices[dev_idx].hids[hid_pos] else {
                return Ok(());
            };
            (hid.ep.ep_addr, hid.ep.dci, hid.ep.ring_off, 4)
        };

        // Step 1: Transition the halted endpoint from Halted -> Stopped on the xHC.
        self.run_command(Trb::reset_ep(slot_id, dci), "Reset Interrupt EP")?;

        // Step 2: On a USB STALL, also clear the device-side HALT feature & reset DATA0 toggle.
        if stalled {
            let _ = self.control_no_data(dev_idx, setup_clear_ep_halt(ep_addr));
        }

        // Step 3: Reset the transfer ring and program Set TR Dequeue Pointer with exact DCS.
        let mem = self.dma_pool[dma_idx].mem.shared();
        let dev_base = self.dma_pool[dma_idx].mem.device_address();
        zero_range(&mem, ring_off, INTR_RING_TRBS * 16);
        let set_dq = if is_hub {
            let Some(hub) = &mut self.devices[dev_idx].hub else {
                return Ok(());
            };
            hub.ep.ring.reset();
            Trb::set_tr_dequeue(hub.ep.ring.enqueue_addr(), hub.ep.ring.cycle, slot_id, dci)
        } else {
            let Some(hid) = &mut self.devices[dev_idx].hids[hid_pos] else {
                return Ok(());
            };
            hid.ep.ring.reset();
            Trb::set_tr_dequeue(hid.ep.ring.enqueue_addr(), hid.ep.ring.cycle, slot_id, dci)
        };
        self.run_command(set_dq, "Set Interrupt EP Dequeue")?;

        // Step 4: Re-prime transfer buffers and ring the endpoint doorbell.
        if is_hub {
            if let Some(hub) = &mut self.devices[dev_idx].hub {
                hub.ep.prime(&mem, dev_base, prime_count);
                self.ring_doorbell(slot_id, dci);
            }
        } else if let Some(hid) = &mut self.devices[dev_idx].hids[hid_pos] {
            hid.ep.prime(&mem, dev_base, prime_count);
            self.ring_doorbell(slot_id, dci);
        }
        Ok(())
    }

    fn process_pending_ep_work(&mut self) {
        if !core::mem::take(&mut self.pending_ep_work) {
            return;
        }
        let slot_ids: Vec<u8> = self.devices.iter().map(|d| d.slot_id).collect();
        for slot_id in slot_ids {
            let Some(dev_idx) = self.devices.iter().position(|d| d.slot_id == slot_id) else {
                continue;
            };
            if let Some(stalled) = self.devices[dev_idx].hub.as_mut().and_then(|h| h.ep.needs_recovery.take())
                && self.recover_interrupt_endpoint(dev_idx, true, 0, stalled).is_err()
                && let Some(hub) = &mut self.devices[dev_idx].hub
            {
                hub.ep.stopped = true;
            }
            for hid_pos in 0..MAX_HID_INTERFACES {
                let Some(dev_idx) = self.devices.iter().position(|d| d.slot_id == slot_id) else {
                    break;
                };
                let (recover, quiesce) = match &mut self.devices[dev_idx].hids[hid_pos] {
                    Some(hid) => (hid.ep.needs_recovery.take(), core::mem::take(&mut hid.ep.needs_quiesce)),
                    None => (None, false),
                };
                if quiesce {
                    self.quiesce_hid(dev_idx, hid_pos);
                } else if let Some(stalled) = recover
                    && self.recover_interrupt_endpoint(dev_idx, false, hid_pos, stalled).is_err()
                {
                    self.quiesce_hid(dev_idx, hid_pos);
                }
            }
        }
    }

    fn publish_hid(&mut self, dev_idx: usize, hid_pos: usize) {
        let slot_id = self.devices[dev_idx].slot_id;
        let Some(hid) = &mut self.devices[dev_idx].hids[hid_pos] else {
            return;
        };
        let Some(badge) = self.router.register(slot_id, hid_pos as u8, hid.client.hid_kind) else {
            return;
        };
        hid.client.badge = badge;
        let bus = &mut self.bus;
        let res = derive_ep_cap(self.hid_endpoint.cap(), badge).and_then(|root_cap| {
            let pub_cap = derive_ep_cap(root_cap.cap(), 0)?;
            let drv = hid.client.hid_kind.meta().0;
            match bus.publish(manager::Class::Input, drv, pub_cap) {
                Ok(reply) => {
                    println!(
                        "xhci: published {drv} {:?} '{}' as {:#x} (badge {badge})",
                        hid_kind_to_proto(hid.client.hid_kind),
                        hid.client.label,
                        reply.id
                    );
                    Some((reply.id, root_cap))
                }
                Err(e) => {
                    let _ = root_cap.revoke();
                    println!("xhci: publish {drv} failed: {e:?}");
                    None
                }
            }
        });
        if let Some((id, cap)) = res {
            hid.client.published_id = Some(id);
            hid.client.ep_cap = Some(cap);
        } else {
            self.router.unregister_badge(badge);
        }
    }

    fn quiesce_hid(&mut self, dev_idx: usize, hid_pos: usize) {
        let Some(hid) = &mut self.devices[dev_idx].hids[hid_pos] else {
            return;
        };
        hid.ep.stopped = true;
        let client = &mut hid.client;
        hid.decoder.release_all(|ev| client.push(ev));
        client.wake_if_needed();
        if client.badge != 0 {
            self.router.unregister_badge(client.badge);
        }
        client.revoke_and_detach(&mut self.bus);
    }

    fn wake_clients_if_needed(&mut self) {
        for dev in &mut self.devices {
            for hid in dev.hids.iter_mut().flatten() {
                hid.client.wake_if_needed();
            }
        }
    }

    fn is_usb3_port(&self, root_port: u8, portsc: u32) -> bool {
        self.usb3_ports[root_port as usize] || UsbSpeed::from_portsc(portsc).is_some_and(UsbSpeed::is_superspeed)
    }

    fn run_port_reset(&self, off: usize, warm: bool) -> bool {
        let sc = self.regs.read32(off);
        // Clear any stale reset-change bits before asserting reset so we never
        // mistake a pre-existing PRC/WRC for completion of this reset.
        if sc & (PORTSC_PRC | PORTSC_WRC) != 0 {
            self.regs.write32(off, portsc_clear_changes(sc, PORTSC_PRC | PORTSC_WRC));
        }
        let sc = self.regs.read32(off);
        let cmd = if warm { portsc_start_warm_reset(sc) } else { portsc_start_reset(sc) };
        self.regs.write32(off, cmd);

        let regs = self.regs;
        let label = if warm { "xHCI warm port reset" } else { "xHCI port reset" };
        let ok = silica_driver::settle(500_000_000, label, || {
            let v = regs.read32(off);
            let done = (v & PORTSC_PR == 0) && ((v & (PORTSC_PRC | PORTSC_WRC) != 0) || (v & PORTSC_PED != 0) || (v & PORTSC_CCS == 0));
            Ok(done)
        });
        let after = self.regs.read32(off);
        if after & PORTSC_CHANGE_BITS != 0 {
            self.regs.write32(off, portsc_clear_changes(after, after & PORTSC_CHANGE_BITS));
        }
        if ok.is_ok() && (after & PORTSC_CCS != 0) && (after & PORTSC_PED != 0) {
            sleep_ns(12_000_000);
            true
        } else {
            false
        }
    }

    fn read_clear_portsc(&self, port_idx: usize) -> u32 {
        let off = self.caps.portsc(port_idx);
        let sc = self.regs.read32(off);
        if sc & PORTSC_CHANGE_BITS != 0 {
            self.regs.write32(off, portsc_clear_changes(sc, sc & PORTSC_CHANGE_BITS));
        }
        sc
    }

    fn scan_root_ports(&mut self) {
        let max_ports = self.caps.max_ports as usize;
        // Ensure Port Power (PP) is enabled on all root ports before probing.
        let mut powered_any = false;
        for port_idx in 0..max_ports {
            let off = self.caps.portsc(port_idx);
            let sc = self.regs.read32(off);
            if sc & PORTSC_PP == 0 {
                self.regs.write32(off, portsc_power_on(sc));
                powered_any = true;
            }
        }
        if powered_any {
            sleep_ns(20_000_000);
        }

        for port_idx in 0..max_ports {
            let pid = (port_idx + 1) as u8;
            let sc = self.read_clear_portsc(port_idx);
            if !matches!(classify_root_port(sc, self.is_usb3_port(pid, sc)), PortAction::Ignore) {
                self.probe_root_port(pid);
            }
        }
    }

    fn process_pending_work(&mut self) {
        self.process_pending_ep_work();

        for port_id in 1..=(self.caps.max_ports as usize).min(255) {
            if !core::mem::take(&mut self.pending_ports[port_id]) {
                continue;
            }
            let pid = port_id as u8;
            let sc = self.read_clear_portsc(port_id - 1);
            let is_usb3 = self.is_usb3_port(pid, sc);
            let disconnected = (sc & PORTSC_CCS) == 0;
            let warm_reset_needed = portsc_needs_warm_reset(sc, is_usb3);
            let swapped = (sc & PORTSC_CSC != 0) && (sc & PORTSC_PED == 0);

            if disconnected || warm_reset_needed || swapped {
                while let Some(i) = self.devices.iter().position(|d| d.topo.root_port == pid) {
                    self.teardown_device_at(i);
                }
                if !disconnected || warm_reset_needed {
                    self.probe_root_port(pid);
                }
            } else if !self.devices.iter().any(|d| d.topo.root_port == pid && d.topo.parent_hub_slot == 0) {
                self.probe_root_port(pid);
            }
        }

        while let Some(hub_slot) = self.pending_hubs.pop() {
            self.poll_hub_ports(hub_slot);
        }
        self.process_pending_ep_work();
    }

    fn probe_root_port(&mut self, root_port: u8) {
        let off = self.caps.portsc((root_port as usize).saturating_sub(1));
        let sc = self.regs.read32(off);
        let is_usb3 = self.is_usb3_port(root_port, sc);
        match classify_root_port(sc, is_usb3) {
            PortAction::Ignore => return,
            PortAction::WarmReset if !self.run_port_reset(off, true) => return,
            PortAction::Reset if !self.run_port_reset(off, false) => {
                let after = self.regs.read32(off);
                let try_wpr = is_usb3 && (portsc_needs_warm_reset(after, true) || ((after & PORTSC_CCS != 0) && (after & PORTSC_PED == 0)));
                if !(try_wpr && self.run_port_reset(off, true)) {
                    return;
                }
            }
            _ => {}
        }
        let final_sc = self.regs.read32(off);
        if (final_sc & PORTSC_CCS != 0)
            && (final_sc & PORTSC_PED != 0)
            && let Some(speed) = UsbSpeed::from_portsc(final_sc)
            && let Err(e) = self.enumerate_device(DeviceTopology::root(root_port), speed)
        {
            println!("xhci: root port {root_port} ({speed:?}) enumeration failed: {e:?}");
        }
    }

    fn enumerate_device(&mut self, topo: DeviceTopology, speed: UsbSpeed) -> Result<(), DeviceError> {
        if self.devices.len() >= MAX_ACTIVE_DEVICES {
            return Err(DeviceError::Missing("max USB devices reached"));
        }
        let (_, slot_id) = self.run_command(Trb::cmd(TRB_ENABLE_SLOT, 0, 0, 0, 0), "Enable Slot")?;
        if slot_id == 0 || (slot_id as usize) > (self.caps.max_slots as usize).min(32) {
            return Err(DeviceError::Protocol("invalid Slot ID"));
        }
        let dma_idx = match self.alloc_slot_dma() {
            Ok(i) => i,
            Err(e) => {
                let _ = self.run_command(Trb::cmd(TRB_DISABLE_SLOT, 0, slot_id, 0, 0), "Disable Slot");
                return Err(e);
            }
        };
        let dev_base = self.dma_pool[dma_idx].mem.device_address();
        write64_lohi(&self.dcbaa.shared(), (slot_id as usize) * 8, dev_base);
        dma::write_barrier();

        let dev_idx = self.devices.len();
        self.devices.push(UsbDevice {
            slot_id,
            topo,
            speed,
            dma_idx,
            ep0_ring: ProducerRing::new(dev_base + OFF_EP0_RING as u64, EP0_RING_TRBS),
            hids: [const { None }; MAX_HID_INTERFACES],
            hub: None,
            camera: None,
        });

        let res = self.configure_device(dev_idx);
        let kept = res.is_ok()
            && (self.devices[dev_idx].hids.iter().any(Option::is_some)
                || self.devices[dev_idx].hub.is_some()
                || self.devices[dev_idx].camera.is_some());
        if !kept {
            self.teardown_device_at(dev_idx);
            return res;
        }

        // Power on downstream ports of newly enumerated hubs and wait bPwrOn2PwrGood * 2 ms.
        if let Some((num_ports, pwr_good_2ms)) = self.devices[dev_idx].hub.as_ref().map(|h| (h.num_ports, h.pwr_on_2_pwr_good_2ms))
            && topo.hub_depth < MAX_HUB_DEPTH
        {
            for p in 1..=num_ports {
                let _ = self.control_no_data(dev_idx, setup_hub_port_feature(p, HUB_FEAT_PORT_POWER, true));
            }
            let settle_ns = ((pwr_good_2ms as u64) * 2_000_000).max(20_000_000);
            sleep_ns(settle_ns);
            self.poll_hub_ports(slot_id);
        }
        Ok(())
    }

    fn configure_device(&mut self, dev_idx: usize) -> Result<(), DeviceError> {
        let ctx_size = self.caps.ctx_size();
        let slot_id = self.devices[dev_idx].slot_id;
        let topo = self.devices[dev_idx].topo;
        let speed = self.devices[dev_idx].speed;
        let ep0_addr = self.devices[dev_idx].ep0_ring.base_addr;

        let in_mem = self.input_ctx.shared();
        zero_range(&in_mem, 0, 33 * ctx_size);
        in_mem.write32(4, (1 << 0) | (1 << 1));
        let slot_ctx = encode_slot_ctx(topo.route_string, speed, topo.root_port, topo.tt_hub_slot, topo.tt_port, topo.tt_mtt);
        write_words(&in_mem, input_ctx_offset(ctx_size, 0), &slot_ctx);

        let init_mps = speed.default_ep0_mps();
        let ep0_off = input_ctx_offset(ctx_size, 1);
        let ep0_ctx = encode_ep_ctx(EP_TYPE_CONTROL, init_mps, 0, 0, ep0_addr, true, 0);
        write_words(&in_mem, ep0_off, &ep0_ctx);
        dma::write_barrier();

        self.run_command(Trb::cmd(TRB_ADDRESS_DEVICE, self.input_ctx.device_address() & !0xF, slot_id, 0, 0), "Address Device")?;
        sleep_ns(3_000_000);

        // SuperSpeed (USB 3.x) uses 512 B EP0 MPS immediately; LS/FS/HS probe 8 B first.
        let mut dev_raw = [0u8; 18];
        if !speed.is_superspeed() {
            let n8 = self.control_read(dev_idx, setup_get_descriptor(DESC_DEVICE, 0, 0, 8), &mut dev_raw[..8])?;
            if let Some(mps) = DeviceDescriptor::parse_ep0_mps(&dev_raw[..n8])
                && mps != init_mps
            {
                zero_range(&in_mem, 0, 33 * ctx_size);
                in_mem.write32(4, 1 << 1);
                let ep0 = self.devices[dev_idx].ep0_ring;
                let updated = encode_ep_ctx(EP_TYPE_CONTROL, mps, 0, 0, ep0.enqueue_addr(), ep0.cycle, 0);
                write_words(&in_mem, ep0_off, &updated);
                dma::write_barrier();
                self.run_command(Trb::cmd(TRB_EVALUATE_CTX, self.input_ctx.device_address() & !0xF, slot_id, 0, 0), "Evaluate EP0")?;
            }
        }

        let n18 = self.control_read(dev_idx, setup_get_descriptor(DESC_DEVICE, 0, 0, 18), &mut dev_raw)?;
        let dev_desc = DeviceDescriptor::parse(&dev_raw[..n18]).ok_or(DeviceError::Protocol("bad Device Descriptor"))?;

        let mut cfg_hdr = [0u8; 9];
        let n9 = self.control_read(dev_idx, setup_get_descriptor(DESC_CONFIG, 0, 0, 9), &mut cfg_hdr)?;
        let (_, total_len) = ConfigSummary::parse_header(&cfg_hdr[..n9]).ok_or(DeviceError::Protocol("bad Config Header"))?;
        let mut cfg_buf = alloc::vec![0u8; (total_len as usize).min(self.ctrl_buf.len())];
        let ncfg = self.control_read(dev_idx, setup_get_descriptor(DESC_CONFIG, 0, 0, cfg_buf.len() as u16), &mut cfg_buf)?;
        let cfg = ConfigSummary::parse(&cfg_buf[..ncfg]).ok_or(DeviceError::Protocol("unparseable USB Config"))?;

        let is_hub = (dev_desc.dev_class == CLASS_HUB || cfg.is_hub) && topo.hub_depth < MAX_HUB_DEPTH;
        let uvc_desc = if cfg.has_video { UvcDescriptor::parse(&cfg_buf[..ncfg]) } else { None };
        if cfg.hid_count == 0 && !is_hub && uvc_desc.is_none() {
            return Ok(());
        }

        self.control_no_data(dev_idx, setup_set_configuration(cfg.config_value))?;

        let mut name_buf = [0u8; 64];
        let mut name_len = 0usize;
        let mut sraw = [0u8; 128];
        if dev_desc.i_product != 0
            && let Ok(ns) = self.control_read(dev_idx, setup_get_descriptor(DESC_STRING, dev_desc.i_product, 0x0409, 128), &mut sraw)
        {
            name_len = decode_string_descriptor(&sraw[..ns], &mut name_buf);
        }

        if cfg.hid_count > 0 {
            self.setup_hid_interfaces(dev_idx, &cfg, &name_buf[..name_len])?;
            let label = core::str::from_utf8(&name_buf[..name_len]).ok().filter(|s| !s.is_empty()).unwrap_or("USB HID");
            let nh = self.devices[dev_idx].hids.iter().filter(|h| h.is_some()).count();
            println!(
                "xhci: port {} route {:#x} slot {slot_id} ({:04x}:{:04x}) '{label}' ({nh} HID)",
                topo.root_port, topo.route_string, dev_desc.vendor_id, dev_desc.product_id
            );
        }
        if let Some(uvc) = uvc_desc {
            self.setup_uvc_camera(dev_idx, &dev_desc, &name_buf[..name_len], uvc)?;
        } else if is_hub && cfg.hid_count == 0 {
            self.setup_hub_device(dev_idx, &dev_desc, &cfg)?;
        }
        Ok(())
    }

    fn setup_uvc_camera(
        &mut self,
        dev_idx: usize,
        dev_desc: &DeviceDescriptor,
        product_name: &[u8],
        uvc: UvcDescriptor,
    ) -> Result<(), DeviceError> {
        let isoch_dma = self.dma.memory(ISOCH_DMA_BITS, true)?;
        zero_range(&isoch_dma.shared(), 0, isoch_dma.len());
        let isoch_ring = ProducerRing::new(isoch_dma.device_address(), ISOCH_RING_TRBS);
        let label = core::str::from_utf8(product_name).ok().filter(|s| !s.is_empty()).unwrap_or("USB Camera");
        let cam_id = self.next_cam_id;
        self.next_cam_id = self.next_cam_id.wrapping_add(1).max(1);
        let root_badge = BADGE_CAMERA_BIT | u64::from(cam_id);
        let modes_len = uvc.modes.len();
        let vs_iface = uvc.vs_iface;
        let core = CameraCore::new(String::from(label), dev_desc.vendor_id, dev_desc.product_id, uvc);

        // Select idle alt 0 on VideoStreaming interface until a client calls `start`.
        let _ = self.control_no_data(dev_idx, setup_set_interface(vs_iface, 0));

        let mut published_id = None;
        let mut ep_cap = None;
        if let Some(root_cap) = derive_ep_cap(self.hid_endpoint.cap(), root_badge)
            && let Some(pub_cap) = derive_ep_cap(root_cap.cap(), 0)
        {
            match self.bus.publish(manager::Class::Camera, "uvc", pub_cap) {
                Ok(rep) => {
                    println!("xhci: published uvc camera '{label}' ({modes_len} modes) as {:#x}", rep.id);
                    published_id = Some(rep.id);
                    ep_cap = Some(root_cap);
                }
                Err(e) => println!("xhci: publish uvc camera failed: {e:?}"),
            }
        }

        self.devices[dev_idx].camera = Some(ActiveCamera {
            cam_id,
            core,
            published_id,
            ep_cap,
            isoch_dma,
            isoch_ring,
            isoch_dci: None,
            isoch_trb_buf: [0; ISOCH_RING_TRBS],
            isoch_pkt_bytes: 0,
            isoch_bw_cost: 0,
            ring_conn: None,
            delegations: Vec::new(),
            frame_scratch: Vec::new(),
        });
        Ok(())
    }

    fn start_camera_isoch(&mut self, dev_idx: usize) -> Result<(), CamError> {
        let slot_id = self.devices[dev_idx].slot_id;
        let speed = self.devices[dev_idx].speed;
        let dma_idx = self.devices[dev_idx].dma_idx;
        let (vs_iface, mode) =
            match self.devices[dev_idx].camera.as_ref().and_then(|c| c.core.stream.as_ref().map(|s| (c.core.desc.vs_iface, s.mode))) {
                Some(v) => v,
                None => return Err(CamError::NotOpen),
            };

        // 1. UVC 1.1 Probe (SET_CUR + GET_CUR) & Commit (SET_CUR) negotiation.
        let mut probe = UvcProbeCommit::for_mode(&mode);
        let probe_bytes = probe.encode();
        let _ = self.control_write(dev_idx, UvcProbeCommit::setup_packet(vs_iface, VS_PROBE_CONTROL, false), &probe_bytes);
        let mut resp = [0u8; UvcProbeCommit::LEN_UVC_1_1];
        if let Ok(got) = self.control_read(dev_idx, UvcProbeCommit::setup_packet(vs_iface, VS_PROBE_CONTROL, true), &mut resp)
            && let Some(parsed) = UvcProbeCommit::parse(&resp[..got])
        {
            probe = parsed;
        }
        let commit_bytes = probe.encode();
        let _ = self.control_write(dev_idx, UvcProbeCommit::setup_packet(vs_iface, VS_COMMIT_CONTROL, false), &commit_bytes);

        // 2. Choose lowest-bandwidth alt setting satisfying negotiated payload size.
        let req_payload = probe.max_payload_transfer_size.clamp(64, ISOCH_SLOT_BYTES as u32);
        let alt = self.devices[dev_idx]
            .camera
            .as_ref()
            .and_then(|c| c.core.desc.select_alt_for_bandwidth(req_payload))
            .ok_or(CamError::Hardware)?;
        let dci = endpoint_dci(alt.ep_addr).filter(|&d| d > 1).ok_or(CamError::Hardware)?;
        let iv = xhci_isoch_interval(speed, alt.interval);

        // 3. Reserve periodic USB microframe bandwidth before committing HW alt setting.
        let bw_cost = self.bw.try_reserve(speed, alt.bytes_per_interval, iv).ok_or(CamError::Busy)?;

        // 4. Issue USB SET_INTERFACE(vs_iface, alt.alt_setting).
        if self.control_no_data(dev_idx, setup_set_interface(vs_iface, alt.alt_setting)).is_err() {
            self.bw.release(bw_cost);
            return Err(CamError::Hardware);
        }

        // 5. Configure Isochronous IN Endpoint Context (`CErr = 0`) on xHC.
        let ctx_size = self.caps.ctx_size();
        let (in_mem, slot_in) = self.prep_input_from_slot(dma_idx);
        let ring_base = {
            let Some(cam) = self.devices[dev_idx].camera.as_mut() else {
                self.bw.release(bw_cost);
                return Err(CamError::Hardware);
            };
            zero_range(&cam.isoch_dma.shared(), 0, ISOCH_RING_TRBS * 16);
            cam.isoch_ring.reset();
            cam.isoch_ring.base_addr
        };
        let ep_ctx = encode_ep_ctx(
            EP_TYPE_ISOCH_IN,
            alt.max_packet_size.clamp(1, 1024),
            alt.max_burst,
            iv,
            ring_base,
            true,
            alt.bytes_per_interval.min(u32::from(u16::MAX)) as u16,
        );
        write_words(&in_mem, input_ctx_offset(ctx_size, dci), &ep_ctx);
        let cur_entries = (in_mem.read32(slot_in) >> 27) & 0x1F;
        let max_dci = cur_entries.max(u32::from(dci));
        in_mem.write32(slot_in, (in_mem.read32(slot_in) & !(0x1F << 27)) | (max_dci << 27));
        if self.configure_ep(slot_id, &in_mem, (1 << 0) | (1u32 << dci), "Configure UVC Isoch EP").is_err() {
            let _ = self.control_no_data(dev_idx, setup_set_interface(vs_iface, 0));
            self.bw.release(bw_cost);
            return Err(CamError::Hardware);
        }

        // 6. Arm 16 Isochronous IN TRBs and ring the endpoint doorbell.
        let pkt_bytes = alt.bytes_per_interval.clamp(64, ISOCH_SLOT_BYTES as u32);
        if let Some(cam) = self.devices[dev_idx].camera.as_mut() {
            cam.isoch_dci = Some(dci);
            cam.isoch_pkt_bytes = pkt_bytes;
            cam.isoch_bw_cost = bw_cost;
            let isoch_mem = cam.isoch_dma.shared();
            let base = cam.isoch_dma.device_address();
            for bs in 0..ISOCH_BUF_SLOTS {
                let buf_addr = base + (ISOCH_BUF_OFF + bs * ISOCH_SLOT_BYTES) as u64;
                let trb = Trb::isoch(buf_addr, pkt_bytes, 0, 0, true, true, None);
                let enq = push_ring_trb(&mut cam.isoch_ring, &isoch_mem, 0, trb);
                cam.isoch_trb_buf[enq.index] = bs as u8;
            }
        }
        self.ring_doorbell(slot_id, dci);
        Ok(())
    }

    fn stop_camera_isoch(&mut self, dev_idx: usize, drop_ring: bool) {
        let slot_id = self.devices[dev_idx].slot_id;
        let dma_idx = self.devices[dev_idx].dma_idx;
        let (vs_iface, dci_opt, bw_cost) = match self.devices[dev_idx].camera.as_mut() {
            Some(cam) => {
                let dci = cam.isoch_dci.take();
                let cost = core::mem::take(&mut cam.isoch_bw_cost);
                cam.frame_scratch.fill(0);
                if let Some(conn) = &cam.ring_conn {
                    zero_lent_ring(&conn.mapped, conn.ring_bytes);
                }
                if drop_ring {
                    cam.ring_conn = None;
                }
                (cam.core.desc.vs_iface, dci, cost)
            }
            None => return,
        };
        if bw_cost > 0 {
            self.bw.release(bw_cost);
        }
        if let Some(dci) = dci_opt {
            let _ = self.control_no_data(dev_idx, setup_set_interface(vs_iface, 0));
            let (in_mem, _) = self.prep_input_from_slot(dma_idx);
            in_mem.write32(0, 1u32 << dci); // Drop Isoch EP cleanly.
            let _ = self.configure_ep(slot_id, &in_mem, 1 << 0, "Drop UVC Isoch EP");
        }
    }

    fn reap_revoked_cameras(&mut self) {
        for dev_idx in 0..self.devices.len() {
            let mut needs_stop = false;
            let mut drop_ring = false;
            if let Some(cam) = self.devices[dev_idx].camera.as_mut() {
                let mut i = 0;
                while i < cam.delegations.len() {
                    if !cam.delegations[i].is_alive() {
                        let rem = cam.delegations.remove(i);
                        if cam.core.revoke_delegation(rem.id) {
                            needs_stop = true;
                            drop_ring = true;
                        }
                    } else {
                        i += 1;
                    }
                }
                if let Some(conn) = &cam.ring_conn
                    && !conn.is_alive()
                {
                    cam.core.stream = None;
                    needs_stop = true;
                    drop_ring = true;
                }
            }
            if needs_stop {
                self.stop_camera_isoch(dev_idx, drop_ring);
            }
        }
    }

    fn quiesce_camera(&mut self, dev_idx: usize) {
        self.stop_camera_isoch(dev_idx, true);
        if let Some(cam) = self.devices[dev_idx].camera.as_mut() {
            if let Some(id) = cam.published_id.take() {
                let _ = self.bus.unpublish(id);
                println!("xhci: unpublished uvc camera ({id:#x})");
            }
            if let Some(cap) = cam.ep_cap.take() {
                let _ = cap.revoke();
            }
            cam.core.stream = None;
            cam.delegations.clear();
        }
    }

    fn camera_dev_idx_for_badge(&self, badge: u64) -> Option<usize> {
        let cam_id = if badge & UVC_DELEGATED_BIT != 0 { ((badge >> 32) & 0xFFFF) as u16 } else { (badge & 0xFFFF) as u16 };
        self.devices.iter().position(|d| d.camera.as_ref().is_some_and(|c| c.cam_id == cam_id))
    }

    fn handle_camera_call(
        &mut self,
        badge: u64,
        req: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn ReplyBuf,
        rcaps: &mut CapList<Handle>,
    ) -> usize {
        self.reap_revoked_cameras();
        let Some(dev_idx) = self.camera_dev_idx_for_badge(badge) else {
            let ord = Header::decode(req).map_or(0, |h| h.ordinal);
            return status_reply(reply.buf(), rcaps, ord, camera::VERSION, Status::PermissionDenied);
        };
        let is_live = self.devices[dev_idx].camera.as_ref().is_some_and(|c| c.core.is_caller_live(badge));
        if !is_live {
            let ord = Header::decode(req).map_or(0, |h| h.ordinal);
            return status_reply(reply.buf(), rcaps, ord, camera::VERSION, Status::PermissionDenied);
        }
        if let Ok(h) = Header::decode(req)
            && !h.reply
        {
            if h.ordinal == CamInfoRequest::ORDINAL {
                if let Err(e) = CamInfoRequest::decode_message(req, caps) {
                    return status_reply(reply.buf(), rcaps, CamInfoRequest::ORDINAL, camera::VERSION, refusal(e));
                }
                let Some(cam) = self.devices[dev_idx].camera.as_ref() else {
                    return status_reply(reply.buf(), rcaps, CamInfoRequest::ORDINAL, camera::VERSION, Status::PermissionDenied);
                };
                let rep = CamInfoReply { name: cam.core.name.as_str(), vendor_id: cam.core.vendor_id, product_id: cam.core.product_id };
                return rep
                    .encode_message(reply.buf(), rcaps)
                    .unwrap_or_else(|_| status_reply(reply.buf(), rcaps, CamInfoRequest::ORDINAL, camera::VERSION, Status::ReplyTooLarge));
            }
            if h.ordinal == ModesRequest::ORDINAL {
                if let Err(e) = ModesRequest::decode_message(req, caps) {
                    return status_reply(reply.buf(), rcaps, ModesRequest::ORDINAL, camera::VERSION, refusal(e));
                }
                let Some(cam) = self.devices[dev_idx].camera.as_ref() else {
                    return status_reply(reply.buf(), rcaps, ModesRequest::ORDINAL, camera::VERSION, Status::PermissionDenied);
                };
                let list: Vec<camera::Mode> = cam.core.desc.modes.iter().map(|m| m.to_proto()).collect();
                let rep = ModesReply { modes: Array::new(&list) };
                return rep
                    .encode_message(reply.buf(), rcaps)
                    .unwrap_or_else(|_| status_reply(reply.buf(), rcaps, ModesRequest::ORDINAL, camera::VERSION, Status::ReplyTooLarge));
            }
        }
        let mut rpc = CameraRpc { host: self, dev_idx, badge };
        camera::dispatch(&mut rpc, req, caps, reply, rcaps)
    }

    fn configure_ep(&mut self, slot_id: u8, in_mem: &Mmio, add_flags: u32, what: &'static str) -> Result<(), DeviceError> {
        in_mem.write32(4, add_flags);
        dma::write_barrier();
        self.run_command(Trb::cmd(TRB_CONFIGURE_EP, self.input_ctx.device_address() & !0xF, slot_id, 0, 0), what).map(|_| ())
    }

    fn setup_hid_interfaces(&mut self, dev_idx: usize, cfg: &ConfigSummary, product_name: &[u8]) -> Result<(), DeviceError> {
        let ctx_size = self.caps.ctx_size();
        let slot_id = self.devices[dev_idx].slot_id;
        let speed = self.devices[dev_idx].speed;
        let dma_idx = self.devices[dev_idx].dma_idx;
        let dev_base = self.dma_pool[dma_idx].mem.device_address();
        let (in_mem, slot_in) = self.prep_input_from_slot(dma_idx);

        let mut add_flags = 1u32 << 0;
        let mut max_dci = 1u8;
        let mut active = [false; MAX_HID_INTERFACES];

        for i in 0..cfg.hid_count.min(MAX_HID_INTERFACES) {
            let Some(iface) = cfg.hids[i] else {
                continue;
            };
            let Some(dci) = endpoint_dci(iface.ep_in.ep_addr).filter(|&d| d > 1 && (add_flags & (1u32 << d)) == 0) else {
                continue;
            };

            // Many mice STALL SET_IDLE(0) per HID 1.11 §7.2.4; tolerate gracefully
            // (control_transfer recovers EP0 on STALL via Reset EP + Set TR Dequeue).
            let _ = self.control_no_data(dev_idx, setup_hid_set_idle(iface.interface_num, 0, 0));

            let mut hid_map = None;
            let rlen = (iface.report_desc_len as usize).min(self.ctrl_buf.len());
            if rlen > 0 {
                let mut rbuf = alloc::vec![0u8; rlen];
                let req = setup_hid_get_report_descriptor(iface.interface_num, rlen as u16);
                if let Ok(got) = self.control_read(dev_idx, req, &mut rbuf)
                    && got > 0
                {
                    hid_map = parse_report_descriptor(&rbuf[..got]);
                    if hid_map.is_some() && iface.subclass == HID_SUBCLASS_BOOT {
                        let _ = self.control_no_data(dev_idx, setup_hid_set_protocol(iface.interface_num, true));
                    }
                }
            }
            if hid_map.is_none()
                && let Some(boot) = HidMap::boot_fallback(iface.subclass, iface.protocol)
            {
                let _ = self.control_no_data(dev_idx, setup_hid_set_protocol(iface.interface_num, false));
                hid_map = Some(boot);
            }

            let Some(hid_map) = hid_map else {
                continue;
            };
            let Some(hid_kind) = hid_map.kind() else {
                continue;
            };

            let ring_off = OFF_HID_BASE + i * HID_SLOT_STRIDE;
            let mps = iface.ep_in.max_packet_size.clamp(1, 1024);
            let iv = xhci_interrupt_interval(speed, iface.ep_in.interval);
            let ep = encode_ep_ctx(
                EP_TYPE_INTERRUPT_IN,
                mps,
                iface.ep_in.max_burst,
                iv,
                dev_base + ring_off as u64,
                true,
                iface.ep_in.bytes_per_interval,
            );
            write_words(&in_mem, input_ctx_offset(ctx_size, dci), &ep);
            add_flags |= 1u32 << dci;
            max_dci = max_dci.max(dci);
            active[i] = true;

            self.devices[dev_idx].hids[i] = Some(ActiveHid {
                ep: IntrEp::new(
                    iface.ep_in.ep_addr,
                    dci,
                    mps.clamp(1, HID_BUF_LEN as u16),
                    ring_off,
                    ring_off + HID_BUF_REL_OFF,
                    HID_BUF_LEN,
                    dev_base,
                ),
                decoder: HidDecoder::new(hid_map),
                client: HidClient::new(hid_kind, product_name),
            });
        }

        if add_flags == (1 << 0) {
            return Ok(());
        }
        in_mem.write32(slot_in, (in_mem.read32(slot_in) & !(0x1F << 27)) | ((max_dci as u32) << 27));
        self.configure_ep(slot_id, &in_mem, add_flags, "Configure HID EP")?;

        let mem = self.dma_pool[dma_idx].mem.shared();
        for (i, &ok) in active.iter().enumerate() {
            if ok && let Some(hid) = &mut self.devices[dev_idx].hids[i] {
                hid.ep.prime(&mem, dev_base, 4);
                let dci = hid.ep.dci;
                self.ring_doorbell(slot_id, dci);
                self.publish_hid(dev_idx, i);
            }
        }
        Ok(())
    }

    fn setup_hub_device(&mut self, dev_idx: usize, dev_desc: &DeviceDescriptor, cfg: &ConfigSummary) -> Result<(), DeviceError> {
        let ctx_size = self.caps.ctx_size();
        let slot_id = self.devices[dev_idx].slot_id;
        let speed = self.devices[dev_idx].speed;
        let dma_idx = self.devices[dev_idx].dma_idx;
        let hub_depth = self.devices[dev_idx].topo.hub_depth;
        let dev_base = self.dma_pool[dma_idx].mem.device_address();

        // Read Hub Descriptor (12 bytes for SuperSpeed 0x2A; USB 2.0 0x29 returns 9 B short packet).
        let desc_type = if speed.is_superspeed() { DESC_HUB_3 } else { DESC_HUB_2 };
        let mut hraw = [0u8; 12];
        let nh = self.control_read(dev_idx, setup_hub_get_descriptor(desc_type, 12), &mut hraw)?;
        let hd = HubDescriptor::parse(&hraw[..nh]).ok_or(DeviceError::Protocol("bad Hub Descriptor"))?;

        // SuperSpeed hubs require SET_HUB_DEPTH before downstream traffic is routed.
        if speed.is_superspeed() {
            self.control_no_data(dev_idx, setup_hub_set_depth(hub_depth))?;
        }

        // Enable Multi-TT on High-Speed hubs that advertise a Multi-TT alternate setting.
        let mut mtt = false;
        let mut chosen_ep = cfg.hub_ep;
        if speed == UsbSpeed::High
            && (dev_desc.dev_protocol == HUB_PROTO_HS_MULTI_TT || cfg.hub_mtt_alt.is_some())
            && let Some(mtt_alt) = cfg.hub_mtt_alt
        {
            let activated = if mtt_alt == 0 {
                true
            } else if let Some(iface_num) = cfg.hub_iface {
                self.control_no_data(dev_idx, setup_set_interface(iface_num, mtt_alt)).is_ok()
            } else {
                false
            };
            if activated {
                mtt = true;
                if cfg.hub_mtt_ep.is_some() {
                    chosen_ep = cfg.hub_mtt_ep;
                }
            }
        }

        let dci = chosen_ep.and_then(|e| endpoint_dci(e.ep_addr)).filter(|&d| d > 1);
        let (in_mem, slot_in) = self.prep_input_from_slot(dma_idx);
        let mut slot_words = [in_mem.read32(slot_in), in_mem.read32(slot_in + 4), in_mem.read32(slot_in + 8), in_mem.read32(slot_in + 12)];
        apply_hub_slot_ctx(&mut slot_words, speed, hd.num_ports, hd.tt_think_time, mtt, dci.unwrap_or(1));
        write_words(&in_mem, slot_in, &slot_words);

        let (add_flags, ep_addr, hub_dci, hub_mps) = if let (Some(ep), Some(dci)) = (chosen_ep, dci) {
            let mps = ep.max_packet_size.clamp(1, 64);
            let iv = xhci_interrupt_interval(speed, ep.interval);
            let ctx =
                encode_ep_ctx(EP_TYPE_INTERRUPT_IN, mps, ep.max_burst, iv, dev_base + OFF_HUB_RING as u64, true, ep.bytes_per_interval);
            write_words(&in_mem, input_ctx_offset(ctx_size, dci), &ctx);
            ((1u32 << 0) | (1u32 << dci), ep.ep_addr, dci, mps)
        } else {
            (1u32 << 0, 0, 0, 1)
        };

        self.devices[dev_idx].hub = Some(HubState {
            ep: IntrEp::new(ep_addr, hub_dci, hub_mps.clamp(1, 16), OFF_HUB_RING, OFF_HUB_BUF, 16, dev_base),
            num_ports: hd.num_ports,
            pwr_on_2_pwr_good_2ms: hd.pwr_on_2_pwr_good_2ms,
            mtt,
        });

        self.configure_ep(slot_id, &in_mem, add_flags, "Configure Hub")?;
        if let Some(dci) = dci
            && let Some(hub) = &mut self.devices[dev_idx].hub
        {
            hub.ep.prime(&self.dma_pool[dma_idx].mem.shared(), dev_base, 2);
            self.ring_doorbell(slot_id, dci);
        }

        println!(
            "xhci: port {} route {:#x} slot {} USB {:?} hub ({} ports{})",
            self.devices[dev_idx].topo.root_port,
            self.devices[dev_idx].topo.route_string,
            slot_id,
            speed,
            hd.num_ports,
            if mtt { ", MTT" } else { "" }
        );
        Ok(())
    }

    fn clear_hub_port_changes(&mut self, hub_idx: usize, port: u8, ch: u16, is_ss: bool) {
        if is_ss {
            for (bit, feat) in [
                (HUB_PORT_CHG_CONNECTION, HUB_FEAT_C_PORT_CONNECTION),
                (HUB_PORT_CHG_OVER_CURRENT, HUB_FEAT_C_PORT_OVER_CURRENT),
                (HUB_PORT_CHG_RESET, HUB_FEAT_C_PORT_RESET),
                (HUB_PORT_CHG_BH_RESET, HUB_FEAT_C_BH_PORT_RESET),
                (HUB_PORT_CHG_LINK_STATE, HUB_FEAT_C_PORT_LINK_STATE),
                (HUB_PORT_CHG_CONFIG_ERROR, HUB_FEAT_C_PORT_CONFIG_ERROR),
            ] {
                if ch & bit != 0 {
                    let _ = self.control_no_data(hub_idx, setup_hub_port_feature(port, feat, false));
                }
            }
        } else {
            for (bit, feat) in [
                (HUB_PORT_CHG_CONNECTION, HUB_FEAT_C_PORT_CONNECTION),
                (HUB_PORT_CHG_ENABLE, HUB_FEAT_C_PORT_ENABLE),
                (HUB_PORT_CHG_SUSPEND, HUB_FEAT_C_PORT_SUSPEND),
                (HUB_PORT_CHG_OVER_CURRENT, HUB_FEAT_C_PORT_OVER_CURRENT),
                (HUB_PORT_CHG_RESET, HUB_FEAT_C_PORT_RESET),
            ] {
                if ch & bit != 0 {
                    let _ = self.control_no_data(hub_idx, setup_hub_port_feature(port, feat, false));
                }
            }
        }
    }

    fn read_hub_port_status(&mut self, hub_slot: u8, port: u8) -> Option<(usize, u16, u16)> {
        let hidx = self.devices.iter().position(|d| d.slot_id == hub_slot)?;
        let mut raw = [0u8; 4];
        if self.control_read(hidx, setup_hub_get_port_status(port), &mut raw).ok() != Some(4) {
            return None;
        }
        Some((hidx, u16::from_le_bytes([raw[0], raw[1]]), u16::from_le_bytes([raw[2], raw[3]])))
    }

    fn poll_hub_ports(&mut self, hub_slot: u8) {
        let Some(idx) = self.devices.iter().position(|d| d.slot_id == hub_slot) else {
            return;
        };
        let parent_topo = self.devices[idx].topo;
        let hub_speed = self.devices[idx].speed;
        let is_ss = hub_speed.is_superspeed();
        let Some((nports, hub_mtt)) = self.devices[idx].hub.as_ref().map(|h| (h.num_ports, h.mtt)) else {
            return;
        };

        for p in 1..=nports {
            let Some((hidx, mut st, ch)) = self.read_hub_port_status(hub_slot, p) else {
                continue;
            };
            self.clear_hub_port_changes(hidx, p, ch, is_ss);

            let disconnected = (st & HUB_PORT_STAT_CONNECTION) == 0;
            let swapped = (ch & HUB_PORT_CHG_CONNECTION != 0) && (st & HUB_PORT_STAT_ENABLE == 0);
            if disconnected || swapped {
                if let Some(child_slot) =
                    self.devices.iter().find(|d| d.topo.parent_hub_slot == hub_slot && d.topo.parent_hub_port == p).map(|d| d.slot_id)
                {
                    self.teardown_subtree(child_slot);
                }
                if disconnected {
                    continue;
                }
            }

            if self.devices.iter().any(|d| d.topo.parent_hub_slot == hub_slot && d.topo.parent_hub_port == p) {
                continue;
            }

            // USB 2.0 §7.1.7.3 T_ATTDB connect debounce when a fresh attachment is observed.
            if !is_ss && (ch & HUB_PORT_CHG_CONNECTION != 0) {
                let mut stable = false;
                for _ in 0..4 {
                    sleep_ns(100_000_000);
                    let Some((ci, cur_st, cur_ch)) = self.read_hub_port_status(hub_slot, p) else {
                        stable = false;
                        break;
                    };
                    if cur_ch & HUB_PORT_CHG_CONNECTION != 0 {
                        let _ = self.control_no_data(ci, setup_hub_port_feature(p, HUB_FEAT_C_PORT_CONNECTION, false));
                        continue;
                    }
                    st = cur_st;
                    stable = (cur_st & HUB_PORT_STAT_CONNECTION) != 0;
                    break;
                }
                if !stable {
                    continue;
                }
            }

            let mut ready = if is_ss && (st & HUB_PORT_STAT_ENABLE != 0) { Some(UsbSpeed::Super) } else { None };

            if ready.is_none() {
                let Some(hidx) = self.devices.iter().position(|d| d.slot_id == hub_slot) else {
                    return;
                };
                if self.control_no_data(hidx, setup_hub_port_feature(p, HUB_FEAT_PORT_RESET, true)).is_err() {
                    continue;
                }
                for _ in 0..20 {
                    sleep_ns(10_000_000);
                    let Some((ci, cur, _)) = self.read_hub_port_status(hub_slot, p) else {
                        continue;
                    };
                    if cur & HUB_PORT_STAT_RESET == 0 {
                        let _ = self.control_no_data(ci, setup_hub_port_feature(p, HUB_FEAT_C_PORT_RESET, false));
                        let mask = HUB_PORT_STAT_CONNECTION | HUB_PORT_STAT_ENABLE;
                        if (cur & mask) == mask {
                            ready = Some(if is_ss {
                                UsbSpeed::Super
                            } else if cur & HUB_PORT_STAT_LOW_SPEED != 0 {
                                UsbSpeed::Low
                            } else if cur & HUB_PORT_STAT_HIGH_SPEED != 0 {
                                UsbSpeed::High
                            } else {
                                UsbSpeed::Full
                            });
                        }
                        break;
                    }
                }
            }

            if let Some(spd) = ready {
                sleep_ns(12_000_000);
                if let Some(child_topo) = DeviceTopology::behind_hub(&parent_topo, hub_slot, hub_speed, hub_mtt, p, spd)
                    && let Err(e) = self.enumerate_device(child_topo, spd)
                {
                    println!("xhci: hub slot {hub_slot} port {p} ({spd:?}) enumeration failed: {e:?}");
                }
            }
        }
    }

    fn quiesce_dev(&mut self, dev_idx: usize) {
        for hid_pos in 0..MAX_HID_INTERFACES {
            self.quiesce_hid(dev_idx, hid_pos);
        }
        self.quiesce_camera(dev_idx);
    }

    /// Recursively tear down `root_slot` and any downstream devices attached through it.
    fn teardown_subtree(&mut self, root_slot: u8) {
        let mut order = Vec::new();
        let mut queue = alloc::vec![root_slot];
        while let Some(slot) = queue.pop() {
            order.push(slot);
            for dev in &self.devices {
                if dev.topo.parent_hub_slot == slot && !order.contains(&dev.slot_id) {
                    queue.push(dev.slot_id);
                }
            }
        }
        // Tear down children before their parent hub.
        for slot in order.into_iter().rev() {
            if let Some(idx) = self.devices.iter().position(|d| d.slot_id == slot) {
                self.teardown_device_at(idx);
            }
        }
    }

    fn teardown_device_at(&mut self, dev_idx: usize) {
        self.quiesce_dev(dev_idx);
        let dev = self.devices.swap_remove(dev_idx);
        self.router.unregister_slot(dev.slot_id);
        let _ = self.run_command(Trb::cmd(TRB_DISABLE_SLOT, 0, dev.slot_id, 0, 0), "Disable Slot");
        write64_lohi(&self.dcbaa.shared(), (dev.slot_id as usize) * 8, 0);
        dma::write_barrier();
        if let Some(slot) = self.dma_pool.get_mut(dev.dma_idx) {
            slot.in_use = false;
        }
        if dev.hids.iter().any(Option::is_some) {
            println!("xhci: port {} route {:#x} slot {} disconnected", dev.topo.root_port, dev.topo.route_string, dev.slot_id);
        }
    }

    fn shutdown_and_exit(&mut self) -> ! {
        for dev_idx in 0..self.devices.len() {
            self.quiesce_dev(dev_idx);
        }
        let cmd_off = self.caps.op(OP_USBCMD);
        let sts_off = self.caps.op(OP_USBSTS);
        let regs = self.regs;
        regs.write32(cmd_off, regs.read32(cmd_off) & !(USBCMD_RS | USBCMD_INTE | USBCMD_HSEE));
        let _ = silica_driver::settle(100_000_000, "xHCI shutdown halt", || Ok(regs.read32(sts_off) & USBSTS_HCH != 0));
        silica_rt::exit(0)
    }
}

struct DeviceRpc<'a>(Option<&'a mut HidClient>);

impl input::Server<Handle> for DeviceRpc<'_> {
    fn describe<'a>(&'a mut self) -> DescribeReply<'a> {
        match &self.0 {
            Some(c) => DescribeReply { kind: hid_kind_to_proto(c.hid_kind), name: &c.label },
            None => DescribeReply { kind: Kind::Composite, name: "USB HID" },
        }
    }

    fn connect(&mut self, ring: Handle, events: Handle) -> Result<ConnectReply, InputError> {
        self.0.as_mut().ok_or(InputError::BadMemory)?.connect(ring, events)
    }
}

struct CameraRpc<'a> {
    host: &'a mut Xhci,
    dev_idx: usize,
    badge: u64,
}

impl camera::Server<Handle> for CameraRpc<'_> {
    fn info<'a>(&'a mut self) -> CamInfoReply<'a> {
        CamInfoReply { name: "", vendor_id: 0, product_id: 0 }
    }

    fn modes<'a>(&'a mut self) -> ModesReply<'a> {
        ModesReply { modes: Array::new(&[]) }
    }

    fn open_stream(&mut self, mode_index: u32, ring: Handle, ready: Handle) -> Result<CamOpenStreamReply, CamError> {
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, ring.cap().0) {
            Ok(Some(s))
                if s.ty == ObjectType::Frame && s.bits >= MIN_CAMERA_RING_BITS && s.bits <= MAX_CAMERA_RING_BITS && s.rights.has(rw) =>
            {
                s.bits
            }
            _ => return Err(CamError::BadMemory),
        };
        match sys::inspect_slot(slots::SPACE, ready.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {}
            _ => return Err(CamError::BadMemory),
        }
        let ring_bytes = 1usize.checked_shl(u32::from(bits)).ok_or(CamError::BadMemory)?;
        let mapped = mem::Lent::map(ring.cap(), bits, rw).map_err(|_| CamError::BadMemory)?;
        let listen = self.host.signals.listen();
        let ring_notice = watch_camera_cap(ring.cap(), listen);
        let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut() else {
            return Err(CamError::Hardware);
        };
        let (mode, slot_bytes, slot_count) = cam.core.open_stream(self.badge, mode_index, ring_bytes)?;
        zero_lent_ring(&mapped, ring_bytes);
        cam.ring_conn = Some(CameraRingConn { ring_cap: ring, _ring_notice: ring_notice, ready_cap: ready, mapped, ring_bytes });
        Ok(CamOpenStreamReply { mode, slot_bytes, slot_count })
    }

    fn start(&mut self) -> Result<CamStartReply, CamError> {
        {
            let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut() else {
                return Err(CamError::Hardware);
            };
            let _ = cam.core.start(self.badge)?;
        }
        if let Err(e) = self.host.start_camera_isoch(self.dev_idx) {
            if let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut() {
                let _ = cam.core.stop(self.badge);
            }
            return Err(e);
        }
        Ok(CamStartReply {})
    }

    fn stop(&mut self) -> Result<CamStopReply, CamError> {
        let was_running = {
            let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut() else {
                return Err(CamError::Hardware);
            };
            cam.core.stop(self.badge)?
        };
        if was_running {
            self.host.stop_camera_isoch(self.dev_idx, false);
        } else if let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut()
            && let Some(conn) = &cam.ring_conn
        {
            zero_lent_ring(&conn.mapped, conn.ring_bytes);
        }
        Ok(CamStopReply {})
    }

    fn next_frame(&mut self) -> Result<NextFrameReply, CamError> {
        let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut() else {
            return Err(CamError::Hardware);
        };
        let (slot_index, meta) = cam.core.next_frame(self.badge)?;
        Ok(NextFrameReply { slot_index, meta })
    }

    fn close_stream(&mut self) -> Result<CloseStreamReply, CamError> {
        {
            let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut() else {
                return Err(CamError::Hardware);
            };
            let _ = cam.core.close_stream(self.badge)?;
        }
        self.host.stop_camera_isoch(self.dev_idx, true);
        Ok(CloseStreamReply {})
    }

    fn delegate(&mut self, watch: Handle) -> Result<CamDelegateReply<Handle>, CamError> {
        match sys::inspect_slot(slots::SPACE, watch.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification => {}
            _ => return Err(CamError::BadMemory),
        }
        let ep_cap = self.host.hid_endpoint.cap();
        let listen = self.host.signals.listen();
        let Some(cam) = self.host.devices[self.dev_idx].camera.as_mut() else {
            return Err(CamError::Hardware);
        };
        let del_id = cam.core.create_delegation(self.badge)?;
        let del_badge = BADGE_CAMERA_BIT | uvc_delegated_badge(u32::from(cam.cam_id), del_id);
        let Some(device) = derive_ep_cap(ep_cap, del_badge) else {
            cam.core.revoke_delegation(del_id);
            return Err(CamError::Busy);
        };
        let notice = watch_camera_cap(watch.cap(), listen);
        cam.delegations.push(CameraDelegationWatch { id: del_id, watch, _notice: notice });
        Ok(CamDelegateReply { device })
    }
}

impl Events for Xhci {
    fn call(
        &mut self,
        badge: u64,
        req: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        rcaps: &mut CapList<Handle>,
    ) -> usize {
        if badge & BADGE_CAMERA_BIT != 0 {
            return self.handle_camera_call(badge, req, caps, reply, rcaps);
        }
        let client = self.router.lookup(badge).and_then(|r| {
            self.devices.iter_mut().find(|d| d.slot_id == r.slot_id)?.hids.get_mut(r.hid_idx as usize)?.as_mut().map(|h| &mut h.client)
        });
        input::dispatch(&mut DeviceRpc(client), req, caps, reply, rcaps)
    }

    fn signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.shutdown_and_exit();
        }
        if bits & SIG_CAMERA_GRANT_REVOKED != 0 {
            self.reap_revoked_cameras();
        }
        #[cfg(feature = "harness")]
        if bits & (XHCI_IRQ | MSI_SIGNAL) != 0 && inject::pending(Fault::Missed) {
            return;
        }
        if bits & (XHCI_IRQ | MSI_SIGNAL) != 0 {
            self.drain_events(|_| false);
            self.process_pending_work();
            self.wake_clients_if_needed();
        }
        if self.shutdown_requested {
            self.shutdown_and_exit();
        }
    }
}

fn init_ext_caps(regs: &Mmio, caps: &CapParams) -> [bool; 256] {
    let mut legacy = None;
    let mut usb3_ports = [false; 256];
    walk_ext_caps(
        caps.xecp_offset,
        regs.len(),
        |off| regs.read32(off),
        |ec| {
            if ec.id == EXT_CAP_LEGACY && legacy.is_none() {
                legacy = Some(ec.offset);
            } else if ec.id == EXT_CAP_PROTOCOL
                && ec.offset + 12 <= regs.len()
                && let Some((major, first, count)) = parse_protocol_cap(ec.header, regs.read32(ec.offset + 8))
                && major >= 3
            {
                let end = (first as usize + count as usize).min(256);
                usb3_ports[first as usize..end].fill(true);
            }
        },
    );
    if let Some(off) = legacy {
        let val = regs.read32(off);
        if (val & USBLEGSUP_BIOS_OWNED != 0) || (val & USBLEGSUP_OS_OWNED == 0) {
            regs.write32(off, val | USBLEGSUP_OS_OWNED);
            if val & USBLEGSUP_BIOS_OWNED != 0
                && silica_driver::settle(1_000_000_000, "xHCI USBLEGSUP", || Ok(regs.read32(off) & USBLEGSUP_BIOS_OWNED == 0)).is_err()
            {
                println!("xhci: BIOS did not release USBLEGSUP within 1s; forcing OS ownership");
                regs.write32(off, (regs.read32(off) & !USBLEGSUP_BIOS_OWNED) | USBLEGSUP_OS_OWNED);
            }
        }
        if off + 8 <= regs.len() {
            regs.write32(off + 4, usblegctlsts_disable_smi(regs.read32(off + 4)));
        }
    }
    usb3_ports
}

/// Allocate the xHCI Scratchpad Buffer Array and `sp_count` (`1..=1023`) scratchpad
/// pages, populating `DCBAA[0]`. Uses power-of-two blocks up to 16 pages with
/// automatic halving fallback so fragmented memory never fails boot.
fn alloc_scratchpad_buffers(
    dma: &Dma,
    dcbaa: &DmaMemory,
    page_size: usize,
    sp_count: usize,
    keep: &mut Vec<DmaMemory>,
) -> Result<(), DeviceError> {
    if sp_count == 0 {
        return Ok(());
    }
    let arr_bits = if sp_count > 512 { 13 } else { 12 };
    let array = dma.memory(arr_bits, true)?;
    let arr_mem = array.shared();
    let page_bits = page_size.trailing_zeros() as u8;

    let mut filled = 0usize;
    while filled < sp_count {
        let remaining = sp_count - filled;
        let mut chunk = (1usize << (usize::BITS - 1 - remaining.leading_zeros())).min(16);
        let block = loop {
            match dma.memory(page_bits + chunk.trailing_zeros() as u8, true) {
                Ok(mem) => break mem,
                Err(_) if chunk > 1 => chunk >>= 1,
                Err(e) => return Err(e),
            }
        };
        for i in 0..chunk {
            write64_lohi(&arr_mem, (filled + i) * 8, block.device_address() + ((i * page_size) as u64));
        }
        keep.push(block);
        filled += chunk;
    }

    write64_lohi(&dcbaa.shared(), 0, array.device_address());
    keep.push(array);
    Ok(())
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: xhci: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let regs = device.bar(0).ok_or(DeviceError::Missing("BAR 0 (xHCI MMIO)"))?;
    if regs.len() < 0x20 {
        return Err(DeviceError::Missing("xHCI capability registers"));
    }

    let caps = CapParams::parse(
        regs.read32(CAP_CAPLENGTH),
        regs.read32(CAP_HCSPARAMS1),
        regs.read32(CAP_HCSPARAMS2),
        regs.read32(CAP_HCCPARAMS1),
        regs.read32(CAP_DBOFF),
        regs.read32(CAP_RTSOFF),
        regs.len(),
    )
    .ok_or(DeviceError::Protocol("invalid xHCI capability registers"))?;

    let usb3_ports = init_ext_caps(&regs, &caps);
    let sts_off = caps.op(OP_USBSTS);
    let cmd_off = caps.op(OP_USBCMD);

    silica_driver::settle(1_000_000_000, "xHCI initial CNR", || Ok(regs.read32(sts_off) & USBSTS_CNR == 0))?;
    let cmd = regs.read32(cmd_off);
    if cmd & USBCMD_RS != 0 || regs.read32(sts_off) & USBSTS_HCH == 0 {
        regs.write32(cmd_off, cmd & !(USBCMD_RS | USBCMD_INTE | USBCMD_HSEE));
        silica_driver::settle(1_000_000_000, "xHCI halt", || Ok(regs.read32(sts_off) & USBSTS_HCH != 0))?;
    }
    regs.write32(cmd_off, USBCMD_HCRST);
    silica_driver::settle(1_000_000_000, "xHCI HCRST", || {
        Ok(regs.read32(cmd_off) & USBCMD_HCRST == 0 && regs.read32(sts_off) & USBSTS_CNR == 0)
    })?;

    let page_size = ((regs.read32(caps.op(OP_PAGESIZE)) & 0xFFFF) as usize) << 12;
    if page_size < 4096 || !page_size.is_power_of_two() {
        return Err(DeviceError::Protocol("unsupported xHCI PAGESIZE"));
    }

    let dma = Dma::new(&device)?;
    let max_slots = (caps.max_slots as usize).min(32) as u8;
    let sp_count = caps.max_scratchpad_bufs as usize;

    let dcbaa = dma.memory(12, true)?;
    let cmd_mem = dma.memory(12, true)?;
    let ev_mem = dma.memory(12, true)?;
    let erst_mem = dma.memory(12, true)?;
    let input_ctx = dma.memory(12, true)?;
    let ctrl_buf = dma.memory(12, true)?;

    let mut keep = Vec::new();
    alloc_scratchpad_buffers(&dma, &dcbaa, page_size, sp_count, &mut keep)?;

    let cmd_ring = ProducerRing::new(cmd_mem.device_address(), 256);
    let ev_ring = EventRing::new(ev_mem.device_address(), 256);
    write_words(&erst_mem.shared(), 0, &ev_ring.erst_entry());

    regs.write32(caps.op(OP_CONFIG), max_slots as u32);
    regs.write32(caps.op(OP_DNCTRL), 0);
    write64_lohi(&regs, caps.op(OP_DCBAAP), dcbaa.device_address());
    write64_lohi(&regs, caps.op(OP_CRCR), (cmd_ring.base_addr & !0x3F) | CRCR_RCS);
    regs.write32(caps.intr0(INTR_ERSTSZ), 1);
    write64_lohi(&regs, caps.intr0(INTR_ERDP), ev_ring.erdp_value());
    write64_lohi(&regs, caps.intr0(INTR_ERSTBA), erst_mem.device_address());
    regs.write32(caps.intr0(INTR_IMOD), INTR_IMOD_DEFAULT);
    regs.write32(caps.intr0(INTR_IMAN), IMAN_IP | IMAN_IE);
    keep.push(erst_mem);

    let signals = Signals::new()?;
    let msix = if device.config().msix().is_some() {
        let sender = signals.sender(XHCI_IRQ)?;
        #[cfg(feature = "harness")]
        inject::interrupts(signals.sender(XHCI_IRQ)?);
        Some(Interrupt::bind_to(&device, 0, sender)?)
    } else {
        #[cfg(feature = "harness")]
        inject::interrupts(signals.sender(MSI_SIGNAL)?);
        None
    };

    dma::write_barrier();
    regs.write32(sts_off, USBSTS_EINT | USBSTS_PCD | USBSTS_HSE);
    regs.write32(cmd_off, USBCMD_RS | USBCMD_INTE | USBCMD_HSEE);
    silica_driver::settle(1_000_000_000, "xHCI start", || Ok(regs.read32(sts_off) & USBSTS_HCH == 0))?;

    let hid_endpoint = OwnedObject::new(ObjectType::Endpoint, 0)?;
    let bus = match sys::inspect_slot(slots::SPACE, granted(grant::BUS).0) {
        Ok(Some(s)) if s.ty == ObjectType::Endpoint => {
            manager::Client::<Channel, Handle>::from(Channel::within(granted(grant::BUS), silica_rt::ipc::DRIVER_CALL_LIMIT))
        }
        _ => return Err(DeviceError::Missing("device manager bus grant")),
    };

    let irq_mode = if msix.is_some() { "MSI-X" } else { "MSI" };
    let dma_mode = if dma.confined() { "IOMMU" } else { "unconfined" };
    println!(
        "xhci: v{:#06x}, {} ports, {max_slots} slots, {}B ctx, {sp_count} sp, {irq_mode}, DMA {dma_mode}",
        caps.hci_version,
        caps.max_ports,
        caps.ctx_size()
    );

    let mut host = Xhci {
        regs,
        caps,
        dma,
        signals,
        _msix: msix,
        dcbaa,
        _keep: keep,
        cmd_mem,
        cmd_ring,
        ev_mem,
        ev_ring,
        input_ctx,
        ctrl_buf,
        dma_pool: Vec::new(),
        devices: Vec::new(),
        usb3_ports,
        pending_ports: [false; 256],
        pending_hubs: Vec::new(),
        pending_ep_work: false,
        shutdown_requested: false,
        hid_endpoint,
        bus,
        router: BadgeRouter::new(),
        bw: PeriodicBandwidthTracker::new(),
        next_cam_id: 1,
    };

    host.run_command(Trb::cmd(TRB_NOOP_CMD, 0, 0, 0, 0), "xHCI No-Op")?;
    host.scan_root_ports();
    host.process_pending_work();
    host.wake_clients_if_needed();
    if host.shutdown_requested {
        host.shutdown_and_exit();
    }
    let (ep, listen) = (host.hid_endpoint.cap(), host.signals.listen());
    serve_events(ep, listen, &mut host)
}
