//! Virtio 1.2 §5.14 Sound device driver (`pci 1af4:1059`).
//!
//! Provides `silica.audio.Device` v1 over Virtio-Sound `controlq` (0),
//! `eventq` (1), `txq` (2), and `rxq` (3) with IOMMU-confined DMA and
//! zero `unsafe` code.
//!
//! - One client holds each stream direction at a time (`Error::InUse`).
//! - Client-lent rings are mapped via `mem::Lent` and bounce-copied into
//!   driver-owned DMA period buffers (`PERIOD_COUNT = 4`), so revoking the
//!   ring frame never faults the driver or the IOMMU, and stops DMA cleanly.
//! - While stopped, no TX/RX buffers are queued and `Events::deadline()` is
//!   `None` (0 idle wakeups).
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use silica_audio::protocol::{self, Direction, Error, Info, InfoReply, OpenStreamReply, StartReply, StatsReply, StopReply};
use silica_audio::{MIN_RING_BITS, OFF_CAPACITY, OFF_READ_POS, OFF_WRITE_POS, ring_capacity_frames};
use silica_driver::dma::{Dma, DmaMemory};
#[cfg(feature = "harness")]
use silica_driver::inject::{self, Fault};
use silica_driver::irq::{Interrupt, Signals};
use silica_driver::virtio::{Buffer, F_RING_EVENT_IDX, Queue, Transport};
use silica_driver::{Device, DeviceError, grant, granted};
use silica_idl_rt::CapList;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::sys::{self, ObjectType, Rights};
use silica_rt::{ProcessInfo, mem, println, slots};
use virtio_sound::{
    CONFIG_SIZE, CompletionAction, DeviceConfig, EVENT_SIZE, EVT_PCM_XRUN, Event, HDR_SIZE, Hdr, MAX_RING_BITS, MAX_STREAMS,
    NegotiatedDevice, PCM_INFO_SIZE, PCM_STATUS_SIZE, PCM_XFER_SIZE, PERIOD_COUNT, PERIOD_DMA_BITS, PERIOD_STRIDE_BYTES, PcmHdr, PcmInfo,
    PcmXfer, QueryInfo, Status, StreamScheduler, VQ_CONTROL, VQ_COUNT, VQ_EVENT, VQ_RX, VQ_TX, WireError, decode_pcm_info_response,
    decode_token, negotiate_streams,
};

silica_rt::main!(main);

/// Notification bit masks on [`Signals`].
const IRQ_CTRL: u64 = 1 << 1;
const IRQ_EVENT: u64 = 1 << 2;
const IRQ_TX: u64 = 1 << 3;
const IRQ_RX: u64 = 1 << 4;
const IRQ_CONFIG: u64 = 1 << 5;

/// Requested descriptor count per virtqueue.
const QUEUE_SIZE: u16 = 32;
/// Number of asynchronous event buffers posted on `eventq`.
const EVENT_BUFS: u16 = 16;
/// Stride in bytes between per-slot headers and status entries in DMA pages.
const SLOT_META_STRIDE: usize = 16;

/// Control command timeout (2 seconds; shortened to 1 s under `harness` faults).
const CTRL_TIMEOUT_NS: u64 = 2_000_000_000;
/// Active PCM stream stall timeout (5 seconds; shortened to 1 s under `harness` faults).
const IO_TIMEOUT_NS: u64 = 5_000_000_000;

/// Verify the Virtio-Sound device has neither reset itself nor set `DEVICE_NEEDS_RESET`.
fn check_device_alive(transport: &Transport) -> Result<(), DeviceError> {
    if transport.status() == 0 {
        return Err(DeviceError::Protocol("the device reset itself"));
    }
    if transport.needs_reset() {
        return Err(DeviceError::Protocol("the device asks to be reset"));
    }
    Ok(())
}

/// Synchronous `controlq` command channel.
struct ControlChannel {
    queue: Queue,
    req: DmaMemory,
    resp: DmaMemory,
    /// Dedicated private interrupt when the device offers >= 5 MSI-X vectors;
    /// `None` when `controlq` shares `Signals` (`IRQ_CTRL`).
    dedicated_irq: Option<Interrupt>,
    seq: u64,
}

impl ControlChannel {
    fn exec(
        &mut self,
        transport: &Transport,
        signals: &Signals,
        deferred: &mut u64,
        req_bytes: &[u8],
        resp_len: usize,
    ) -> Result<usize, DeviceError> {
        if req_bytes.len() > self.req.len() || resp_len < HDR_SIZE || resp_len > self.resp.len() {
            return Err(DeviceError::Kernel(sys::Error::BadArg));
        }
        self.req.shared().write_bytes(0, req_bytes);
        self.resp.shared().write32(0, 0);

        self.seq = self.seq.wrapping_add(1).max(1);
        let token = self.seq;
        let out_buf = Buffer { address: self.req.device_address(), len: req_bytes.len() as u32, device_writes: false };
        let in_buf = Buffer { address: self.resp.device_address(), len: resp_len as u32, device_writes: true };
        self.queue.add(&[out_buf, in_buf], token).map_err(|_| DeviceError::Protocol("controlq is full"))?;
        self.queue.notify();

        let deadline = silica_rt::clock().now().saturating_add(silica_driver::io_limit(CTRL_TIMEOUT_NS));
        #[cfg(feature = "harness")]
        let mut lose_irq = inject::planned() == Some(Fault::AdminMissed) && inject::due() == Some(Fault::AdminMissed);

        loop {
            if let Some((got_tok, written)) = self.queue.pop()? {
                if got_tok != token {
                    return Err(DeviceError::Protocol("controlq completed an unexpected token"));
                }
                if (written as usize) < HDR_SIZE {
                    return Err(DeviceError::Protocol("controlq returned a truncated status header"));
                }
                return Ok(written as usize);
            }
            check_device_alive(transport)?;
            if silica_rt::clock().now() >= deadline {
                // One final check after timeout recovers from a missed control interrupt.
                if let Some((got_tok, written)) = self.queue.pop()? {
                    if got_tok != token {
                        return Err(DeviceError::Protocol("controlq completed an unexpected token"));
                    }
                    if (written as usize) < HDR_SIZE {
                        return Err(DeviceError::Protocol("controlq returned a truncated status header"));
                    }
                    return Ok(written as usize);
                }
                return Err(DeviceError::Timeout("controlq command timed out"));
            }

            if let Some(irq) = &self.dedicated_irq {
                let woken = irq.wait(Some(deadline));
                #[cfg(feature = "harness")]
                if woken && lose_irq && inject::pending(Fault::AdminMissed) {
                    lose_irq = false;
                    let _ = irq.wait(Some(deadline));
                }
                let _ = woken;
            } else if let Some(bits) = signals.wait(Some(deadline)) {
                *deferred |= bits & !IRQ_CTRL;
                #[cfg(feature = "harness")]
                if bits & IRQ_CTRL != 0 && lose_irq && inject::pending(Fault::AdminMissed) {
                    lose_irq = false;
                    if let Some(bits2) = signals.wait(Some(deadline)) {
                        *deferred |= bits2 & !IRQ_CTRL;
                    }
                }
            }
        }
    }

    fn exec_status(
        &mut self,
        transport: &Transport,
        signals: &Signals,
        deferred: &mut u64,
        cmd_name: &'static str,
        req_bytes: &[u8],
    ) -> Result<(), DeviceError> {
        let written = self.exec(transport, signals, deferred, req_bytes, HDR_SIZE)?;
        if written < HDR_SIZE {
            return Err(DeviceError::Protocol("controlq response shorter than header"));
        }
        let mut hdr = [0u8; HDR_SIZE];
        self.resp.shared().read_bytes(0, &mut hdr);
        match Hdr::decode_status(&hdr) {
            Ok(Status::Ok) => Ok(()),
            Ok(other) => Err(DeviceError::Refused(cmd_name, u64::from(other.raw()))),
            Err(WireError::InvalidStatus(_)) | Err(_) => Err(DeviceError::Protocol("controlq returned an invalid status code")),
        }
    }
}

/// Active client attachment for one PCM stream direction.
struct ClientRing {
    ring: Handle,
    events: Handle,
    mapped: mem::Lent,
    /// Endpoint badge of the client that opened this stream direction.
    owner: u64,
}

impl ClientRing {
    fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.ring.cap().0), Ok(Some(s)) if s.ty == ObjectType::Frame)
    }
}

/// Per-direction virtqueue, DMA buffers, scheduler, and optional client ring.
struct StreamRuntime {
    queue: Queue,
    hdrs: DmaMemory,
    data: DmaMemory,
    status: DmaMemory,
    sched: StreamScheduler,
    client: Option<ClientRing>,
    last_progress_ns: u64,
}

impl StreamRuntime {
    fn new(dma: &Dma, queue: Queue, direction: Direction, stream_id: u32, geom: &NegotiatedDevice) -> Result<Self, DeviceError> {
        let max_periods = ((queue.size() / 3) as usize).min(PERIOD_COUNT);
        if max_periods == 0 {
            return Err(DeviceError::Protocol("PCM data queue too small for one period"));
        }
        let device_writes_data = direction == Direction::Capture;
        let hdrs = dma.memory(12, false)?;
        let data = dma.memory(PERIOD_DMA_BITS, device_writes_data)?;
        let status = dma.memory(12, true)?;

        // Pre-populate immutable PcmXfer headers (`stream_id` LE) per slot.
        let xfer = PcmXfer::new(stream_id).encode();
        for slot in 0..max_periods {
            hdrs.shared().write_bytes(slot * SLOT_META_STRIDE, &xfer);
        }

        let sched = StreamScheduler::new(direction, stream_id, geom.period_frames, geom.frame_bytes, geom.period_bytes, max_periods);
        Ok(Self { queue, hdrs, data, status, sched, client: None, last_progress_ns: 0 })
    }

    fn submit_slot(&mut self, slot: usize, token: u64) -> Result<(), DeviceError> {
        let meta_off = (slot * SLOT_META_STRIDE) as u64;
        let data_off = (slot * PERIOD_STRIDE_BYTES) as u64;
        // Clear previous status bytes before handing buffer back to the device.
        self.status.shared().write64(slot * SLOT_META_STRIDE, 0);

        let hdr_buf = Buffer { address: self.hdrs.device_address() + meta_off, len: PCM_XFER_SIZE as u32, device_writes: false };
        let data_buf = Buffer {
            address: self.data.device_address() + data_off,
            len: self.sched.period_bytes() as u32,
            device_writes: self.sched.direction() == Direction::Capture,
        };
        let status_buf = Buffer { address: self.status.device_address() + meta_off, len: PCM_STATUS_SIZE as u32, device_writes: true };

        if self.queue.add(&[hdr_buf, data_buf, status_buf], token).is_err() {
            self.sched.undo_slot(slot);
            return Err(DeviceError::Protocol("PCM data queue unexpectedly full"));
        }
        Ok(())
    }

    /// Submit up to `max_periods` buffers on stream start.
    fn prime_buffers(&mut self) -> Result<(), DeviceError> {
        let mut submitted = 0usize;
        while let Some((slot, token)) = self.sched.take_free_slot() {
            if self.sched.direction() == Direction::Playback
                && let Some(client) = &self.client
            {
                let _ = self.sched.fill_playback_period(&client.mapped.region(), &self.data.shared(), slot);
            }
            self.submit_slot(slot, token)?;
            submitted += 1;
        }
        if submitted > 0 {
            self.queue.notify();
            self.last_progress_ns = silica_rt::clock().now();
        }
        Ok(())
    }

    /// Drain any already-completed buffers after stopping a stream without resubmitting.
    fn drain_stopped(&mut self) -> Result<(), DeviceError> {
        while let Some((token, written)) = self.queue.pop()? {
            let (_, slot) = decode_token(token);
            let mut st = [0u8; PCM_STATUS_SIZE];
            if slot < self.sched.max_periods() {
                self.status.shared().read_bytes(slot * SLOT_META_STRIDE, &mut st);
            }
            if matches!(self.sched.on_completion(token, written, &st), CompletionAction::ProtocolError) {
                return Err(DeviceError::Protocol("PCM queue completed an unknown slot while draining"));
            }
        }
        Ok(())
    }

    fn deadline(&self, limit_ns: u64) -> Option<u64> {
        if self.sched.is_running() && self.sched.in_flight_count() > 0 {
            Some(self.last_progress_ns.saturating_add(limit_ns))
        } else {
            None
        }
    }
}

/// Top-level `virtio-sound` driver state.
struct SoundDriver {
    transport: Transport,
    signals: Signals,
    ctrl: ControlChannel,
    eventq: Queue,
    event_bufs: DmaMemory,
    event_count: u16,
    geom: NegotiatedDevice,
    playback: Option<StreamRuntime>,
    capture: Option<StreamRuntime>,
    _interrupts: Vec<Interrupt>,
    config_shared: bool,
    deferred_signals: u64,
    /// Badge of the RPC caller currently being dispatched.
    caller: u64,
}

impl SoundDriver {
    fn give_up(&self, why: DeviceError) -> ! {
        println!("ERROR: virtio-sound: {why:?}; giving up on the device");
        let _ = self.transport.reset();
        self.transport.fail();
        silica_rt::exit(2)
    }

    fn shutdown(&mut self) -> ! {
        // Best-effort stop & release both directions before resetting device.
        self.stop_direction_best_effort(Direction::Playback);
        self.stop_direction_best_effort(Direction::Capture);
        if let Some(p) = &mut self.playback {
            p.sched.close();
            p.client = None;
        }
        if let Some(c) = &mut self.capture {
            c.sched.close();
            c.client = None;
        }
        let _ = self.transport.reset();
        silica_rt::exit(0)
    }

    fn offer_event_slot(&mut self, slot: u16) {
        let buf = Buffer {
            address: self.event_bufs.device_address() + u64::from(slot) * EVENT_SIZE as u64,
            len: EVENT_SIZE as u32,
            device_writes: true,
        };
        let _ = self.eventq.add(&[buf], u64::from(slot));
    }

    fn stream_mut(&mut self, direction: Direction) -> Option<&mut StreamRuntime> {
        match direction {
            Direction::Playback => self.playback.as_mut(),
            Direction::Capture => self.capture.as_mut(),
            Direction::Unknown(_) => None,
        }
    }

    /// Transition a hardware PCM stream cleanly back to `HwPcmState::Idle` (or `ParamsSet`),
    /// strictly obeying Virtio 1.2 §5.14.6.6:
    /// - `Running` -> `R_PCM_STOP` -> `Stopped` -> `R_PCM_RELEASE` -> `Idle`
    /// - `Stopped` | `Prepared` -> `R_PCM_RELEASE` -> `Idle`
    /// - `Idle` | `ParamsSet` -> no-op (never sends `STOP` twice or `RELEASE` from `Idle`/`ParamsSet`).
    fn release_hardware_to_idle(&mut self, direction: Direction, best_effort: bool) -> Result<(), Error> {
        let Some(stream_id) = self.geom.stream_id(direction) else {
            return Err(Error::Unsupported);
        };

        let needs_stop = self.stream_mut(direction).is_some_and(|rt| rt.sched.hw_state().needs_stop());
        if needs_stop {
            let stop_req = PcmHdr::stop(stream_id).encode();
            match self.ctrl.exec_status(&self.transport, &self.signals, &mut self.deferred_signals, "R_PCM_STOP", &stop_req) {
                Ok(()) => {
                    if let Some(rt) = self.stream_mut(direction) {
                        let _ = rt.sched.note_hw_stop();
                    }
                }
                Err(DeviceError::Refused(_, _)) => {
                    // Stream was not stopped; do not issue R_PCM_RELEASE from Running.
                    if let Some(rt) = self.stream_mut(direction) {
                        rt.last_progress_ns = 0;
                    }
                    return if best_effort { Ok(()) } else { Err(Error::Hardware) };
                }
                Err(e) => {
                    if best_effort {
                        return Ok(());
                    }
                    self.give_up(e);
                }
            }
        }

        let needs_release = self.stream_mut(direction).is_some_and(|rt| rt.sched.hw_state().needs_release());
        if needs_release {
            let rel_req = PcmHdr::release(stream_id).encode();
            let rel_res = self.ctrl.exec_status(&self.transport, &self.signals, &mut self.deferred_signals, "R_PCM_RELEASE", &rel_req);
            let rel_ok = rel_res.is_ok();
            if rel_ok && let Some(rt) = self.stream_mut(direction) {
                let _ = rt.sched.note_hw_release();
            }

            if let Some(rt) = self.stream_mut(direction) {
                rt.last_progress_ns = 0;
                if let Err(e) = rt.drain_stopped()
                    && !best_effort
                {
                    self.give_up(e);
                }
                // Per Virtio 1.2 §5.14.6.6.2.5, the device MUST complete all pending
                // I/O buffers for the stream before completing R_PCM_RELEASE.
                if rel_ok && !best_effort && rt.sched.in_flight_count() > 0 {
                    self.give_up(DeviceError::Protocol("device completed R_PCM_RELEASE with pending PCM buffers"));
                }
            }

            if !best_effort {
                match rel_res {
                    Ok(()) => {}
                    Err(DeviceError::Refused(_, _)) => return Err(Error::Hardware),
                    Err(e) => self.give_up(e),
                }
            }
        } else if let Some(rt) = self.stream_mut(direction) {
            rt.last_progress_ns = 0;
            if let Err(e) = rt.drain_stopped()
                && !best_effort
            {
                self.give_up(e);
            }
        }

        Ok(())
    }

    fn stop_direction_best_effort(&mut self, direction: Direction) {
        let need_hw = self.stream_mut(direction).is_some_and(|rt| {
            let _ = rt.sched.begin_stop();
            rt.sched.hw_state().needs_stop() || rt.sched.hw_state().needs_release()
        });
        if need_hw {
            let _ = self.release_hardware_to_idle(direction, true);
        }
    }

    /// Detect if the client holding `direction` revoked its ring frame or exited;
    /// if so, stop DMA cleanly and release the direction (`in_use` cleared).
    fn reap_gone_client(&mut self, direction: Direction) -> bool {
        let gone = self.stream_mut(direction).is_some_and(|rt| rt.client.as_ref().is_some_and(|c| !c.is_alive()));
        if !gone {
            return false;
        }
        self.stop_direction_best_effort(direction);
        if let Some(rt) = self.stream_mut(direction) {
            rt.sched.close();
            rt.client = None;
            rt.last_progress_ns = 0;
        }
        true
    }

    fn flush_deferred(&mut self) {
        while self.deferred_signals != 0 {
            let bits = core::mem::take(&mut self.deferred_signals);
            self.handle_signals(bits);
        }
    }

    fn drain_events(&mut self) -> bool {
        let mut any = false;
        loop {
            match self.eventq.pop() {
                Ok(Some((token, written))) => {
                    any = true;
                    let Ok(slot) = u16::try_from(token) else {
                        self.give_up(DeviceError::Protocol("eventq completed an out-of-range slot"));
                    };
                    if slot >= self.event_count {
                        self.give_up(DeviceError::Protocol("eventq completed an out-of-range slot"));
                    }
                    if (written as usize) >= EVENT_SIZE {
                        let mut raw = [0u8; EVENT_SIZE];
                        self.event_bufs.shared().read_bytes(slot as usize * EVENT_SIZE, &mut raw);
                        if let Ok(evt) = Event::decode(&raw)
                            && evt.code == EVT_PCM_XRUN
                        {
                            if let Some(p) = &mut self.playback
                                && p.sched.stream_id() == evt.data
                            {
                                p.sched.note_xrun();
                            }
                            if let Some(c) = &mut self.capture
                                && c.sched.stream_id() == evt.data
                            {
                                c.sched.note_xrun();
                            }
                        }
                    }
                    self.offer_event_slot(slot);
                }
                Ok(None) => break,
                Err(e) => self.give_up(e),
            }
        }
        self.eventq.notify();
        any
    }

    fn process_stream_completions(&mut self, direction: Direction) -> bool {
        if self.reap_gone_client(direction) {
            return true;
        }
        let mut any = false;
        let mut wake_cap = None;
        let mut stop_on_device_err = false;
        let mut protocol_err: Option<DeviceError> = None;

        if let Some(rt) = self.stream_mut(direction) {
            let mut progressed = false;
            loop {
                match rt.queue.pop() {
                    Ok(Some((token, written))) => {
                        any = true;
                        let (_, slot) = decode_token(token);
                        if slot >= rt.sched.max_periods() {
                            protocol_err = Some(DeviceError::Protocol("PCM queue completed an out-of-range slot"));
                            break;
                        }
                        let mut st = [0u8; PCM_STATUS_SIZE];
                        rt.status.shared().read_bytes(slot * SLOT_META_STRIDE, &mut st);
                        match rt.sched.on_completion(token, written, &st) {
                            CompletionAction::ProtocolError => {
                                let status_word = u32::from_le_bytes([st[0], st[1], st[2], st[3]]);
                                let latency_word = u32::from_le_bytes([st[4], st[5], st[6], st[7]]);
                                println!(
                                    "ERROR: virtio-sound: {:?} protocol violation: token={token:#x} slot={slot} written={written} status={status_word:#x} latency={latency_word:#x}",
                                    direction
                                );
                                protocol_err = Some(DeviceError::Protocol("PCM completion violated Virtio-Sound protocol"));
                                break;
                            }
                            CompletionAction::IgnoredStale { .. } => {}
                            CompletionAction::DeviceError { .. } => {
                                stop_on_device_err = true;
                            }
                            CompletionAction::Completed { slot, data_bytes, .. } => {
                                progressed = true;
                                if let Some(client) = &rt.client {
                                    if direction == Direction::Capture {
                                        let _ = rt.sched.drain_capture_period(&client.mapped.region(), &rt.data.shared(), slot, data_bytes);
                                    }
                                    if StreamScheduler::client_wants_wake(&client.mapped.region()) {
                                        wake_cap = Some(client.events.cap());
                                    }
                                    // Re-check liveness before resubmitting so revoked rings stop immediately.
                                    if client.is_alive()
                                        && !stop_on_device_err
                                        && let Some(new_tok) = rt.sched.take_slot(slot)
                                    {
                                        if direction == Direction::Playback {
                                            let _ = rt.sched.fill_playback_period(&client.mapped.region(), &rt.data.shared(), slot);
                                        }
                                        if let Err(e) = rt.submit_slot(slot, new_tok) {
                                            protocol_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        protocol_err = Some(e);
                        break;
                    }
                }
            }
            if progressed {
                rt.last_progress_ns = silica_rt::clock().now();
            }
            rt.queue.notify();
        }

        if let Some(e) = protocol_err {
            self.give_up(e);
        }
        if stop_on_device_err {
            self.stop_direction_best_effort(direction);
        }
        // Re-check client liveness after processing in case ring was revoked mid-batch.
        // Only signal `wake_cap` if the client was NOT reaped (reaping drops `client.events`).
        if !self.reap_gone_client(direction)
            && let Some(cap) = wake_cap
        {
            let _ = sys::signal(cap);
        }
        any
    }

    fn handle_signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.shutdown();
        }
        if bits & IRQ_CONFIG != 0
            && let Err(e) = check_device_alive(&self.transport)
        {
            self.give_up(e);
        }

        let mut any = false;
        if bits & IRQ_EVENT != 0 {
            any |= self.drain_events();
        }
        if bits & IRQ_TX != 0 {
            any |= self.process_stream_completions(Direction::Playback);
        }
        if bits & IRQ_RX != 0 {
            any |= self.process_stream_completions(Direction::Capture);
        }
        if !any
            && self.config_shared
            && let Err(e) = check_device_alive(&self.transport)
        {
            self.give_up(e);
        }
    }
}

impl protocol::Server<Handle> for SoundDriver {
    fn info<'a>(&'a mut self) -> InfoReply<'a> {
        InfoReply {
            info: Info {
                name: "virtio-sound",
                directions: self.geom.directions_mask(),
                channels: self.geom.channels,
                sample_rate_hz: self.geom.sample_rate_hz,
                period_frames: self.geom.period_frames,
                format: self.geom.format,
            },
        }
    }

    fn open_stream(&mut self, direction: Direction, ring: Handle, events: Handle) -> Result<OpenStreamReply, Error> {
        if self.geom.stream_id(direction).is_none() {
            return Err(Error::Unsupported);
        }
        self.reap_gone_client(direction);

        let already_open = self.stream_mut(direction).is_some_and(|rt| rt.sched.is_open());
        if already_open {
            return Err(Error::InUse);
        }

        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, ring.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.bits >= MIN_RING_BITS && s.bits <= MAX_RING_BITS && s.rights.has(rw) => s.bits,
            _ => return Err(Error::BadMemory),
        };
        match sys::inspect_slot(slots::SPACE, events.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {}
            _ => return Err(Error::BadMemory),
        }

        let ring_bytes = 1usize.checked_shl(u32::from(bits)).ok_or(Error::BadMemory)?;
        let cap_frames = ring_capacity_frames(ring_bytes, self.geom.channels, self.geom.format).ok_or(Error::BadMemory)?;
        if cap_frames < self.geom.period_frames {
            return Err(Error::BadMemory);
        }

        let mapped = mem::Lent::map(ring.cap(), bits, rw).map_err(|_| Error::BadMemory)?;
        let region = mapped.region();
        region.store_release32(OFF_CAPACITY, cap_frames);
        let initial_cursor = match direction {
            Direction::Playback => region.load_acquire32(OFF_READ_POS),
            Direction::Capture => region.load_acquire32(OFF_WRITE_POS),
            Direction::Unknown(_) => 0,
        };

        let owner = self.caller;
        let rt = self.stream_mut(direction).ok_or(Error::Unsupported)?;
        rt.sched.open(cap_frames, initial_cursor)?;
        rt.client = Some(ClientRing { ring, events, mapped, owner });
        rt.last_progress_ns = 0;

        self.flush_deferred();
        Ok(OpenStreamReply {})
    }

    fn start(&mut self, direction: Direction) -> Result<StartReply, Error> {
        let Some(stream_id) = self.geom.stream_id(direction) else {
            return Err(Error::Unsupported);
        };
        self.reap_gone_client(direction);

        let caller = self.caller;
        let (already_running, need_pre_release, period_count) = {
            let rt = self.stream_mut(direction).ok_or(Error::Unsupported)?;
            let client = rt.client.as_ref().ok_or(Error::NotOpen)?;
            if client.owner != caller {
                return Err(Error::InUse);
            }
            if rt.sched.is_running() {
                (true, false, 0)
            } else {
                let hw = rt.sched.hw_state();
                (false, hw.needs_stop() || hw.needs_release(), rt.sched.max_periods() as u32)
            }
        };
        if already_running {
            self.flush_deferred();
            return Ok(StartReply {});
        }

        // Guarantee hardware is in `Idle` or `ParamsSet` before `R_PCM_SET_PARAMS`
        // (QEMU rejects `SET_PARAMS` with `S_BAD_MSG` if left in `Stopped` or `Running`).
        if need_pre_release {
            self.release_hardware_to_idle(direction, false)?;
        }

        {
            let rt = self.stream_mut(direction).ok_or(Error::Unsupported)?;
            if let Err(e) = rt.drain_stopped() {
                self.give_up(e);
            }
            if rt.sched.in_flight_count() > 0 {
                self.give_up(DeviceError::Protocol("PCM stream still has pending buffers before start"));
            }
            let _ = rt.sched.begin_start()?;
        }

        let set_params = self.geom.set_params(stream_id, period_count).encode();
        let prepare = PcmHdr::prepare(stream_id).encode();
        let start = PcmHdr::start(stream_id).encode();

        let seq: [(&'static str, &[u8]); 3] = [("R_PCM_SET_PARAMS", &set_params), ("R_PCM_PREPARE", &prepare), ("R_PCM_START", &start)];

        for (step, (name, payload)) in seq.iter().enumerate() {
            match self.ctrl.exec_status(&self.transport, &self.signals, &mut self.deferred_signals, name, payload) {
                Ok(()) => {
                    if let Some(rt) = self.stream_mut(direction) {
                        let ok = match step {
                            0 => rt.sched.note_hw_set_params(),
                            1 => rt.sched.note_hw_prepare(),
                            _ => rt.sched.note_hw_start(),
                        };
                        if !ok {
                            self.give_up(DeviceError::Protocol("invalid virtio-sound hardware state transition"));
                        }
                    }
                }
                Err(DeviceError::Refused(_, _)) => {
                    // Roll back Prepared -> Idle cleanly; fatal transport errors still give_up.
                    let _ = self.release_hardware_to_idle(direction, false);
                    if let Some(rt) = self.stream_mut(direction) {
                        rt.sched.abort_start();
                    }
                    self.flush_deferred();
                    return Err(Error::Hardware);
                }
                Err(e) => self.give_up(e),
            }
        }

        let prime_res = self.stream_mut(direction).ok_or(Error::Unsupported)?.prime_buffers();
        if let Err(e) = prime_res {
            self.give_up(e);
        }

        self.flush_deferred();
        Ok(StartReply {})
    }

    fn stop(&mut self, direction: Direction) -> Result<StopReply, Error> {
        if self.geom.stream_id(direction).is_none() {
            return Err(Error::Unsupported);
        }
        self.reap_gone_client(direction);

        let caller = self.caller;
        let need_hw = {
            let rt = self.stream_mut(direction).ok_or(Error::Unsupported)?;
            let client = rt.client.as_ref().ok_or(Error::NotOpen)?;
            if client.owner != caller {
                return Err(Error::InUse);
            }
            let was_running = rt.sched.begin_stop()?;
            let hw = rt.sched.hw_state();
            was_running || hw.needs_stop() || hw.needs_release()
        };
        if need_hw {
            self.release_hardware_to_idle(direction, false)?;
        }

        self.flush_deferred();
        Ok(StopReply {})
    }

    fn stats(&mut self, direction: Direction) -> Result<StatsReply, Error> {
        if self.geom.stream_id(direction).is_none() {
            return Err(Error::Unsupported);
        }
        self.reap_gone_client(direction);
        let caller = self.caller;
        let stats = {
            let rt = self.stream_mut(direction).ok_or(Error::Unsupported)?;
            let client = rt.client.as_ref().ok_or(Error::NotOpen)?;
            if client.owner != caller {
                return Err(Error::InUse);
            }
            rt.sched.stats()?
        };
        self.flush_deferred();
        Ok(StatsReply { stats })
    }
}

impl Events for SoundDriver {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.caller = badge;
        protocol::dispatch(self, request, caps, reply, reply_caps)
    }

    fn signals(&mut self, bits: u64) {
        self.handle_signals(bits);
        self.flush_deferred();
    }

    fn deadline(&self) -> Option<u64> {
        // Zero idle wakeups when stopped: returns `None` whenever no direction is actively streaming.
        let limit = silica_driver::io_limit(IO_TIMEOUT_NS);
        let tx = self.playback.as_ref().and_then(|rt| rt.deadline(limit));
        let rx = self.capture.as_ref().and_then(|rt| rt.deadline(limit));
        match (tx, rx) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn timer(&mut self) {
        if let Err(e) = check_device_alive(&self.transport) {
            self.give_up(e);
        }
        // Poll queues once to recover from any missed interrupt (Fault::Missed).
        let _ = self.drain_events();
        let _ = self.process_stream_completions(Direction::Playback);
        let _ = self.process_stream_completions(Direction::Capture);
        self.flush_deferred();

        let now = silica_rt::clock().now();
        if self.deadline().is_some_and(|d| d <= now) {
            self.give_up(DeviceError::Timeout("PCM stream stalled without completions"));
        }
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(code) => code,
        Err(e) => {
            println!("ERROR: virtio-sound: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<i64, DeviceError> {
    let device = Device::take(info)?;
    let dma = Dma::new(&device)?;
    let transport = Transport::new(&device)?;
    let features = transport.negotiate(&dma, F_RING_EVENT_IDX, 0)?;

    if transport.queues() < VQ_COUNT {
        return Err(DeviceError::Missing("the 4 virtio-sound virtqueues"));
    }

    let dev_cfg_mmio = transport.device_config().ok_or(DeviceError::Missing("the virtio-sound device configuration"))?;
    if dev_cfg_mmio.len() < CONFIG_SIZE {
        return Err(DeviceError::Protocol("virtio-sound device configuration is too short"));
    }
    let dev_cfg = transport.read_config(|| DeviceConfig {
        jacks: dev_cfg_mmio.read32(0),
        streams: dev_cfg_mmio.read32(4),
        chmaps: dev_cfg_mmio.read32(8),
    })?;
    let stream_count = dev_cfg.bounded_streams();
    if stream_count == 0 {
        println!("virtio-sound: device exposes 0 PCM streams; nothing to drive");
        let _ = transport.reset();
        return Ok(0);
    }

    let signals = Signals::new()?;
    let vectors = device.config().msix().map_or(0, |m| m.vectors) as u32;
    let lines = device.lines.end.saturating_sub(device.lines.start);
    let entries = vectors.min(lines);
    if entries == 0 {
        return Err(DeviceError::Missing("an MSI-X interrupt"));
    }

    let mut interrupts = Vec::new();
    let (ctrl_v, evt_v, tx_v, rx_v, cfg_v, dedicated_ctrl, tx_irq_idx, rx_irq_idx, config_shared) = if entries >= 5 {
        let ctrl_irq = Interrupt::bind(&device, 0)?;
        interrupts.push(Interrupt::bind_to(&device, 1, signals.sender(IRQ_EVENT)?)?);
        let tx_idx = interrupts.len();
        interrupts.push(Interrupt::bind_to(&device, 2, signals.sender(IRQ_TX)?)?);
        let rx_idx = interrupts.len();
        interrupts.push(Interrupt::bind_to(&device, 3, signals.sender(IRQ_RX)?)?);
        interrupts.push(Interrupt::bind_to(&device, 4, signals.sender(IRQ_CONFIG)?)?);
        (0u16, 1u16, 2u16, 3u16, 4u16, Some(ctrl_irq), Some(tx_idx), Some(rx_idx), false)
    } else if entries == 4 {
        interrupts.push(Interrupt::bind_to(&device, 0, signals.sender(IRQ_CTRL | IRQ_CONFIG)?)?);
        interrupts.push(Interrupt::bind_to(&device, 1, signals.sender(IRQ_EVENT)?)?);
        let tx_idx = interrupts.len();
        interrupts.push(Interrupt::bind_to(&device, 2, signals.sender(IRQ_TX)?)?);
        let rx_idx = interrupts.len();
        interrupts.push(Interrupt::bind_to(&device, 3, signals.sender(IRQ_RX)?)?);
        (0, 1, 2, 3, 0, None, Some(tx_idx), Some(rx_idx), true)
    } else {
        interrupts.push(Interrupt::bind_to(&device, 0, signals.sender(IRQ_CTRL | IRQ_EVENT | IRQ_TX | IRQ_RX | IRQ_CONFIG)?)?);
        (0, 0, 0, 0, 0, None, None, None, true)
    };

    #[cfg(feature = "harness")]
    inject::interrupts(signals.sender(IRQ_TX | IRQ_RX)?);

    let controlq = transport.queue(&dma, VQ_CONTROL, QUEUE_SIZE, 2, Some(ctrl_v))?;
    let mut eventq = transport.queue(&dma, VQ_EVENT, QUEUE_SIZE, 1, Some(evt_v))?;
    let mut txq = transport.queue(&dma, VQ_TX, QUEUE_SIZE, 3, Some(tx_v))?;
    let mut rxq = transport.queue(&dma, VQ_RX, QUEUE_SIZE, 3, Some(rx_v))?;
    transport.config_interrupt(cfg_v)?;

    let mut ctrl =
        ControlChannel { queue: controlq, req: dma.memory(12, false)?, resp: dma.memory(12, true)?, dedicated_irq: dedicated_ctrl, seq: 0 };
    let event_bufs = dma.memory(12, true)?;

    // DRIVER_OK before issuing R_PCM_INFO on controlq (Virtio 1.2 §3.1.1).
    transport.start();

    let mut deferred_signals = 0u64;
    let query = QueryInfo::pcm_info(0, stream_count as u32).encode();
    let expected_resp = HDR_SIZE + stream_count * PCM_INFO_SIZE;
    let written = ctrl.exec(&transport, &signals, &mut deferred_signals, &query, expected_resp)?;
    let mut raw_resp = [0u8; HDR_SIZE + MAX_STREAMS * PCM_INFO_SIZE];
    let copy_len = written.min(raw_resp.len());
    ctrl.resp.shared().read_bytes(0, &mut raw_resp[..copy_len]);

    let mut pcm_infos = [PcmInfo::default(); MAX_STREAMS];
    decode_pcm_info_response(&raw_resp[..copy_len], &mut pcm_infos[..stream_count]).map_err(|e| match e {
        WireError::DeviceStatus(s) => DeviceError::Refused("R_PCM_INFO", u64::from(s.raw())),
        _ => DeviceError::Protocol("malformed or truncated R_PCM_INFO response"),
    })?;

    // Quiesce any PCM streams left active across DEVICE_STATUS=0 reset (e.g. after a
    // mid-stream kill/restart on QEMU virtio-sound-pci, whose virtio_snd_reset() clears
    // cmdq without stopping active audio voices or flushing pending VirtIOSoundPCMBuffers).
    // Issuing R_PCM_STOP + R_PCM_RELEASE stops the audio backend and synchronously flushes
    // any stale VirtQueueElements into our temporary Phase 1 queues; if any stream was
    // active/prepared, we immediately reset and re-initialize pristine virtqueues before
    // serving clients.
    let mut had_stale_stream = false;
    for id in 0..stream_count as u32 {
        match ctrl.exec_status(&transport, &signals, &mut deferred_signals, "R_PCM_STOP", &PcmHdr::stop(id).encode()) {
            Ok(()) => had_stale_stream = true,
            Err(DeviceError::Refused(_, _)) => {}
            Err(e) => return Err(e),
        }
        match ctrl.exec_status(&transport, &signals, &mut deferred_signals, "R_PCM_RELEASE", &PcmHdr::release(id).encode()) {
            Ok(()) => had_stale_stream = true,
            Err(DeviceError::Refused(_, _)) => {}
            Err(e) => return Err(e),
        }
    }

    let features = if had_stale_stream {
        println!("virtio-sound: released active stream(s) left across reset; re-initializing virtqueues");
        // Reset the device (via `negotiate`) before dropping live virtqueues so
        // `DmaMemory::drop` never unmaps active queue rings from the IOMMU while
        // the device is still in DRIVER_OK.
        let re_features = transport.negotiate(&dma, F_RING_EVENT_IDX, 0)?;
        let ControlChannel { queue: old_ctrlq, req, resp, dedicated_irq, .. } = ctrl;
        drop(old_ctrlq);
        drop(eventq);
        drop(txq);
        drop(rxq);
        let new_ctrlq = transport.queue(&dma, VQ_CONTROL, QUEUE_SIZE, 2, Some(ctrl_v))?;
        eventq = transport.queue(&dma, VQ_EVENT, QUEUE_SIZE, 1, Some(evt_v))?;
        txq = transport.queue(&dma, VQ_TX, QUEUE_SIZE, 3, Some(tx_v))?;
        rxq = transport.queue(&dma, VQ_RX, QUEUE_SIZE, 3, Some(rx_v))?;
        transport.config_interrupt(cfg_v)?;
        transport.start();
        ctrl = ControlChannel { queue: new_ctrlq, req, resp, dedicated_irq, seq: 0 };
        deferred_signals &= silica_rt::END;
        re_features
    } else {
        features
    };

    // A processor idling for a control completion sees the device write it
    // without waiting for MSI-X injection when controlq owns its vector.
    if let Some(ctrl_irq) = &ctrl.dedicated_irq
        && let Err(e) = ctrl.queue.watch(ctrl_irq)
    {
        println!("virtio-sound: controlq completions wait for the interrupt alone: {e:?}");
    }

    let event_count = EVENT_BUFS.min(eventq.size());

    let Some(geom) = negotiate_streams(&pcm_infos[..stream_count]) else {
        println!("virtio-sound: no supported PCM stream format/rate among {stream_count} streams");
        let _ = transport.reset();
        return Ok(0);
    };

    // Watch dedicated TX/RX queue interrupts before any PCM buffer is submitted
    // so an idling CPU observes used.idx writes without MSI-X injection latency.
    // Stopped streams submit zero buffers and return deadline() == None (0 idle wakeups).
    let playback = match geom.playback_stream {
        Some(id) => {
            if let Some(idx) = tx_irq_idx
                && let Err(e) = txq.watch(&interrupts[idx])
            {
                println!("virtio-sound: txq completions wait for the interrupt alone: {e:?}");
            }
            Some(StreamRuntime::new(&dma, txq, Direction::Playback, id, &geom)?)
        }
        None => None,
    };
    let capture = match geom.capture_stream {
        Some(id) => {
            if let Some(idx) = rx_irq_idx
                && let Err(e) = rxq.watch(&interrupts[idx])
            {
                println!("virtio-sound: rxq completions wait for the interrupt alone: {e:?}");
            }
            Some(StreamRuntime::new(&dma, rxq, Direction::Capture, id, &geom)?)
        }
        None => None,
    };

    let mut driver = SoundDriver {
        transport,
        signals,
        ctrl,
        eventq,
        event_bufs,
        event_count,
        geom,
        playback,
        capture,
        _interrupts: interrupts,
        config_shared,
        deferred_signals,
        caller: 0,
    };

    for slot in 0..driver.event_count {
        driver.offer_event_slot(slot);
    }
    driver.eventq.notify();

    #[cfg(feature = "harness")]
    if inject::planned() == Some(Fault::SlowStart) && inject::due() == Some(Fault::SlowStart) && inject::pending(Fault::SlowStart) {
        let until = silica_rt::clock().now().saturating_add(3_000_000_000);
        if let Some(bits) = driver.signals.wait(Some(until)) {
            driver.deferred_signals |= bits;
        }
    }

    println!(
        "virtio-sound: {}ch {}Hz {:?} ({} frames/period), playback={:?}, capture={:?}{}, DMA {}",
        driver.geom.channels,
        driver.geom.sample_rate_hz,
        driver.geom.format,
        driver.geom.period_frames,
        driver.geom.playback_stream,
        driver.geom.capture_stream,
        if features & F_RING_EVENT_IDX != 0 { ", event_idx" } else { "" },
        if dma.confined() { "confined by the IOMMU" } else { "not confined" },
    );

    driver.flush_deferred();
    serve_events(granted(grant::SERVICE), driver.signals.listen(), &mut driver)
}
