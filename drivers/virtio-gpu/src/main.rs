//! Virtio 1.2 §5.7 2D GPU driver (`pci 1af4:1050`).
//!
//! Provides `silica.display.Device` v4 with multi-output (`max_outputs=2+`)
//! scanout discovery, zero-copy IOMMU client frame backing, dirty-rectangle host
//! transfer/flush, pipelined async `done` notifications, and a 64x64 hardware
//! cursor plane.
//!
//! Memory isolation:
//! - DMA is confined via `silica_driver::dma::Dma` (IOMMU) whenever the platform
//!   supports it (`VIRTIO_F_ACCESS_PLATFORM` required by `Transport::negotiate`).
//! - Client pixel frames are mapped read-only directly into the IOMMU via
//!   `Dma::share(frame, bits, false)` (zero CPU pixel copies), falling back to a
//!   driver-owned `BackingBuffer` + `silica_rt::mem::Lent` only when direct
//!   attachment or stride layout is incompatible.
//! - Each output enforces single-holder ownership (`Error::InUse`).
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use silica_driver::dma::{self, Dma, DmaMemory, Shared};
#[cfg(feature = "harness")]
use silica_driver::inject;
use silica_driver::irq::{Interrupt, Signals};
use silica_driver::virtio::{Buffer, F_RING_EVENT_IDX, Queue, Transport};
use silica_driver::{Device, DeviceError, framebuffer, grant, granted, io_limit};
use silica_idl_rt::{Array, CapList};
use silica_protocols::display::device::{
    self, AttachOutputReply, AttachReply, Error, Format, Mode, ModeReply, Output, OutputsReply, PresentOutputReply, PresentReply, Rect,
    SetCursorReply,
};
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::mem;
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use virtio_gpu::{
    ADMIN_BUF_LEN, ADMIN_BUF_OFFSET, ADMIN_MAX_BACKING_ENTRIES, CFG_EVENTS_CLEAR, CFG_EVENTS_READ, CFG_MIN_LEN, CFG_NUM_SCANOUTS,
    CTRL_HDR_LEN, CURSOR_BYTES, CURSOR_CMD_LEN, CURSOR_HEIGHT, CURSOR_WIDTH, CompletedPresent, CursorAction, CursorPos, DisplayInfo,
    FORMAT_B8G8R8A8_UNORM, FORMAT_B8G8R8X8_UNORM, GpuRect, MemEntry, OutputDesc, OutputTable, PresentPool, ProtoError,
    RESP_DISPLAY_INFO_LEN, TokenMatch, build_zero_copy_entries, can_strided_zero_copy_present, can_zero_copy_present, decode_display_info,
    decode_nodata_resp, encode_get_display_info, encode_move_cursor, encode_resource_attach_backing, encode_resource_create_2d,
    encode_resource_detach_backing, encode_resource_flush, encode_resource_unref, encode_set_scanout, encode_transfer_to_host_2d,
    encode_update_cursor, frame_bits_for, present_slot_offsets, rgba_to_bgra_u32, split_row_across_chunks, transfer_offset,
    validate_cursor, validate_present,
};

silica_rt::main!(main);

/// Signal bit for `controlq` (queue 0) MSI-X interrupt.
const CONTROL_IRQ: u64 = 1 << 1;
/// Signal bit for `cursorq` (queue 1) MSI-X interrupt (when dedicated).
const CURSOR_IRQ: u64 = 1 << 2;
/// Signal bit for device configuration MSI-X interrupt (when dedicated).
const CONFIG_IRQ: u64 = 1 << 3;

/// Desired virtqueue sizes (power of two; clamped to device offered size).
const CONTROL_QUEUE_SIZE: u16 = 64;
const CURSOR_QUEUE_SIZE: u16 = 32;

/// Normal command timeout (5 s; shortened to `ARMED_TIMEOUT_NS` when a harness fault is armed).
const CMD_TIMEOUT_NS: u64 = 5_000_000_000;
/// Short timeout used during best-effort `END` shutdown teardown.
const SHUTDOWN_TIMEOUT_NS: u64 = 250_000_000;

/// Base Virtio-GPU 2D resource IDs (non-zero per Virtio 1.2 §5.7.6.7).
const SCANOUT_RES_BASE: u32 = 1;
const CURSOR_RES_BASE: u32 = 100;

/// Driver-owned DMA backing storage used ONLY as a fallback when a client frame
/// cannot be zero-copy attached directly through the IOMMU.
struct BackingBuffer {
    chunks: Vec<DmaMemory>,
    lens: Vec<usize>,
}

impl BackingBuffer {
    fn alloc(dma: &Dma, total_bytes: usize) -> Result<Self, DeviceError> {
        let need = (total_bytes.max(4096) + 4095) & !4095;
        // Fast path: allocate a single contiguous DmaMemory when power-of-two rounding
        // wastes at most 2 MiB (covers 1024x768, 1280x800, 1920x1080 in 1 DMA entry).
        if let Some(bits) = frame_bits_for(need)
            && bits <= 25
            && ((1usize << bits) - need) <= (2 << 20)
            && let Ok(mem) = dma.memory(bits, false)
        {
            let mut chunks = Vec::new();
            let mut lens = Vec::new();
            chunks.try_reserve_exact(1).map_err(|_| sys::Error::NoMemory)?;
            lens.try_reserve_exact(1).map_err(|_| sys::Error::NoMemory)?;
            lens.push(mem.len());
            chunks.push(mem);
            return Ok(Self { chunks, lens });
        }

        // Fallback: greedy power-of-two decomposition (fits in the dedicated admin buffer).
        let mut chunks = Vec::new();
        let mut lens = Vec::new();
        let mut remaining = need;
        let mut max_bits: u8 = 23; // 8 MiB ceiling per scatter-gather chunk
        while remaining > 0 {
            if chunks.len() >= ADMIN_MAX_BACKING_ENTRIES {
                return Err(DeviceError::Kernel(sys::Error::NoMemory));
            }
            let target_bits = (usize::BITS - 1 - remaining.leading_zeros()) as u8;
            let mut bits = target_bits.clamp(12, max_bits);
            let mem = loop {
                match dma.memory(bits, false) {
                    Ok(m) => break m,
                    Err(DeviceError::Kernel(sys::Error::NoMemory)) if bits > 12 => {
                        bits -= 1;
                        max_bits = bits;
                    }
                    Err(e) => return Err(e),
                }
            };
            let len = mem.len();
            chunks.try_reserve(1).map_err(|_| sys::Error::NoMemory)?;
            lens.try_reserve(1).map_err(|_| sys::Error::NoMemory)?;
            chunks.push(mem);
            lens.push(len);
            remaining = remaining.saturating_sub(len);
        }
        Ok(Self { chunks, lens })
    }

    fn mem_entries(&self) -> Result<Vec<MemEntry>, DeviceError> {
        let mut out = Vec::new();
        out.try_reserve_exact(self.chunks.len()).map_err(|_| sys::Error::NoMemory)?;
        for c in &self.chunks {
            out.push(MemEntry { addr: c.device_address(), length: c.len() as u32 });
        }
        Ok(out)
    }

    #[inline]
    fn copy_row(&self, dst: usize, from: &Mmio, src: usize, width: u32) {
        if self.chunks.len() == 1 {
            framebuffer::copy_row(&self.chunks[0].shared(), dst, from, src, width);
            return;
        }
        let _ = split_row_across_chunks(&self.lens, dst, src, width, |idx, local_dst, local_src, px| {
            framebuffer::copy_row(&self.chunks[idx].shared(), local_dst, from, local_src, px);
        });
    }
}

/// Per-output lazy 64x64 hardware cursor state.
struct CursorState {
    resource_id: u32,
    backing: DmaMemory,
    visible: bool,
    hot_x: u32,
    hot_y: u32,
}

/// Backing storage currently attached to a scanout's 2D host resource.
enum OutputBacking {
    /// No backing attached to the host resource.
    None,
    /// Zero-copy: client frame mapped read-only directly into the IOMMU via `Dma::share`.
    /// Must stay mapped until `RESOURCE_DETACH_BACKING` completes on the GPU.
    ZeroCopy { shared: Shared, attached_len: usize },
    /// Fallback: driver-owned DMA backing buffer + read-only `mem::Lent` client mapping.
    Copied { backing: BackingBuffer, lent: mem::Lent },
}

/// Runtime state for one connected Virtio-GPU scanout / output.
struct OutputState {
    desc: OutputDesc,
    resource_id: u32,
    /// Whether `desc.scanout_id` is currently bound to `resource_id` via `SET_SCANOUT`.
    scanout_bound: bool,
    backing: OutputBacking,
    /// Client's attached frame capability and size in bits.
    attached: Option<(Handle, u8)>,
    /// Byte length of the attached client frame (`1usize << bits`), or 0 when detached.
    frame_bytes: usize,
    /// Badge of the client that attached `attached`.
    attacher: u64,
    cursor: Option<CursorState>,
}

impl OutputState {
    /// Returns true if a client frame is currently attached and still live.
    fn is_attached_live(&self) -> bool {
        self.attached.as_ref().is_some_and(|(f, _)| matches!(sys::inspect_slot(slots::SPACE, f.cap().0), Ok(Some(_))))
    }
}

struct Gpu {
    transport: Transport,
    dma: Dma,
    controlq: Queue,
    cursorq: Queue,
    signals: Signals,
    /// Self-sender for `silica_rt::END`: returned via `take_wake` if `END` arrives mid-RPC.
    end_wake: Cap,
    end_requested: bool,
    _control_irq: Interrupt,
    _cursor_irq: Option<Interrupt>,
    _config_irq: Option<Interrupt>,
    config_shared: bool,
    config_wake: Cap,
    display_pending: bool,
    num_scanouts: u32,
    mode_notes: [Option<Handle>; virtio_gpu::MAX_OUTPUTS],
    /// Reusable 4 KiB DMA page for `controlq` command requests:
    /// `[0..1024)` holds 8 pipelined present batch slots; `[1024..4096)` holds sync admin commands.
    cmd_buf: DmaMemory,
    /// Reusable 4 KiB DMA page for `controlq` command responses (same layout as `cmd_buf`).
    resp_buf: DmaMemory,
    /// Reusable 4 KiB DMA page for `cursorq` commands.
    cursor_cmd_buf: DmaMemory,
    next_token: u64,
    /// Multi-slot pool of in-flight `TRANSFER_TO_HOST_2D + RESOURCE_FLUSH` batches.
    present_pool: PresentPool<Option<Handle>>,
    outputs: Vec<OutputState>,
    idl_outputs: Vec<Output>,
    caller: u64,
}

fn proto_to_device(e: ProtoError) -> DeviceError {
    match e {
        ProtoError::Truncated => DeviceError::Protocol("truncated virtio-gpu response"),
        ProtoError::BufferTooSmall => DeviceError::Protocol("virtio-gpu command buffer too small"),
        ProtoError::InvalidBackingEntries => DeviceError::Protocol("invalid virtio-gpu backing entry count"),
        ProtoError::DeviceRefused(code) => DeviceError::Refused("virtio-gpu command", code as u64),
        ProtoError::UnexpectedResponse(_) => DeviceError::Protocol("unexpected virtio-gpu response type"),
        ProtoError::InvalidScanoutCount(_) => DeviceError::Protocol("invalid virtio-gpu scanout count"),
        ProtoError::InvalidMode => DeviceError::Protocol("invalid virtio-gpu display mode"),
        ProtoError::NoEnabledOutputs => DeviceError::Missing("at least one enabled virtio-gpu scanout"),
        ProtoError::Outside | ProtoError::HotspotOutside | ProtoError::PositionOutside => {
            DeviceError::Protocol("virtio-gpu geometry out of bounds")
        }
    }
}

impl Gpu {
    /// Fatal device/protocol failure: mark device failed and exit nonzero so `devmgr`
    /// restarts the driver and resets the device cleanly.
    fn give_up(&self, why: DeviceError) -> ! {
        println!("ERROR: virtio-gpu: {why:?}; giving up on the device");
        self.transport.fail();
        silica_rt::exit(2)
    }

    fn alloc_token(&mut self) -> u64 {
        self.next_token = self.next_token.wrapping_add(1).max(1);
        self.next_token
    }

    // A queue wait can consume the config interrupt. Latch it here and
    // defer admin commands until the outstanding transaction has retired.
    fn clear_config_events(&mut self) {
        if let Some(cfg) = self.transport.device_config().filter(|c| c.len() >= CFG_MIN_LEN) {
            let events = cfg.read32(CFG_EVENTS_READ);
            if events != 0 {
                cfg.write32(CFG_EVENTS_CLEAR, events);
                self.display_pending |= events & virtio_gpu::EVENT_DISPLAY != 0;
            }
        }
    }

    fn holder(&self, output: u32, pixels: &Handle) -> Result<(), Error> {
        let out = self.outputs.get(output as usize).ok_or(Error::NoSuchOutput)?;
        let (frame, _) = out.attached.as_ref().ok_or(Error::NotAttached)?;
        let object = |h: &Handle| {
            sys::inspect_slot(slots::SPACE, h.cap().0)
                .ok()
                .flatten()
                .filter(|s| s.ty == ObjectType::Frame)
                .map(|s| s.object)
                .ok_or(Error::BadMemory)
        };
        if !out.scanout_bound || out.attacher != self.caller || object(frame)? != object(pixels)? {
            return Err(Error::InUse);
        }
        Ok(())
    }

    fn rebuild(&mut self, next: &[OutputDesc]) -> Result<(), DeviceError> {
        if self.outputs.iter().map(|o| o.desc).eq(next.iter().copied()) {
            return Ok(());
        }
        let limit = io_limit(CMD_TIMEOUT_NS);
        for idx in 0..self.outputs.len() {
            let desc = self.outputs[idx].desc;
            if next.get(idx) == Some(&desc) {
                continue;
            }
            // Keep the attachment as a reservation until its owner revokes
            // the old frame. No other endpoint may win the gap between the
            // mode notice and the compositor's next attach.
            let reserved = self.outputs[idx].attached.take();
            let holder = self.outputs[idx].attacher;
            self.detach_output_backing(idx, limit)?;
            self.outputs[idx].attached = reserved;
            self.outputs[idx].attacher = holder;
            if let Some(cursor) = self.outputs[idx].cursor.take() {
                let hide = encode_update_cursor(CursorPos { scanout_id: desc.scanout_id, x: 0, y: 0 }, 0, 0, 0);
                self.send_cursor(&hide, limit, "mode cursor hide")?;
                self.control_nodata(&encode_resource_detach_backing(cursor.resource_id), limit, "mode cursor detach")?;
                self.control_nodata(&encode_resource_unref(cursor.resource_id), limit, "mode cursor unref")?;
            }
            self.control_nodata(&encode_resource_unref(self.outputs[idx].resource_id), limit, "mode resource unref")?;
        }
        self.outputs.truncate(next.len());
        self.idl_outputs.truncate(next.len());
        for desc in next.iter().copied() {
            let idx = desc.id as usize;
            if idx < self.outputs.len() && self.outputs[idx].desc == desc {
                continue;
            }
            let res_id = SCANOUT_RES_BASE + desc.id;
            // The old resource was disabled before detach. Never blank a
            // new head: the host can report its temporary fallback size
            // as a mode change before we attach the first real buffer.
            let create = encode_resource_create_2d(res_id, FORMAT_B8G8R8X8_UNORM, desc.width, desc.height);
            self.control_nodata(&create, io_limit(CMD_TIMEOUT_NS), "RESOURCE_CREATE_2D")?;

            let mut state = OutputState {
                desc,
                resource_id: res_id,
                scanout_bound: false,
                backing: OutputBacking::None,
                attached: None,
                frame_bytes: 0,
                attacher: 0,
                cursor: None,
            };
            let wire = Output {
                id: desc.id,
                mode: Mode { width: desc.width, height: desc.height, format: Format::Bgrx },
                x: desc.x,
                y: desc.y,
                refresh_mhz: desc.refresh_mhz,
                connected: desc.connected,
            };
            if idx == self.outputs.len() {
                self.outputs.push(state);
                self.idl_outputs.push(wire);
            } else {
                state.attached = self.outputs[idx].attached.take();
                state.attacher = self.outputs[idx].attacher;
                self.outputs[idx] = state;
                self.idl_outputs[idx] = wire;
            }
        }

        for note in self.mode_notes.iter().flatten() {
            let _ = sys::signal(note.cap());
        }
        Ok(())
    }

    fn check_device_alive(&self) -> Result<(), DeviceError> {
        if self.transport.status() == 0 {
            return Err(DeviceError::Protocol("the device reset itself"));
        }
        if self.transport.needs_reset() {
            return Err(DeviceError::Protocol("the device asks to be reset"));
        }
        Ok(())
    }

    /// Validate both `RESP_OK_NODATA` responses for a completed present batch and signal `done`.
    fn finish_completed_present(&mut self, completed: CompletedPresent<Option<Handle>>) -> Result<(), DeviceError> {
        if (completed.xfer_written as usize) < CTRL_HDR_LEN || (completed.flush_written as usize) < CTRL_HDR_LEN {
            return Err(DeviceError::Protocol("short transfer/flush response"));
        }
        let Some((xoff, foff)) = present_slot_offsets(completed.slot_idx) else {
            return Err(DeviceError::Protocol("invalid present slot index"));
        };
        let resp_mmio = self.resp_buf.shared();
        let mut r1 = [0u8; CTRL_HDR_LEN];
        let mut r2 = [0u8; CTRL_HDR_LEN];
        resp_mmio.read_bytes(xoff, &mut r1);
        resp_mmio.read_bytes(foff, &mut r2);
        decode_nodata_resp(&r1).map_err(proto_to_device)?;
        decode_nodata_resp(&r2).map_err(proto_to_device)?;
        if let Some(notify) = completed.done {
            let _ = sys::signal(notify.cap());
        }
        Ok(())
    }

    /// Drain all currently completed descriptors from `controlq`.
    ///
    /// Matches `expected_admin` (if waiting on a synchronous admin command) and
    /// finishes any completed async present batches from `present_pool`.
    /// Returns `(any_popped, admin_written)`.
    fn drain_controlq_for(&mut self, expected_admin: Option<u64>) -> Result<(bool, Option<u32>), DeviceError> {
        let mut any_popped = false;
        let mut admin_written = None;
        while let Some((tok, written)) = self.controlq.pop()? {
            any_popped = true;
            if expected_admin == Some(tok) && admin_written.is_none() {
                admin_written = Some(written);
                continue;
            }
            match self.present_pool.complete_token(tok, written) {
                TokenMatch::Partial { .. } => {}
                TokenMatch::Finished(completed) => self.finish_completed_present(completed)?,
                TokenMatch::Unknown => {
                    return Err(DeviceError::Protocol("controlq completed an unexpected token"));
                }
            }
        }
        Ok((any_popped, admin_written))
    }

    /// Drain completed `controlq` descriptors (for async present batches).
    fn drain_controlq(&mut self) -> Result<bool, DeviceError> {
        let (popped, _) = self.drain_controlq_for(None)?;
        Ok(popped)
    }

    /// Block directly on `signals.wait(Some(deadline))` (zero polling timers) until
    /// `expected_token` completes on `controlq`.
    fn wait_admin_token(&mut self, expected_token: u64, timeout_ns: u64, what: &'static str) -> Result<u32, DeviceError> {
        let (_, got) = self.drain_controlq_for(Some(expected_token))?;
        if let Some(written) = got {
            return Ok(written);
        }
        let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
        loop {
            match self.signals.wait(Some(deadline)) {
                Some(bits) => {
                    if bits & silica_rt::END != 0 {
                        self.end_requested = true;
                    }
                    let had_config = bits & CONFIG_IRQ != 0 || (self.config_shared && bits & CONTROL_IRQ != 0);
                    if had_config {
                        self.clear_config_events();
                    }
                    let (popped, got) = self.drain_controlq_for(Some(expected_token))?;
                    if let Some(written) = got {
                        return Ok(written);
                    }
                    if had_config || !popped {
                        self.check_device_alive()?;
                    }
                }
                None => {
                    // Final queue check recovers cleanly from a missed interrupt (`Fault::Missed`).
                    let (_, got) = self.drain_controlq_for(Some(expected_token))?;
                    if let Some(written) = got {
                        return Ok(written);
                    }
                    self.check_device_alive()?;
                    return Err(DeviceError::Timeout(what));
                }
            }
        }
    }

    /// Block directly on `signals.wait(Some(deadline))` (zero polling timers) until
    /// `ready(self)` holds as `controlq` completions drain.
    fn wait_present_until(&mut self, mut ready: impl FnMut(&Self) -> bool, timeout_ns: u64, what: &'static str) -> Result<(), DeviceError> {
        self.drain_controlq()?;
        if ready(self) {
            return Ok(());
        }
        let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
        loop {
            match self.signals.wait(Some(deadline)) {
                Some(bits) => {
                    if bits & silica_rt::END != 0 {
                        self.end_requested = true;
                    }
                    let had_config = bits & CONFIG_IRQ != 0 || (self.config_shared && bits & CONTROL_IRQ != 0);
                    if had_config {
                        self.clear_config_events();
                    }
                    let popped = self.drain_controlq()?;
                    if ready(self) {
                        return Ok(());
                    }
                    if had_config || !popped {
                        self.check_device_alive()?;
                    }
                }
                None => {
                    self.drain_controlq()?;
                    if ready(self) {
                        return Ok(());
                    }
                    self.check_device_alive()?;
                    return Err(DeviceError::Timeout(what));
                }
            }
        }
    }

    /// Submit one synchronous `controlq` admin command using `[ADMIN_BUF_OFFSET..4096)`
    /// and wait for its `RESP_OK_NODATA` reply.
    fn control_nodata(&mut self, cmd: &[u8], timeout_ns: u64, what: &'static str) -> Result<(), DeviceError> {
        if cmd.len() > ADMIN_BUF_LEN {
            return Err(DeviceError::Protocol("virtio-gpu admin command exceeds buffer"));
        }
        if self.controlq.room() < 2 {
            self.wait_present_until(|g| g.controlq.room() >= 2, timeout_ns, what)?;
        }
        let cmd_mmio = self.cmd_buf.shared();
        let resp_mmio = self.resp_buf.shared();
        cmd_mmio.write_bytes(ADMIN_BUF_OFFSET, cmd);
        resp_mmio.write_bytes(ADMIN_BUF_OFFSET, &[0u8; CTRL_HDR_LEN]);

        let token = self.alloc_token();
        let bufs = [
            Buffer { address: self.cmd_buf.device_address() + ADMIN_BUF_OFFSET as u64, len: cmd.len() as u32, device_writes: false },
            Buffer { address: self.resp_buf.device_address() + ADMIN_BUF_OFFSET as u64, len: CTRL_HDR_LEN as u32, device_writes: true },
        ];
        self.controlq.add(&bufs, token).map_err(|_| DeviceError::Protocol("controlq unexpectedly full"))?;
        self.controlq.notify();

        let written = self.wait_admin_token(token, timeout_ns, what)?;
        if (written as usize) < CTRL_HDR_LEN {
            return Err(DeviceError::Protocol("short control response"));
        }
        let mut resp = [0u8; CTRL_HDR_LEN];
        resp_mmio.read_bytes(ADMIN_BUF_OFFSET, &mut resp);
        decode_nodata_resp(&resp).map_err(proto_to_device)?;
        Ok(())
    }

    /// Submit `GET_DISPLAY_INFO` and decode the 408-byte `RESP_OK_DISPLAY_INFO`.
    fn get_display_info(&mut self) -> Result<DisplayInfo, DeviceError> {
        let timeout_ns = io_limit(CMD_TIMEOUT_NS);
        if self.controlq.room() < 2 {
            self.wait_present_until(|g| g.controlq.room() >= 2, timeout_ns, "GET_DISPLAY_INFO")?;
        }
        let cmd = encode_get_display_info();
        let cmd_mmio = self.cmd_buf.shared();
        let resp_mmio = self.resp_buf.shared();
        cmd_mmio.write_bytes(ADMIN_BUF_OFFSET, &cmd);
        resp_mmio.write_bytes(ADMIN_BUF_OFFSET, &[0u8; RESP_DISPLAY_INFO_LEN]);

        let token = self.alloc_token();
        let bufs = [
            Buffer { address: self.cmd_buf.device_address() + ADMIN_BUF_OFFSET as u64, len: cmd.len() as u32, device_writes: false },
            Buffer {
                address: self.resp_buf.device_address() + ADMIN_BUF_OFFSET as u64,
                len: RESP_DISPLAY_INFO_LEN as u32,
                device_writes: true,
            },
        ];
        self.controlq.add(&bufs, token).map_err(|_| DeviceError::Protocol("controlq unexpectedly full"))?;
        self.controlq.notify();

        let written = self.wait_admin_token(token, timeout_ns, "GET_DISPLAY_INFO")?;
        if (written as usize) < CTRL_HDR_LEN {
            return Err(DeviceError::Protocol("short GET_DISPLAY_INFO response"));
        }
        let copy_len = (written as usize).min(RESP_DISPLAY_INFO_LEN);
        let mut raw = [0u8; RESP_DISPLAY_INFO_LEN];
        resp_mmio.read_bytes(ADMIN_BUF_OFFSET, &mut raw[..copy_len]);
        decode_display_info(&raw[..copy_len]).map_err(proto_to_device)
    }

    /// Enqueue `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH` into a free present batch slot
    /// with a single `controlq` doorbell.
    ///
    /// When `done` is `Some(notify)`, returns immediately so other outputs can pipeline
    /// concurrently; `Events::signals` verifies completion and signals `notify`.
    /// When `done` is `None`, blocks on `signals.wait` until this output's flush completes.
    fn submit_transfer_and_flush(
        &mut self,
        output: u32,
        resource_id: u32,
        rect: GpuRect,
        backing_offset: u64,
        done: Option<Handle>,
    ) -> Result<(), DeviceError> {
        let timeout_ns = io_limit(CMD_TIMEOUT_NS);
        // Reap any already-completed batches first; wait only if this same output is
        // still in flight or no batch slot / descriptor room is currently free.
        self.wait_present_until(
            |g| !g.present_pool.has_output(output) && g.present_pool.has_free_slot() && g.controlq.room() >= 4,
            timeout_ns,
            "wait for present slot",
        )?;

        let is_sync = done.is_none();
        let t1 = self.alloc_token();
        let t2 = self.alloc_token();
        let now = silica_rt::clock().now();
        let slot_idx =
            self.present_pool.alloc(output, t1, t2, now, done).ok_or(DeviceError::Protocol("present slot pool unexpectedly full"))?;
        let (xoff, foff) = present_slot_offsets(slot_idx).ok_or(DeviceError::Protocol("invalid present slot index"))?;

        let xfer = encode_transfer_to_host_2d(rect, backing_offset, resource_id);
        let flush = encode_resource_flush(rect, resource_id);
        let cmd_mmio = self.cmd_buf.shared();
        let resp_mmio = self.resp_buf.shared();
        cmd_mmio.write_bytes(xoff, &xfer);
        cmd_mmio.write_bytes(foff, &flush);
        resp_mmio.write_bytes(xoff, &[0u8; CTRL_HDR_LEN]);
        resp_mmio.write_bytes(foff, &[0u8; CTRL_HDR_LEN]);

        let cmd_base = self.cmd_buf.device_address();
        let resp_base = self.resp_buf.device_address();
        if self
            .controlq
            .add(
                &[
                    Buffer { address: cmd_base + xoff as u64, len: xfer.len() as u32, device_writes: false },
                    Buffer { address: resp_base + xoff as u64, len: CTRL_HDR_LEN as u32, device_writes: true },
                ],
                t1,
            )
            .is_err()
        {
            let _ = self.present_pool.cancel_slot(slot_idx);
            return Err(DeviceError::Protocol("controlq full on transfer"));
        }
        if self
            .controlq
            .add(
                &[
                    Buffer { address: cmd_base + foff as u64, len: flush.len() as u32, device_writes: false },
                    Buffer { address: resp_base + foff as u64, len: CTRL_HDR_LEN as u32, device_writes: true },
                ],
                t2,
            )
            .is_err()
        {
            let _ = self.present_pool.cancel_slot(slot_idx);
            return Err(DeviceError::Protocol("controlq full on flush"));
        }
        self.controlq.notify();

        if is_sync {
            self.wait_present_until(|g| !g.present_pool.has_output(output), timeout_ns, "TRANSFER_TO_HOST_2D + RESOURCE_FLUSH")?;
        }
        Ok(())
    }

    /// Zero-copy strided transfer for multi-row rectangles whose `stride != mode_w`:
    /// issues single-row `TRANSFER_TO_HOST_2D` commands directly from the IOMMU-attached
    /// client frame followed by one `RESOURCE_FLUSH`, avoiding any multi-MiB driver copy.
    fn submit_strided_zero_copy(
        &mut self,
        output: u32,
        resource_id: u32,
        rect: GpuRect,
        offset: u64,
        stride: u32,
        done: Option<Handle>,
    ) -> Result<(), DeviceError> {
        let timeout_ns = io_limit(CMD_TIMEOUT_NS);
        self.wait_present_until(|g| !g.present_pool.has_output(output), timeout_ns, "drain before strided transfer")?;
        let row_bytes = u64::from(stride) * 4;
        for row in 0..rect.height {
            let row_rect = GpuRect { x: rect.x, y: rect.y + row, width: rect.width, height: 1 };
            let row_off = offset + u64::from(row) * row_bytes;
            let xfer = encode_transfer_to_host_2d(row_rect, row_off, resource_id);
            self.control_nodata(&xfer, timeout_ns, "strided TRANSFER_TO_HOST_2D")?;
        }
        let flush = encode_resource_flush(rect, resource_id);
        self.control_nodata(&flush, timeout_ns, "strided RESOURCE_FLUSH")?;
        if let Some(n) = done {
            let _ = sys::signal(n.cap());
        }
        Ok(())
    }

    /// Submit one 56-byte `cursorq` command (`UPDATE_CURSOR` or `MOVE_CURSOR`) and wait
    /// directly on `signals.wait(Some(deadline))` (zero polling timers) for completion
    /// (Virtio 1.2 §5.7.6.8: no response buffer).
    fn send_cursor(&mut self, cmd: &[u8; CURSOR_CMD_LEN], timeout_ns: u64, what: &'static str) -> Result<(), DeviceError> {
        self.cursor_cmd_buf.shared().write_bytes(0, cmd);
        let token = self.alloc_token();
        let buf = [Buffer { address: self.cursor_cmd_buf.device_address(), len: CURSOR_CMD_LEN as u32, device_writes: false }];
        self.cursorq.add(&buf, token).map_err(|_| DeviceError::Protocol("cursorq unexpectedly full"))?;
        self.cursorq.notify();

        match self.cursorq.pop()? {
            Some((got, _)) if got == token => return Ok(()),
            Some(_) => return Err(DeviceError::Protocol("cursorq completed an unexpected token")),
            None => {}
        }

        let deadline = silica_rt::clock().now().saturating_add(timeout_ns);
        loop {
            match self.signals.wait(Some(deadline)) {
                Some(bits) => {
                    if bits & silica_rt::END != 0 {
                        self.end_requested = true;
                    }
                    let had_config = bits & CONFIG_IRQ != 0 || (self.config_shared && bits & CONTROL_IRQ != 0);
                    if had_config {
                        self.clear_config_events();
                    }
                    // Service concurrent async present completions if CONTROL_IRQ fired too.
                    let ctrl_popped = if bits & CONTROL_IRQ != 0 { self.drain_controlq()? } else { false };
                    match self.cursorq.pop()? {
                        Some((got, _)) if got == token => return Ok(()),
                        Some(_) => return Err(DeviceError::Protocol("cursorq completed an unexpected token")),
                        None => {}
                    }
                    if had_config || !ctrl_popped {
                        self.check_device_alive()?;
                    }
                }
                None => {
                    match self.cursorq.pop()? {
                        Some((got, _)) if got == token => return Ok(()),
                        Some(_) => return Err(DeviceError::Protocol("cursorq completed an unexpected token")),
                        None => {}
                    }
                    self.check_device_alive()?;
                    return Err(DeviceError::Timeout(what));
                }
            }
        }
    }

    /// Attach a scatter-gather backing list to `res_id` via `RESOURCE_ATTACH_BACKING`.
    fn attach_resource_backing(&mut self, res_id: u32, entries: &[MemEntry]) -> Result<(), DeviceError> {
        let mut attach_buf = [0u8; ADMIN_BUF_LEN];
        let attach_len = encode_resource_attach_backing(res_id, entries, &mut attach_buf).map_err(proto_to_device)?;
        self.control_nodata(&attach_buf[..attach_len], io_limit(CMD_TIMEOUT_NS), "RESOURCE_ATTACH_BACKING")
    }

    /// Wait for any in-flight presents on `idx`, disable its scanout, issue
    /// `RESOURCE_DETACH_BACKING` and wait for completion, and ONLY THEN release
    /// its IOMMU `Shared` mapping or fallback `BackingBuffer`.
    fn detach_output_backing(&mut self, idx: usize, timeout_ns: u64) -> Result<(), DeviceError> {
        let out_id = idx as u32;
        self.wait_present_until(|g| !g.present_pool.has_output(out_id), timeout_ns, "drain present before detach")?;
        if self.outputs[idx].scanout_bound {
            let scanout_id = self.outputs[idx].desc.scanout_id;
            let disable = encode_set_scanout(GpuRect::default(), scanout_id, 0);
            self.control_nodata(&disable, timeout_ns, "SET_SCANOUT(0)")?;
            self.outputs[idx].scanout_bound = false;
        }
        if !matches!(self.outputs[idx].backing, OutputBacking::None) {
            let res_id = self.outputs[idx].resource_id;
            let detach = encode_resource_detach_backing(res_id);
            self.control_nodata(&detach, timeout_ns, "RESOURCE_DETACH_BACKING")?;
            let old = core::mem::replace(&mut self.outputs[idx].backing, OutputBacking::None);
            if let OutputBacking::ZeroCopy { shared, .. } = old {
                self.dma.unshare(shared);
            }
        }
        self.outputs[idx].attached = None;
        self.outputs[idx].frame_bytes = 0;
        self.outputs[idx].attacher = 0;
        Ok(())
    }

    /// Demote a zero-copy-attached output to a driver-owned `BackingBuffer` + `mem::Lent`
    /// fallback when a caller presents a multi-row rectangle with `stride != mode_w`.
    fn demote_to_copied(&mut self, idx: usize) -> Result<(), Error> {
        let (frame_cap, bits) = match self.outputs[idx].attached.as_ref() {
            Some((h, b)) => (h.cap(), *b),
            None => return Err(Error::NotAttached),
        };
        let scanout_bytes = self.outputs[idx].desc.backing_bytes().ok_or(Error::BadMemory)?;
        let lent = mem::Lent::map(frame_cap, bits, Rights::READ).map_err(|_| Error::BadMemory)?;
        let backing = match BackingBuffer::alloc(&self.dma, scanout_bytes) {
            Ok(b) => b,
            Err(DeviceError::Kernel(sys::Error::NoMemory)) => return Err(Error::BadMemory),
            Err(e) => self.give_up(e),
        };
        let entries = match backing.mem_entries() {
            Ok(e) => e,
            Err(DeviceError::Kernel(sys::Error::NoMemory)) => return Err(Error::BadMemory),
            Err(e) => self.give_up(e),
        };

        let out_id = idx as u32;
        if let Err(e) =
            self.wait_present_until(|g| !g.present_pool.has_output(out_id), io_limit(CMD_TIMEOUT_NS), "drain present before demote")
        {
            self.give_up(e);
        }
        let (scanout_id, res_id, w, h) = {
            let o = &self.outputs[idx];
            (o.desc.scanout_id, o.resource_id, o.desc.width, o.desc.height)
        };
        if self.outputs[idx].scanout_bound {
            let disable = encode_set_scanout(GpuRect::default(), scanout_id, 0);
            if let Err(e) = self.control_nodata(&disable, io_limit(CMD_TIMEOUT_NS), "SET_SCANOUT(0)") {
                self.give_up(e);
            }
            self.outputs[idx].scanout_bound = false;
        }
        let detach = encode_resource_detach_backing(res_id);
        if let Err(e) = self.control_nodata(&detach, io_limit(CMD_TIMEOUT_NS), "RESOURCE_DETACH_BACKING") {
            self.give_up(e);
        }
        let old = core::mem::replace(&mut self.outputs[idx].backing, OutputBacking::None);
        if let OutputBacking::ZeroCopy { shared, .. } = old {
            self.dma.unshare(shared);
        }

        if let Err(e) = self.attach_resource_backing(res_id, &entries) {
            self.give_up(e);
        }
        let full = GpuRect { x: 0, y: 0, width: w, height: h };
        let scanout = encode_set_scanout(full, scanout_id, res_id);
        if let Err(e) = self.control_nodata(&scanout, io_limit(CMD_TIMEOUT_NS), "SET_SCANOUT") {
            let detach = encode_resource_detach_backing(res_id);
            let _ = self.control_nodata(&detach, SHUTDOWN_TIMEOUT_NS, "rollback RESOURCE_DETACH_BACKING");
            self.give_up(e);
        }
        self.outputs[idx].scanout_bound = true;
        self.outputs[idx].backing = OutputBacking::Copied { backing, lent };
        Ok(())
    }

    /// Ensure the lazy 64x64 cursor resource exists for output `idx`.
    fn ensure_cursor_resource(&mut self, idx: usize) -> Result<u32, DeviceError> {
        if let Some(c) = &self.outputs[idx].cursor {
            return Ok(c.resource_id);
        }
        let res_id = CURSOR_RES_BASE + idx as u32;
        let backing = self.dma.memory(14, false)?; // 16 KiB = 64 * 64 * 4
        let create = encode_resource_create_2d(res_id, FORMAT_B8G8R8A8_UNORM, CURSOR_WIDTH, CURSOR_HEIGHT);
        self.control_nodata(&create, io_limit(CMD_TIMEOUT_NS), "cursor RESOURCE_CREATE_2D")?;
        let entry = [MemEntry { addr: backing.device_address(), length: CURSOR_BYTES as u32 }];
        self.attach_resource_backing(res_id, &entry)?;
        self.outputs[idx].cursor = Some(CursorState { resource_id: res_id, backing, visible: false, hot_x: 0, hot_y: 0 });
        Ok(res_id)
    }

    /// Clean shutdown on `silica_rt::END`: drain in-flight presents, hide cursors,
    /// unbind scanouts, detach/unshare/unref all host resources, reset the virtio
    /// device, and exit 0.
    fn shutdown(&mut self) -> ! {
        let _ = self.wait_present_until(|g| g.present_pool.is_empty(), SHUTDOWN_TIMEOUT_NS, "shutdown drain presents");
        let count = self.outputs.len();
        for i in 0..count {
            let scanout_id = self.outputs[i].desc.scanout_id;
            let res_id = self.outputs[i].resource_id;
            let cursor_res = self.outputs[i].cursor.as_ref().map(|c| c.resource_id);
            if let Some(cid) = cursor_res {
                let hide = encode_update_cursor(CursorPos { scanout_id, x: 0, y: 0 }, 0, 0, 0);
                let _ = self.send_cursor(&hide, SHUTDOWN_TIMEOUT_NS, "shutdown hide cursor");
                let detach = encode_resource_detach_backing(cid);
                let _ = self.control_nodata(&detach, SHUTDOWN_TIMEOUT_NS, "shutdown detach cursor");
                let unref = encode_resource_unref(cid);
                let _ = self.control_nodata(&unref, SHUTDOWN_TIMEOUT_NS, "shutdown unref cursor");
            }
            if self.outputs[i].scanout_bound {
                let disable = encode_set_scanout(GpuRect::default(), scanout_id, 0);
                let _ = self.control_nodata(&disable, SHUTDOWN_TIMEOUT_NS, "shutdown disable scanout");
                self.outputs[i].scanout_bound = false;
            }
            if !matches!(self.outputs[i].backing, OutputBacking::None) {
                let detach = encode_resource_detach_backing(res_id);
                if self.control_nodata(&detach, SHUTDOWN_TIMEOUT_NS, "shutdown detach scanout").is_ok() {
                    let old = core::mem::replace(&mut self.outputs[i].backing, OutputBacking::None);
                    if let OutputBacking::ZeroCopy { shared, .. } = old {
                        self.dma.unshare(shared);
                    }
                }
            }
            let unref = encode_resource_unref(res_id);
            let _ = self.control_nodata(&unref, SHUTDOWN_TIMEOUT_NS, "shutdown unref scanout");
        }
        let _ = self.transport.reset();
        // Device is now reset (no DMA possible); release any remaining ZeroCopy mappings.
        for i in 0..count {
            let old = core::mem::replace(&mut self.outputs[i].backing, OutputBacking::None);
            if let OutputBacking::ZeroCopy { shared, .. } = old {
                self.dma.unshare(shared);
            }
        }
        silica_rt::exit(0)
    }
}

impl device::Server<Handle> for Gpu {
    fn mode(&mut self) -> ModeReply {
        ModeReply { mode: self.idl_outputs.first().map(|o| o.mode.clone()).unwrap_or(Mode { width: 0, height: 0, format: Format::Bgrx }) }
    }

    fn attach(&mut self, pixels: Handle) -> Result<AttachReply, Error> {
        self.attach_output(0, pixels)?;
        Ok(AttachReply {})
    }

    fn present(&mut self, rect: Rect, offset: u64, stride: u32) -> Result<PresentReply, Error> {
        self.present_output(0, rect, offset, stride, None)?;
        Ok(PresentReply {})
    }

    fn watch_modes(&mut self, output: u32, pixels: Handle, changed: Handle) -> Result<device::WatchModesReply, Error> {
        self.holder(output, &pixels)?;
        let info = sys::inspect_slot(slots::SPACE, changed.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification && s.rights.0 & Rights::WRITE.0 != 0) {
            return Err(Error::BadMemory);
        }
        self.mode_notes[output as usize] = Some(changed);
        Ok(device::WatchModesReply {})
    }

    fn select_mode(&mut self, output: u32, pixels: Handle, width: u32, height: u32) -> Result<device::SelectModeReply, Error> {
        self.holder(output, &pixels)?;
        if !matches!((width, height), (800, 600) | (1024, 768) | (1280, 720) | (1280, 800) | (1600, 900) | (1920, 1080)) {
            return Err(Error::Outside);
        }
        let mut next: Vec<_> = self.outputs.iter().map(|o| o.desc).collect();
        let i = output as usize;
        let old = next[i];
        next[i].width = width;
        next[i].height = height;
        // Keep a horizontally synthesized desktop contiguous.
        let mut edge = old.x.saturating_add(old.width as i32);
        for o in &mut next[i + 1..] {
            if o.x != edge || o.y != old.y {
                break;
            }
            edge = edge.saturating_add(o.width as i32);
            o.x = o.x.saturating_add(width as i32 - old.width as i32);
        }
        if let Err(e) = self.rebuild(&next) {
            self.give_up(e)
        }
        Ok(device::SelectModeReply {})
    }

    fn outputs<'a>(&'a mut self) -> OutputsReply<'a> {
        OutputsReply { outputs: Array::new(&self.idl_outputs) }
    }

    fn attach_output(&mut self, output: u32, pixels: Handle) -> Result<AttachOutputReply, Error> {
        let idx = output as usize;
        let Some(out) = self.outputs.get(idx) else {
            return Err(Error::NoSuchOutput);
        };
        if out.is_attached_live() {
            return Err(Error::InUse);
        }
        let bits = match sys::inspect_slot(slots::SPACE, pixels.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && (s.rights.0 & Rights::READ.0) != 0 => s.bits,
            _ => return Err(Error::BadMemory),
        };
        let frame_bytes = 1usize.checked_shl(bits as u32).ok_or(Error::BadMemory)?;
        let scanout_bytes = out.desc.backing_bytes().ok_or(Error::BadMemory)?;
        let (res_id, scanout_id, w, h) = (out.resource_id, out.desc.scanout_id, out.desc.width, out.desc.height);

        // Ensure any previous dead backing is cleanly detached before replacing it.
        if let Err(e) = self.detach_output_backing(idx, io_limit(CMD_TIMEOUT_NS)) {
            self.give_up(e);
        }

        let full = GpuRect { x: 0, y: 0, width: w, height: h };

        // Fast path: map client frame read-only directly into the IOMMU (zero CPU copies).
        if frame_bytes >= scanout_bytes
            && let Ok(shared) = self.dma.share(pixels.cap(), bits, false)
        {
            let mut entries = [MemEntry::default(); 8];
            if let Ok((count, attached_len)) = build_zero_copy_entries(shared.address, frame_bytes, scanout_bytes, &mut entries) {
                if let Err(e) = self.attach_resource_backing(res_id, &entries[..count]) {
                    self.dma.unshare(shared);
                    self.give_up(e);
                }
                let scanout = encode_set_scanout(full, scanout_id, res_id);
                if let Err(e) = self.control_nodata(&scanout, io_limit(CMD_TIMEOUT_NS), "SET_SCANOUT") {
                    let detach = encode_resource_detach_backing(res_id);
                    let _ = self.control_nodata(&detach, SHUTDOWN_TIMEOUT_NS, "rollback RESOURCE_DETACH_BACKING");
                    self.dma.unshare(shared);
                    self.give_up(e);
                }
                let out = &mut self.outputs[idx];
                out.scanout_bound = true;
                out.backing = OutputBacking::ZeroCopy { shared, attached_len };
                out.attached = Some((pixels, bits));
                out.frame_bytes = frame_bytes;
                out.attacher = self.caller;
                return Ok(AttachOutputReply {});
            }
            self.dma.unshare(shared);
        }

        // Fallback: driver-owned BackingBuffer + read-only mem::Lent (only if dma.share
        // failed or client frame is smaller than full scanout size).
        let lent = mem::Lent::map(pixels.cap(), bits, Rights::READ).map_err(|_| Error::BadMemory)?;
        let backing = match BackingBuffer::alloc(&self.dma, scanout_bytes) {
            Ok(b) => b,
            Err(DeviceError::Kernel(sys::Error::NoMemory)) => return Err(Error::BadMemory),
            Err(e) => self.give_up(e),
        };
        let entries = match backing.mem_entries() {
            Ok(e) => e,
            Err(DeviceError::Kernel(sys::Error::NoMemory)) => return Err(Error::BadMemory),
            Err(e) => self.give_up(e),
        };
        if let Err(e) = self.attach_resource_backing(res_id, &entries) {
            self.give_up(e);
        }
        let scanout = encode_set_scanout(full, scanout_id, res_id);
        if let Err(e) = self.control_nodata(&scanout, io_limit(CMD_TIMEOUT_NS), "SET_SCANOUT") {
            let detach = encode_resource_detach_backing(res_id);
            let _ = self.control_nodata(&detach, SHUTDOWN_TIMEOUT_NS, "rollback RESOURCE_DETACH_BACKING");
            self.give_up(e);
        }
        let out = &mut self.outputs[idx];
        out.scanout_bound = true;
        out.backing = OutputBacking::Copied { backing, lent };
        out.attached = Some((pixels, bits));
        out.frame_bytes = frame_bytes;
        out.attacher = self.caller;
        Ok(AttachOutputReply {})
    }

    fn present_output(
        &mut self,
        output: u32,
        rect: Rect,
        offset: u64,
        stride: u32,
        done: Option<Handle>,
    ) -> Result<PresentOutputReply, Error> {
        let idx = output as usize;
        let Some(out) = self.outputs.get(idx) else {
            return Err(Error::NoSuchOutput);
        };
        if !out.scanout_bound || out.attached.is_none() || self.caller != out.attacher {
            return Err(Error::NotAttached);
        }
        if !out.is_attached_live() {
            // Client revoked its frame; detach before refusing so GPU never DMAs unmapped IOVA.
            if let Err(e) = self.detach_output_backing(idx, io_limit(CMD_TIMEOUT_NS)) {
                self.give_up(e);
            }
            return Err(Error::NotAttached);
        }
        let gpu_rect = GpuRect { x: rect.x, y: rect.y, width: rect.width, height: rect.height };
        let (mode_w, mode_h, resource_id, frame_bytes) = (out.desc.width, out.desc.height, out.resource_id, out.frame_bytes);
        let non_empty = validate_present(mode_w, mode_h, gpu_rect, offset, stride, frame_bytes as u64).map_err(|_| Error::Outside)?;
        if !non_empty {
            if let Some(n) = done {
                let _ = sys::signal(n.cap());
            }
            return Ok(PresentOutputReply {});
        }

        // Fast path: zero-copy IOMMU transfer (ZERO CPU pixel copies, ZERO driver backing RAM).
        if let OutputBacking::ZeroCopy { attached_len, .. } = &self.outputs[idx].backing {
            let attached_len = *attached_len;
            if can_zero_copy_present(mode_w, gpu_rect, offset, stride, attached_len) {
                dma::write_barrier();
                if let Err(e) = self.submit_transfer_and_flush(output, resource_id, gpu_rect, offset, done) {
                    self.give_up(e);
                }
                return Ok(PresentOutputReply {});
            }
            if can_strided_zero_copy_present(gpu_rect, offset, stride, attached_len) {
                dma::write_barrier();
                if let Err(e) = self.submit_strided_zero_copy(output, resource_id, gpu_rect, offset, stride, done) {
                    self.give_up(e);
                }
                return Ok(PresentOutputReply {});
            }
            // Only demote to driver-owned backing when the client offset exceeds 32-bit zero-copy range.
            self.demote_to_copied(idx)?;
        }

        // Fallback path: wait for any in-flight present on this output before updating its
        // driver-owned backing buffer, copy only the damaged rectangle, then transfer+flush.
        if let Err(e) =
            self.wait_present_until(|g| !g.present_pool.has_output(output), io_limit(CMD_TIMEOUT_NS), "wait output idle before copy")
        {
            self.give_up(e);
        }
        if let OutputBacking::Copied { backing, lent } = &self.outputs[idx].backing {
            let from = lent.region();
            let w64 = u64::from(mode_w);
            for row in 0..u64::from(gpu_rect.height) {
                let src = (offset + row * u64::from(stride) * 4) as usize;
                let dst = (((u64::from(gpu_rect.y) + row) * w64 + u64::from(gpu_rect.x)) * 4) as usize;
                backing.copy_row(dst, &from, src, gpu_rect.width);
            }
        } else {
            return Err(Error::NotAttached);
        }
        let Some(backing_off) = transfer_offset(gpu_rect, mode_w) else {
            return Err(Error::Outside);
        };
        dma::write_barrier();
        if let Err(e) = self.submit_transfer_and_flush(output, resource_id, gpu_rect, backing_off, done) {
            self.give_up(e);
        }
        Ok(PresentOutputReply {})
    }

    fn set_cursor(&mut self, output: u32, pixels: Option<Handle>, x: i32, y: i32, hot_x: u32, hot_y: u32) -> Result<SetCursorReply, Error> {
        let idx = output as usize;
        let Some(out) = self.outputs.get(idx) else {
            return Err(Error::NoSuchOutput);
        };
        // If a client holds this output, only that holder may update its cursor.
        if out.is_attached_live() && self.caller != out.attacher {
            return Err(Error::NotAttached);
        }
        let (mode_w, mode_h, scanout_id) = (out.desc.width, out.desc.height, out.desc.scanout_id);
        let (visible, cur_hx, cur_hy) = out.cursor.as_ref().map_or((false, 0, 0), |c| (c.visible, c.hot_x, c.hot_y));
        let action =
            validate_cursor(mode_w, mode_h, x, y, hot_x, hot_y, pixels.is_some(), visible, cur_hx, cur_hy).map_err(|_| Error::Outside)?;

        match action {
            CursorAction::UploadAndShow { x, y, hot_x, hot_y } => {
                let frame = pixels.ok_or(Error::BadMemory)?;
                let bits = match sys::inspect_slot(slots::SPACE, frame.cap().0) {
                    Ok(Some(s))
                        if s.ty == ObjectType::Frame
                            && (s.rights.0 & Rights::READ.0) != 0
                            && 1usize.checked_shl(s.bits as u32).is_some_and(|n| n >= CURSOR_BYTES) =>
                    {
                        s.bits
                    }
                    _ => return Err(Error::BadMemory),
                };
                // Map via Lent so revoking the cursor frame mid-copy yields zeros and never faults.
                let lent = mem::Lent::map(frame.cap(), bits, Rights::READ).map_err(|_| Error::BadMemory)?;
                let res_id = match self.ensure_cursor_resource(idx) {
                    Ok(id) => id,
                    Err(DeviceError::Kernel(sys::Error::NoMemory)) => return Err(Error::BadMemory),
                    Err(e) => self.give_up(e),
                };
                let src = lent.region();
                if let Some(cursor) = &self.outputs[idx].cursor {
                    let dst = cursor.backing.shared();
                    let mut row_buf = [0u8; (CURSOR_WIDTH as usize) * 4];
                    for row in 0..(CURSOR_HEIGHT as usize) {
                        let row_off = row * (CURSOR_WIDTH as usize) * 4;
                        src.read_bytes(row_off, &mut row_buf);
                        for px in 0..(CURSOR_WIDTH as usize) {
                            let i = px * 4;
                            let word = rgba_to_bgra_u32([row_buf[i], row_buf[i + 1], row_buf[i + 2], row_buf[i + 3]]);
                            dst.write32(row_off + i, word);
                        }
                    }
                }
                drop(lent);
                dma::write_barrier();
                let xfer = encode_transfer_to_host_2d(GpuRect { x: 0, y: 0, width: CURSOR_WIDTH, height: CURSOR_HEIGHT }, 0, res_id);
                if let Err(e) = self.control_nodata(&xfer, io_limit(CMD_TIMEOUT_NS), "cursor TRANSFER_TO_HOST_2D") {
                    self.give_up(e);
                }
                let upd = encode_update_cursor(CursorPos { scanout_id, x, y }, res_id, hot_x, hot_y);
                if let Err(e) = self.send_cursor(&upd, io_limit(CMD_TIMEOUT_NS), "UPDATE_CURSOR") {
                    self.give_up(e);
                }
                if let Some(c) = &mut self.outputs[idx].cursor {
                    c.visible = true;
                    c.hot_x = hot_x;
                    c.hot_y = hot_y;
                }
            }
            CursorAction::Move { x, y } => {
                let Some((res_id, hx, hy)) = self.outputs[idx].cursor.as_ref().map(|c| (c.resource_id, c.hot_x, c.hot_y)) else {
                    return Ok(SetCursorReply {});
                };
                let mov = encode_move_cursor(CursorPos { scanout_id, x, y }, res_id, hx, hy);
                if let Err(e) = self.send_cursor(&mov, io_limit(CMD_TIMEOUT_NS), "MOVE_CURSOR") {
                    self.give_up(e);
                }
            }
            CursorAction::UpdateHotspot { x, y, hot_x, hot_y } => {
                let Some(res_id) = self.outputs[idx].cursor.as_ref().map(|c| c.resource_id) else {
                    return Ok(SetCursorReply {});
                };
                let upd = encode_update_cursor(CursorPos { scanout_id, x, y }, res_id, hot_x, hot_y);
                if let Err(e) = self.send_cursor(&upd, io_limit(CMD_TIMEOUT_NS), "UPDATE_CURSOR") {
                    self.give_up(e);
                }
                if let Some(c) = &mut self.outputs[idx].cursor {
                    c.hot_x = hot_x;
                    c.hot_y = hot_y;
                }
            }
            CursorAction::Hide => {
                if self.outputs[idx].cursor.as_ref().is_some_and(|c| c.visible) {
                    let hide = encode_update_cursor(CursorPos { scanout_id, x: 0, y: 0 }, 0, 0, 0);
                    if let Err(e) = self.send_cursor(&hide, io_limit(CMD_TIMEOUT_NS), "hide UPDATE_CURSOR") {
                        self.give_up(e);
                    }
                    if let Some(c) = &mut self.outputs[idx].cursor {
                        c.visible = false;
                    }
                }
            }
        }
        Ok(SetCursorReply {})
    }
}

impl Events for Gpu {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn silica_idl_rt::ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.caller = badge;
        device::dispatch(self, request, caps, reply, reply_caps)
    }

    fn signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 || self.end_requested {
            self.shutdown();
        }
        // Drain completed async present batches and signal their `done` notifications.
        let _ = match self.drain_controlq() {
            Ok(p) => p,
            Err(e) => self.give_up(e),
        };
        let check_config = bits & CONFIG_IRQ != 0 || (self.config_shared && bits & CONTROL_IRQ != 0);
        if check_config {
            if let Err(e) = self.check_device_alive() {
                self.give_up(e);
            }
            self.clear_config_events();
        }
        if core::mem::take(&mut self.display_pending) {
            let fresh = self.get_display_info().and_then(|mut info| {
                // Host window sizes are suggestions. A transient 640x480
                // placeholder at startup, or a window larger than our
                // selectable scanouts, must not displace a usable mode.
                for old in &self.outputs {
                    let hint = &mut info.pmodes[old.desc.scanout_id as usize].rect;
                    if hint.width < 800 || hint.height < 600 || u64::from(hint.width) * u64::from(hint.height) > 1920 * 1080 {
                        hint.width = old.desc.width;
                        hint.height = old.desc.height;
                    }
                }
                match OutputTable::from_display_info(&info, self.num_scanouts) {
                    Ok(table) => self.rebuild(&table.iter().copied().collect::<Vec<_>>()),
                    Err(ProtoError::NoEnabledOutputs) => self.rebuild(&[]),
                    Err(e) => Err(proto_to_device(e)),
                }
            });
            if let Err(e) = fresh {
                self.give_up(e);
            }
        }
        // Drain any stray cursorq completions; protocol violations still reset.
        loop {
            match self.cursorq.pop() {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => self.give_up(e),
            }
        }
    }

    fn deadline(&self) -> Option<u64> {
        // Zero idle wakeups when no async present is in flight; otherwise enforce timeout.
        self.present_pool.oldest_submitted_at().map(|t| t.saturating_add(io_limit(CMD_TIMEOUT_NS)))
    }

    fn timer(&mut self) {
        // Reap any completions that finished without an interrupt (`Fault::Missed`).
        if let Err(e) = self.drain_controlq() {
            self.give_up(e);
        }
        if self.deadline().is_some_and(|d| d <= silica_rt::clock().now()) {
            if let Err(e) = self.check_device_alive() {
                self.give_up(e);
            }
            self.give_up(DeviceError::Timeout("async TRANSFER_TO_HOST_2D + RESOURCE_FLUSH"));
        }
    }

    fn take_wake(&mut self) -> Option<Cap> {
        // If END arrived during an in-flight RPC wait, wake immediately after the reply
        // is sent so `signals` runs clean shutdown.
        self.end_requested.then_some(self.end_wake).or_else(|| self.display_pending.then_some(self.config_wake))
    }
}

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: virtio-gpu: {e:?}");
            1
        }
    }
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let dma = Dma::new(&device)?;
    let transport = Transport::new(&device)?;
    transport.negotiate(&dma, F_RING_EVENT_IDX, 0)?;

    if transport.queues() < 2 {
        return Err(DeviceError::Missing("controlq and cursorq virtqueues"));
    }
    let cfg = transport.device_config().ok_or(DeviceError::Missing("virtio-gpu device configuration"))?;
    if cfg.len() < CFG_MIN_LEN {
        return Err(DeviceError::Protocol("virtio-gpu device configuration is too short"));
    }
    let num_scanouts = transport.read_config(|| cfg.read32(CFG_NUM_SCANOUTS))?;

    let signals = Signals::new()?;
    let config_wake = signals.sender(CONFIG_IRQ)?;
    let end_wake = signals.sender(silica_rt::END)?;

    let available_lines = device.lines.end.saturating_sub(device.lines.start).min(u32::from(u16::MAX)) as u16;
    let msix_vectors = device.config().msix().map_or(0, |m| m.vectors).min(available_lines);
    let control_irq = Interrupt::bind_to(&device, 0, signals.sender(CONTROL_IRQ)?)?;
    #[cfg(feature = "harness")]
    inject::interrupts(signals.sender(CONTROL_IRQ)?);

    let (cursor_vector, cursor_irq) =
        if msix_vectors >= 2 { (1u16, Some(Interrupt::bind_to(&device, 1, signals.sender(CURSOR_IRQ)?)?)) } else { (0u16, None) };
    let config_vector = if msix_vectors >= 3 { Transport::config_vector(&device, 2) } else { 0 };
    let config_irq = if config_vector >= 2 && config_vector < msix_vectors {
        Some(Interrupt::bind_to(&device, config_vector, signals.sender(CONFIG_IRQ)?)?)
    } else {
        None
    };
    let config_shared = config_irq.is_none();

    let mut controlq = transport.queue(&dma, 0, CONTROL_QUEUE_SIZE, 4, Some(0))?;
    let mut cursorq = transport.queue(&dma, 1, CURSOR_QUEUE_SIZE, 1, Some(cursor_vector))?;
    transport.config_interrupt(if config_shared { 0 } else { config_vector })?;

    // Enable kernel watched interrupts on dedicated (non-shared) MSI-X vectors.
    if !config_shared && cursor_irq.is_some() {
        let _ = controlq.watch(&control_irq);
    }
    if let Some(ref cirq) = cursor_irq {
        let _ = cursorq.watch(cirq);
    }

    let cmd_buf = dma.memory(12, false)?;
    let resp_buf = dma.memory(12, true)?;
    let cursor_cmd_buf = dma.memory(12, false)?;

    transport.start();

    let mut gpu = Gpu {
        transport,
        dma,
        controlq,
        cursorq,
        signals,
        end_wake,
        end_requested: false,
        _control_irq: control_irq,
        _cursor_irq: cursor_irq,
        _config_irq: config_irq,
        config_shared,
        config_wake,
        num_scanouts,
        mode_notes: core::array::from_fn(|_| None),
        display_pending: false,
        cmd_buf,
        resp_buf,
        cursor_cmd_buf,
        next_token: 0,
        present_pool: PresentPool::new(),
        outputs: Vec::new(),
        idl_outputs: Vec::new(),
        caller: 0,
    };

    let info_resp = gpu.get_display_info()?;
    let table = OutputTable::from_display_info(&info_resp, num_scanouts).map_err(proto_to_device)?;

    gpu.outputs.try_reserve_exact(table.len()).map_err(|_| sys::Error::NoMemory)?;
    gpu.idl_outputs.try_reserve_exact(table.len()).map_err(|_| sys::Error::NoMemory)?;

    gpu.rebuild(&table.iter().copied().collect::<Vec<_>>())?;

    if gpu.end_requested {
        gpu.shutdown();
    }

    println!(
        "virtio-gpu: {} output(s), zero-copy IOMMU backing, DMA {}",
        gpu.outputs.len(),
        if gpu.dma.confined() { "confined by the IOMMU" } else { "not confined" },
    );
    for o in &gpu.idl_outputs {
        println!("virtio-gpu: output {}: {}x{} at ({}, {})", o.id, o.mode.width, o.mode.height, o.x, o.y);
    }

    let listen = gpu.signals.listen();
    serve_events(granted(grant::SERVICE), listen, &mut gpu)
}
