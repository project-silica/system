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
use silica_driver::pci::CAP_VENDOR;
use silica_driver::virtio::{Buffer, F_RING_EVENT_IDX, Queue, Transport};
use silica_driver::{BarPool, Device, DeviceError, framebuffer, grant, granted, io_limit};
use silica_idl_rt::{Array, CapList};
use silica_protocols::device::manager as dev_mgr;
use silica_protocols::display::device::{
    self, AttachOutputReply, AttachReply, Error, Format, Mode, ModeReply, Output, OutputsReply, PresentOutputReply, PresentReply, Rect,
    SetCursorReply,
};
use silica_protocols::gpu::buffer as gpu_buf;
use silica_protocols::gpu::context as gpu_ctx;
use silica_protocols::gpu::device as gpu_dev;
use silica_protocols::gpu::fence as gpu_fence;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem;
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};
use virtio_gpu::gpu3d::{
    self, BLOB_FLAG_MAPPABLE, BLOB_MEM_GUEST, BLOB_MEM_HOST3D, BLOB_MEM_HOST3D_GUEST, BlobCreateSpec, Box3d as GpuBox3d,
    CFG_BLOB_ALIGNMENT, CMD_SUBMIT_3D_HDR_LEN, F_BLOB_ALIGNMENT, F_CONTEXT_INIT, F_EDID, F_RESOURCE_BLOB, F_VIRGL, Gpu3dError, Gpu3dState,
    MAX_CAPSET_BYTES, MAX_CAPSETS, MAX_CONTEXTS_PER_CLIENT, MAX_SINGLE_BUFFER_BYTES, RESP_CAPSET_INFO_LEN, RESP_EDID_LEN,
    RESP_MAP_INFO_LEN, Resource3dSpec, SHM_ID_HOST_VISIBLE, TeardownPlan, VIRTIO_PCI_CAP_SHM, WANTED_3D_FEATURES, decode_capset,
    decode_capset_info, decode_edid, decode_map_info, encode_ctx_attach_resource, encode_ctx_create, encode_ctx_destroy,
    encode_ctx_detach_resource, encode_get_capset, encode_get_capset_info, encode_get_edid, encode_resource_create_3d,
    encode_resource_create_blob, encode_resource_map_blob, encode_resource_unmap_blob, encode_submit_3d_hdr, encode_transfer_3d,
    parse_edid_preferred_mode,
};
use virtio_gpu::{
    ADMIN_BUF_LEN, ADMIN_BUF_OFFSET, ADMIN_MAX_BACKING_ENTRIES, CFG_EVENTS_CLEAR, CFG_EVENTS_READ, CFG_MIN_LEN, CFG_NUM_CAPSETS,
    CFG_NUM_SCANOUTS, CTRL_HDR_LEN, CURSOR_BYTES, CURSOR_CMD_LEN, CURSOR_HEIGHT, CURSOR_WIDTH, CompletedPresent, CursorAction, CursorPos,
    DisplayInfo, FORMAT_B8G8R8A8_UNORM, FORMAT_B8G8R8X8_UNORM, GpuRect, MemEntry, OutputDesc, OutputTable, PresentPool, ProtoError,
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
/// Signal bit for kernel `CapNotice` revoking a delegated `silica.gpu.Device` grant.
const SIG_GPU_GRANT_REVOKED: u64 = 1 << 4;

/// Badge tags routing `silica.gpu.*` protocols alongside `silica.display.Device` on `SERVICE`.
const BADGE_TAG_SHIFT: u32 = 56;
const BADGE_TAG_GPU_DEV: u64 = 1;
const BADGE_TAG_GPU_CTX: u64 = 2;
const BADGE_TAG_GPU_BUF: u64 = 3;
const BADGE_TAG_GPU_FENCE: u64 = 4;
/// On a buffer's capability: it is one that was exported, to use the buffer
/// and not to do with it what its owner may.
const BADGE_BUF_EXPORTED: u64 = 1 << 55;
/// What of the badge names the object: a number no other object ever has.
const BADGE_OBJECT: u64 = BADGE_BUF_EXPORTED - 1;

const fn badge(tag: u64, object: u64) -> u64 {
    tag << BADGE_TAG_SHIFT | object
}

fn derive_service_cap(badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    let rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
    if sys::cap_derive(slots::SPACE, slot, granted(grant::SERVICE), rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn derive_frame_handle(src: Cap, rights: Rights) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, 0).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

fn watch_gpu_cap(watched: Cap, listen: Cap) -> Option<Handle> {
    let slot = free_slot()?;
    let notice = Handle::new(Cap(slot));
    if sys::cap_notice(watched, listen, notice.cap(), SIG_GPU_GRANT_REVOKED).is_err() {
        return None;
    }
    Some(notice)
}

/// Guest backing Frame + IOMMU mapping kept alive while a 3D/blob resource exists.
struct ResBacking3d {
    res_id: u32,
    frame: Handle,
    shared: Shared,
}

/// Active `CapNotice` watch for one delegated `silica.gpu.Device` client.
struct GpuWatch {
    delegation_id: u32,
    watch_cap: Handle,
    _notice: Handle,
}

/// In-flight async fenced `CMD_SUBMIT_3D` descriptor tracked on `controlq`.
struct PendingSubmit3d {
    token: u64,
    delegation_id: u32,
    ctx_id: u32,
    ring_idx: u8,
    fence_seq: u64,
    _hdr_dma: DmaMemory,
    _resp_dma: DmaMemory,
    _cmd_dma: Option<DmaMemory>,
    cmd_shared: Option<(Handle, Shared)>,
}

/// Client `Notification` registered to fire when fence `seq` completes on hardware.
struct FenceNotify {
    seq: u64,
    notify: Handle,
}

/// Desired virtqueue sizes (power of two; clamped to device offered size).
const CONTROL_QUEUE_SIZE: u16 = 64;
const CURSOR_QUEUE_SIZE: u16 = 32;
/// Fenced submissions in `controlq` at a time, of three descriptors each: of
/// one client, and of all.
const MAX_FENCED_PER_CLIENT: usize = 4;
const MAX_FENCED_SUBMITS: usize = 12;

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
    /// Whether `desc.scanout_id` is currently bound to a resource via `SET_SCANOUT`.
    scanout_bound: bool,
    /// Resource ID currently bound to `desc.scanout_id` (either `resource_id` for
    /// compositor scanout or an imported GPU `res_id` during direct scanout).
    active_scanout_res: u32,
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
    /// 3D / Venus / Blob capability-isolated state machine.
    gpu3d: Gpu3dState,
    gpu3d_shm_pool: Option<BarPool>,
    gpu3d_shm_bar_off: u64,
    gpu3d_vendor: u32,
    gpu3d_device: u32,
    gpu3d_published_id: Option<u32>,
    gpu3d_bus: Option<dev_mgr::Client<Channel, Handle>>,
    gpu3d_root_ep: Option<Handle>,
    gpu3d_watches: Vec<GpuWatch>,
    gpu3d_res_backing: Vec<ResBacking3d>,
    gpu3d_pending_submits: Vec<PendingSubmit3d>,
    gpu3d_fence_notifies: Vec<FenceNotify>,
    gpu3d_capset_buf: Vec<u8>,
    gpu3d_idl_capsets: Vec<gpu_dev::CapsetInfo>,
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
                active_scanout_res: 0,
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
            if let Some(pos) = self.gpu3d_pending_submits.iter().position(|p| p.token == tok) {
                let pending = self.gpu3d_pending_submits.remove(pos);
                let resp_mmio = pending._resp_dma.shared();
                let mut hdr_raw = [0u8; CTRL_HDR_LEN];
                resp_mmio.read_bytes(0, &mut hdr_raw);
                if let Some((_h, sh)) = pending.cmd_shared {
                    self.dma.unshare(sh);
                }
                let ok = decode_nodata_resp(&hdr_raw).is_ok();
                let complete = self.gpu3d.complete_fence(pending.ctx_id, pending.ring_idx, pending.fence_seq, ok);
                self.fire_fence_notifies(&complete);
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

    /// Submit one synchronous `controlq` command and copy up to `resp_out.len()` reply bytes.
    fn control_cmd_resp(&mut self, cmd: &[u8], resp_out: &mut [u8], timeout_ns: u64, what: &'static str) -> Result<usize, DeviceError> {
        if cmd.len() > ADMIN_BUF_LEN || resp_out.len() > ADMIN_BUF_LEN || resp_out.len() < CTRL_HDR_LEN {
            return Err(DeviceError::Protocol("virtio-gpu admin command/response exceeds buffer"));
        }
        if self.controlq.room() < 2 {
            self.wait_present_until(|g| g.controlq.room() >= 2, timeout_ns, what)?;
        }
        let cmd_mmio = self.cmd_buf.shared();
        let resp_mmio = self.resp_buf.shared();
        cmd_mmio.write_bytes(ADMIN_BUF_OFFSET, cmd);
        let zero_len = resp_out.len().min(CTRL_HDR_LEN);
        resp_mmio.write_bytes(ADMIN_BUF_OFFSET, &[0u8; CTRL_HDR_LEN][..zero_len]);

        let token = self.alloc_token();
        let bufs = [
            Buffer { address: self.cmd_buf.device_address() + ADMIN_BUF_OFFSET as u64, len: cmd.len() as u32, device_writes: false },
            Buffer { address: self.resp_buf.device_address() + ADMIN_BUF_OFFSET as u64, len: resp_out.len() as u32, device_writes: true },
        ];
        self.controlq.add(&bufs, token).map_err(|_| DeviceError::Protocol("controlq unexpectedly full"))?;
        self.controlq.notify();

        let written = self.wait_admin_token(token, timeout_ns, what)? as usize;
        if written < CTRL_HDR_LEN {
            return Err(DeviceError::Protocol("short control response"));
        }
        let copy_len = written.min(resp_out.len());
        resp_mmio.read_bytes(ADMIN_BUF_OFFSET, &mut resp_out[..copy_len]);
        Ok(copy_len)
    }

    fn fire_fence_notifies(&mut self, fences: &[u64]) {
        self.gpu3d_fence_notifies.retain(|entry| {
            let complete = fences.contains(&entry.seq);
            if complete {
                let _ = sys::signal(entry.notify.cap());
            }
            !complete
        });
    }

    /// A new fence for a submission, and the client's capability to it.
    fn fence_for(&mut self, client: u32, ctx_id: u32, ring_idx: u8) -> Result<(u64, Handle), gpu_ctx::Error> {
        let seq = self.gpu3d.alloc_fence(client, ctx_id, ring_idx).map_err(map_ctx_err)?;
        let Some(cap) = derive_service_cap(badge(BADGE_TAG_GPU_FENCE, seq)) else {
            let _ = self.gpu3d.destroy_fence(seq);
            return Err(gpu_ctx::Error::OutOfMemory);
        };
        Ok((seq, cap))
    }

    /// Signal `notify` when fence `seq` completes, in place of what was
    /// given for it before: one is kept for each fence.
    fn notify_fence(&mut self, seq: u64, notify: Handle) {
        self.gpu3d_fence_notifies.retain(|n| n.seq != seq);
        self.gpu3d_fence_notifies.push(FenceNotify { seq, notify });
    }

    /// A capability for a client to its resource `res_id`, or to what it
    /// `exported` of it.
    fn buffer_cap(&self, res_id: u32, exported: bool) -> Option<Handle> {
        let serial = self.gpu3d.resource(res_id).ok()?.serial;
        derive_service_cap(badge(BADGE_TAG_GPU_BUF, serial) | if exported { BADGE_BUF_EXPORTED } else { 0 })
    }

    /// The owner and number of the buffer the caller has, if it is its own.
    fn own_buffer(&self) -> Result<(u32, u32), gpu_buf::Error> {
        if self.caller & BADGE_BUF_EXPORTED != 0 {
            return Err(gpu_buf::Error::Refused);
        }
        self.gpu3d.resource_of(self.caller & BADGE_OBJECT).map_err(map_buf_err)
    }

    /// The frame of the GPU's window that shows host resource `res_id` of
    /// `owner`, placed there by the device unless it already is. Nothing of
    /// the window stays taken when it fails.
    fn map_window(&mut self, owner: u32, res_id: u32) -> Result<Cap, gpu_buf::Error> {
        let (at, len, placed) = self.gpu3d.map_host_blob(owner, res_id).map_err(map_buf_err)?;
        let frame = self.place_in_window(res_id, at, len, placed);
        if frame.is_err() && placed {
            let _ = self.unmap_window(owner, res_id);
        }
        frame
    }

    fn place_in_window(&mut self, res_id: u32, at: u64, len: u64, placed: bool) -> Result<Cap, gpu_buf::Error> {
        if placed {
            let cmd = encode_resource_map_blob(res_id, at);
            let mut raw = [0u8; RESP_MAP_INFO_LEN];
            let written = self
                .control_cmd_resp(&cmd, &mut raw, io_limit(CMD_TIMEOUT_NS), "RESOURCE_MAP_BLOB")
                .map_err(|_| gpu_buf::Error::Hardware)?;
            let cache = decode_map_info(&raw[..written]).map_err(|_| gpu_buf::Error::Hardware)?;
            self.gpu3d.set_resource_map_cache(res_id, cache);
        }
        let cached = self.gpu3d.resource(res_id).map_err(map_buf_err)?.map_cache == gpu3d::MAP_CACHE_CACHED;
        if !len.is_power_of_two() {
            return Err(gpu_buf::Error::Hardware);
        }
        let at = self.gpu3d_shm_bar_off.checked_add(at).ok_or(gpu_buf::Error::Hardware)?;
        let pool = self.gpu3d_shm_pool.as_mut().ok_or(gpu_buf::Error::Unsupported)?;
        pool.frame(at, len.trailing_zeros() as u8, cached).map_err(|_| gpu_buf::Error::Hardware)
    }

    /// Take host resource `res_id` out of the GPU's window, and out of every
    /// program that mapped it.
    fn unmap_window(&mut self, caller: u32, res_id: u32) -> Result<(), gpu_buf::Error> {
        let Some((at, len)) = self.gpu3d.unmap_host_blob(caller, res_id).map_err(map_buf_err)? else { return Ok(()) };
        if let Some(pool) = self.gpu3d_shm_pool.as_mut() {
            pool.release(self.gpu3d_shm_bar_off.saturating_add(at), len.trailing_zeros() as u8);
        }
        let cmd = encode_resource_unmap_blob(res_id);
        let _ = self.control_nodata(&cmd, io_limit(CMD_TIMEOUT_NS), "RESOURCE_UNMAP_BLOB");
        Ok(())
    }

    fn execute_teardown(&mut self, plan: TeardownPlan, timeout_ns: u64) {
        if let Some(ref mut pool) = self.gpu3d_shm_pool {
            for (shm_off, shm_len) in plan.unmap_shm_ranges {
                if shm_len.is_power_of_two() && shm_len >= 4096 {
                    let bits = shm_len.trailing_zeros() as u8;
                    pool.release(self.gpu3d_shm_bar_off.saturating_add(shm_off), bits);
                }
            }
        }
        for res_id in plan.unmap_res_ids {
            let cmd = encode_resource_unmap_blob(res_id);
            let _ = self.control_nodata(&cmd, timeout_ns, "RESOURCE_UNMAP_BLOB");
        }
        for (ctx_id, res_id) in plan.detach_pairs {
            let cmd = encode_ctx_detach_resource(ctx_id, res_id);
            let _ = self.control_nodata(&cmd, timeout_ns, "CTX_DETACH_RESOURCE");
        }
        for res_id in plan.unref_res_ids {
            let cmd = encode_resource_unref(res_id);
            let _ = self.control_nodata(&cmd, timeout_ns, "RESOURCE_UNREF(3d)");
            if let Some(pos) = self.gpu3d_res_backing.iter().position(|b| b.res_id == res_id) {
                let b = self.gpu3d_res_backing.remove(pos);
                self.dma.unshare(b.shared);
            }
        }
        for ctx_id in plan.destroy_ctx_ids {
            let cmd = encode_ctx_destroy(ctx_id);
            let _ = self.control_nodata(&cmd, timeout_ns, "CTX_DESTROY");
        }
        if !plan.cancelled_fences.is_empty() {
            self.gpu3d_fence_notifies.retain(|n| !plan.cancelled_fences.contains(&n.seq));
        }
    }

    fn check_revoked_gpu_watches(&mut self) {
        let mut revoked_ids = Vec::new();
        self.gpu3d_watches.retain(|w| {
            let alive = matches!(sys::inspect_slot(slots::SPACE, w.watch_cap.cap().0), Ok(Some(_)));
            if !alive {
                revoked_ids.push(w.delegation_id);
            }
            alive
        });
        for del_id in revoked_ids {
            let plan = self.gpu3d.revoke_delegation(del_id);
            self.execute_teardown(plan, SHUTDOWN_TIMEOUT_NS);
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
        if let Some(pub_id) = self.gpu3d_published_id.take()
            && let Some(bus) = self.gpu3d_bus.as_mut()
        {
            let _ = bus.unpublish(pub_id);
        }
        if let Some(root_ep) = self.gpu3d_root_ep.take() {
            let _ = root_ep.revoke();
        }
        let all_dels: Vec<u32> = self.gpu3d_watches.drain(..).map(|w| w.delegation_id).collect();
        for del_id in all_dels {
            let plan = self.gpu3d.revoke_delegation(del_id);
            self.execute_teardown(plan, SHUTDOWN_TIMEOUT_NS);
        }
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
                out.active_scanout_res = res_id;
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
        out.active_scanout_res = res_id;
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
        let (mode_w, mode_h, resource_id, frame_bytes, scanout_id, active_res) =
            (out.desc.width, out.desc.height, out.resource_id, out.frame_bytes, out.desc.scanout_id, out.active_scanout_res);
        let non_empty = validate_present(mode_w, mode_h, gpu_rect, offset, stride, frame_bytes as u64).map_err(|_| Error::Outside)?;
        if !non_empty {
            if let Some(n) = done {
                let _ = sys::signal(n.cap());
            }
            return Ok(PresentOutputReply {});
        }
        if active_res != resource_id {
            let full = GpuRect { x: 0, y: 0, width: mode_w, height: mode_h };
            let scanout = encode_set_scanout(full, scanout_id, resource_id);
            if let Err(e) = self.control_nodata(&scanout, io_limit(CMD_TIMEOUT_NS), "SET_SCANOUT") {
                self.give_up(e);
            }
            self.outputs[idx].active_scanout_res = resource_id;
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

    fn present_gpu(&mut self, output: u32, res_id: u32, rect: Rect, done: Option<Handle>) -> Result<device::PresentGpuReply, Error> {
        let idx = output as usize;
        let Some(out) = self.outputs.get(idx) else {
            return Err(Error::NoSuchOutput);
        };
        if !out.scanout_bound || out.attached.is_none() || self.caller != out.attacher {
            return Err(Error::NotAttached);
        }
        let (mode_w, mode_h, scanout_id, active_res) = (out.desc.width, out.desc.height, out.desc.scanout_id, out.active_scanout_res);
        // Validate that `res_id` is a live GPU resource covering this output's scanout mode.
        let r = self.gpu3d.resource(res_id).map_err(|_| Error::BadMemory)?;
        if r.width < mode_w || r.height < mode_h {
            return Err(Error::Outside);
        }
        if rect.x.checked_add(rect.width).is_none_or(|e| e > mode_w) || rect.y.checked_add(rect.height).is_none_or(|e| e > mode_h) {
            return Err(Error::Outside);
        }
        let gpu_rect = if rect.width == 0 || rect.height == 0 {
            GpuRect { x: 0, y: 0, width: mode_w, height: mode_h }
        } else {
            GpuRect { x: rect.x, y: rect.y, width: rect.width, height: rect.height }
        };
        if active_res != res_id {
            let full = GpuRect { x: 0, y: 0, width: mode_w, height: mode_h };
            let scanout = encode_set_scanout(full, scanout_id, res_id);
            if let Err(e) = self.control_nodata(&scanout, io_limit(CMD_TIMEOUT_NS), "SET_SCANOUT direct GPU") {
                self.give_up(e);
            }
            self.outputs[idx].active_scanout_res = res_id;
        }
        let flush = encode_resource_flush(gpu_rect, res_id);
        if let Err(e) = self.control_nodata(&flush, io_limit(CMD_TIMEOUT_NS), "RESOURCE_FLUSH direct GPU") {
            self.give_up(e);
        }
        if let Some(n) = done {
            let _ = sys::signal(n.cap());
        }
        Ok(device::PresentGpuReply {})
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

fn map_dev_err(e: Gpu3dError) -> gpu_dev::Error {
    match e {
        Gpu3dError::Refused => gpu_dev::Error::Refused,
        Gpu3dError::InvalidArg => gpu_dev::Error::InvalidArg,
        Gpu3dError::OutOfMemory => gpu_dev::Error::OutOfMemory,
        Gpu3dError::Unsupported => gpu_dev::Error::Unsupported,
        Gpu3dError::Destroyed => gpu_dev::Error::Refused,
        Gpu3dError::Busy => gpu_dev::Error::Busy,
        Gpu3dError::Hardware => gpu_dev::Error::Hardware,
    }
}

fn map_ctx_err(e: Gpu3dError) -> gpu_ctx::Error {
    match e {
        Gpu3dError::Refused => gpu_ctx::Error::Refused,
        Gpu3dError::InvalidArg => gpu_ctx::Error::InvalidArg,
        Gpu3dError::OutOfMemory => gpu_ctx::Error::OutOfMemory,
        Gpu3dError::Unsupported => gpu_ctx::Error::Unsupported,
        Gpu3dError::Destroyed => gpu_ctx::Error::Destroyed,
        Gpu3dError::Busy => gpu_ctx::Error::OutOfMemory,
        Gpu3dError::Hardware => gpu_ctx::Error::Hardware,
    }
}

fn map_buf_err(e: Gpu3dError) -> gpu_buf::Error {
    match e {
        Gpu3dError::Refused => gpu_buf::Error::Refused,
        Gpu3dError::InvalidArg => gpu_buf::Error::InvalidArg,
        Gpu3dError::OutOfMemory => gpu_buf::Error::Hardware,
        Gpu3dError::Unsupported => gpu_buf::Error::Unsupported,
        Gpu3dError::Destroyed => gpu_buf::Error::Destroyed,
        Gpu3dError::Busy => gpu_buf::Error::Hardware,
        Gpu3dError::Hardware => gpu_buf::Error::Hardware,
    }
}

fn map_fence_err(e: Gpu3dError) -> gpu_fence::Error {
    match e {
        Gpu3dError::Destroyed | Gpu3dError::Refused => gpu_fence::Error::Destroyed,
        Gpu3dError::InvalidArg => gpu_fence::Error::InvalidArg,
        _ => gpu_fence::Error::Hardware,
    }
}

impl gpu_dev::Server<Handle> for Gpu {
    fn info<'a>(&'a mut self) -> gpu_dev::InfoReply<'a> {
        let name = if self.gpu3d.supports_venus {
            "virtio-gpu-venus"
        } else if self.gpu3d.supports_3d {
            "virtio-gpu-3d"
        } else {
            "virtio-gpu-2d"
        };
        gpu_dev::InfoReply {
            info: gpu_dev::DeviceInfo {
                name,
                vendor_id: self.gpu3d_vendor,
                device_id: self.gpu3d_device,
                supports_3d: self.gpu3d.supports_3d,
                supports_blob: self.gpu3d.supports_blob,
                supports_venus: self.gpu3d.supports_venus,
                supports_context_init: self.gpu3d.supports_context_init,
                supports_edid: self.gpu3d.supports_edid,
                max_contexts_per_client: MAX_CONTEXTS_PER_CLIENT,
                max_buffer_bytes: MAX_SINGLE_BUFFER_BYTES,
                host_visible_bytes: self.gpu3d.shm.total(),
                blob_alignment: self.gpu3d.blob_alignment,
            },
        }
    }

    fn capsets<'a>(&'a mut self) -> gpu_dev::CapsetsReply<'a> {
        gpu_dev::CapsetsReply { capsets: Array::new(&self.gpu3d_idl_capsets) }
    }

    fn get_capset<'a>(&'a mut self, capset_id: u32, capset_version: u32) -> Result<gpu_dev::GetCapsetReply<'a>, gpu_dev::Error> {
        let Some(info) = self.gpu3d.capsets.iter().find(|c| c.capset_id == capset_id).copied() else {
            return Err(gpu_dev::Error::Unsupported);
        };
        if capset_version > info.max_version {
            return Err(gpu_dev::Error::InvalidArg);
        }
        let want = (info.max_size as usize).min(MAX_CAPSET_BYTES);
        let cmd = encode_get_capset(capset_id, capset_version);
        let mut raw = [0u8; CTRL_HDR_LEN + MAX_CAPSET_BYTES];
        let resp_len = CTRL_HDR_LEN + want;
        let written = self
            .control_cmd_resp(&cmd, &mut raw[..resp_len], io_limit(CMD_TIMEOUT_NS), "GET_CAPSET")
            .map_err(|_| gpu_dev::Error::Hardware)?;
        let data = decode_capset(&raw[..written], want).map_err(|_| gpu_dev::Error::Hardware)?;
        self.gpu3d_capset_buf.clear();
        self.gpu3d_capset_buf.extend_from_slice(data);
        Ok(gpu_dev::GetCapsetReply { data: &self.gpu3d_capset_buf })
    }

    fn create_context<'a>(
        &'a mut self,
        capset_id: u32,
        _flags: u32,
        name: &'a str,
    ) -> Result<gpu_dev::CreateContextReply<Handle>, gpu_dev::Error> {
        let del_id = (self.caller & BADGE_OBJECT) as u32;
        let ctx_id = self.gpu3d.create_context(del_id, capset_id).map_err(map_dev_err)?;
        let cmd = encode_ctx_create(ctx_id, capset_id, self.gpu3d.supports_context_init, name);
        if self.control_nodata(&cmd, io_limit(CMD_TIMEOUT_NS), "CTX_CREATE").is_err() {
            let _ = self.gpu3d.destroy_context(del_id, ctx_id);
            return Err(gpu_dev::Error::Hardware);
        }
        let serial = self.gpu3d.check_context(del_id, ctx_id).map_err(map_dev_err)?.serial;
        let Some(ep) = derive_service_cap(badge(BADGE_TAG_GPU_CTX, serial)) else {
            let plan = self.gpu3d.destroy_context(del_id, ctx_id).unwrap_or_default();
            self.execute_teardown(plan, SHUTDOWN_TIMEOUT_NS);
            return Err(gpu_dev::Error::OutOfMemory);
        };
        Ok(gpu_dev::CreateContextReply { context: ep })
    }

    fn delegate(&mut self, watch: Handle, mem_budget_bytes: u64) -> Result<gpu_dev::DelegateReply<Handle>, gpu_dev::Error> {
        let caller_del = (self.caller & BADGE_OBJECT) as u32;
        let valid_watch = matches!(sys::inspect_slot(slots::SPACE, watch.cap().0), Ok(Some(s)) if s.ty == ObjectType::Notification);
        if !valid_watch {
            return Err(gpu_dev::Error::BadMemory);
        }
        let del_id = self.gpu3d.create_delegation(caller_del, mem_budget_bytes).map_err(map_dev_err)?;
        let listen = self.signals.listen();
        let Some(notice) = watch_gpu_cap(watch.cap(), listen) else {
            let _ = self.gpu3d.revoke_delegation(del_id);
            return Err(gpu_dev::Error::OutOfMemory);
        };
        let Some(ep) = derive_service_cap(badge(BADGE_TAG_GPU_DEV, del_id.into())) else {
            let _ = self.gpu3d.revoke_delegation(del_id);
            return Err(gpu_dev::Error::OutOfMemory);
        };
        self.gpu3d_watches.push(GpuWatch { delegation_id: del_id, watch_cap: watch, _notice: notice });
        Ok(gpu_dev::DelegateReply { device: ep })
    }
}

impl gpu_ctx::Server<Handle> for Gpu {
    fn create_blob(
        &mut self,
        size: u64,
        blob_id: u64,
        blob_mem: gpu_ctx::BlobMem,
        blob_flags: u32,
        backing: Option<Handle>,
    ) -> Result<gpu_ctx::CreateBlobReply<Handle>, gpu_ctx::Error> {
        if !self.gpu3d.supports_blob {
            return Err(gpu_ctx::Error::Unsupported);
        }
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let bm = match blob_mem {
            gpu_ctx::BlobMem::Guest => BLOB_MEM_GUEST,
            gpu_ctx::BlobMem::Host3d => BLOB_MEM_HOST3D,
            gpu_ctx::BlobMem::Host3dGuest => BLOB_MEM_HOST3D_GUEST,
            _ => return Err(gpu_ctx::Error::InvalidArg),
        };
        let needs_backing = matches!(bm, BLOB_MEM_GUEST | BLOB_MEM_HOST3D_GUEST);

        let mut shared_opt: Option<(Handle, Shared)> = None;
        let mut entries = [MemEntry::default(); 8];
        let mut entry_count = 0usize;

        if needs_backing {
            let frame = backing.ok_or(gpu_ctx::Error::BadMemory)?;
            let bits = match sys::inspect_slot(slots::SPACE, frame.cap().0) {
                Ok(Some(s))
                    if s.ty == ObjectType::Frame
                        && (s.rights.0 & Rights::READ.0) != 0
                        && 1u64.checked_shl(s.bits as u32).is_some_and(|n| n >= size) =>
                {
                    s.bits
                }
                _ => return Err(gpu_ctx::Error::BadMemory),
            };
            let writable = (s_rights(frame.cap()) & Rights::WRITE.0) != 0;
            let shared = self.dma.share(frame.cap(), bits, writable).map_err(|_| gpu_ctx::Error::BadMemory)?;
            let frame_bytes = 1usize << bits;
            let cnt = match build_zero_copy_entries(shared.address, frame_bytes, size as usize, &mut entries) {
                Ok((c, _)) => c,
                Err(_) => {
                    self.dma.unshare(shared);
                    return Err(gpu_ctx::Error::BadMemory);
                }
            };
            entry_count = cnt;
            shared_opt = Some((frame, shared));
        }

        let res_id = match self.gpu3d.alloc_resource(del_id, ctx_id, size, blob_id, bm, blob_flags, 0, 0, 0, 0) {
            Ok(id) => id,
            Err(e) => {
                if let Some((_, sh)) = shared_opt {
                    self.dma.unshare(sh);
                }
                return Err(map_ctx_err(e));
            }
        };

        let spec = BlobCreateSpec { ctx_id, resource_id: res_id, blob_mem: bm, blob_flags, blob_id, size };
        let mut wire = [0u8; gpu3d::RESOURCE_CREATE_BLOB_HDR_LEN + 8 * virtio_gpu::MEM_ENTRY_LEN];
        let n = match encode_resource_create_blob(&spec, &entries[..entry_count], &mut wire) {
            Ok(n) => n,
            Err(_) => {
                self.gpu3d.rollback_resource(res_id);
                if let Some((_, sh)) = shared_opt {
                    self.dma.unshare(sh);
                }
                return Err(gpu_ctx::Error::InvalidArg);
            }
        };
        if self.control_nodata(&wire[..n], io_limit(CMD_TIMEOUT_NS), "RESOURCE_CREATE_BLOB").is_err() {
            self.gpu3d.rollback_resource(res_id);
            if let Some((_, sh)) = shared_opt {
                self.dma.unshare(sh);
            }
            return Err(gpu_ctx::Error::Hardware);
        }
        let attach = encode_ctx_attach_resource(ctx_id, res_id);
        let _ = self.control_nodata(&attach, io_limit(CMD_TIMEOUT_NS), "CTX_ATTACH_RESOURCE");

        let Some(ep) = self.buffer_cap(res_id, false) else {
            let plan = self.gpu3d.destroy_resource(del_id, res_id).unwrap_or_default();
            self.execute_teardown(plan, SHUTDOWN_TIMEOUT_NS);
            if let Some((_, sh)) = shared_opt {
                self.dma.unshare(sh);
            }
            return Err(gpu_ctx::Error::OutOfMemory);
        };
        if let Some((frame, shared)) = shared_opt {
            self.gpu3d_res_backing.push(ResBacking3d { res_id, frame, shared });
        }
        Ok(gpu_ctx::CreateBlobReply { buffer: ep, res_id })
    }

    #[allow(clippy::too_many_arguments)]
    fn create_resource_3d(
        &mut self,
        target: u32,
        format: u32,
        bind: u32,
        width: u32,
        height: u32,
        depth: u32,
        array_size: u32,
        last_level: u32,
        nr_samples: u32,
        flags: u32,
        backing: Option<Handle>,
    ) -> Result<gpu_ctx::CreateResource3dReply<Handle>, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        if width == 0 || height == 0 || depth == 0 || width > virtio_gpu::MAX_DIM || height > virtio_gpu::MAX_DIM {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        let stride = width.saturating_mul(4);
        let est_size = u64::from(stride).saturating_mul(u64::from(height)).saturating_mul(u64::from(depth)).max(4096);
        let res_id = self
            .gpu3d
            .alloc_resource(del_id, ctx_id, est_size, 0, 0, BLOB_FLAG_MAPPABLE, width, height, stride, format)
            .map_err(map_ctx_err)?;

        let spec =
            Resource3dSpec { resource_id: res_id, target, format, bind, width, height, depth, array_size, last_level, nr_samples, flags };
        let cmd = encode_resource_create_3d(&spec);
        if self.control_nodata(&cmd, io_limit(CMD_TIMEOUT_NS), "RESOURCE_CREATE_3D").is_err() {
            self.gpu3d.rollback_resource(res_id);
            return Err(gpu_ctx::Error::Hardware);
        }
        if let Some(frame) = backing {
            let bits = match sys::inspect_slot(slots::SPACE, frame.cap().0) {
                Ok(Some(s)) if s.ty == ObjectType::Frame && (s.rights.0 & Rights::READ.0) != 0 => s.bits,
                _ => {
                    let plan = self.gpu3d.destroy_resource(del_id, res_id).unwrap_or_default();
                    self.execute_teardown(plan, SHUTDOWN_TIMEOUT_NS);
                    return Err(gpu_ctx::Error::BadMemory);
                }
            };
            let writable = (s_rights(frame.cap()) & Rights::WRITE.0) != 0;
            if let Ok(shared) = self.dma.share(frame.cap(), bits, writable) {
                let mut entries = [MemEntry::default(); 8];
                let frame_bytes = 1usize << bits;
                if let Ok((cnt, _)) = build_zero_copy_entries(shared.address, frame_bytes, frame_bytes, &mut entries)
                    && self.attach_resource_backing(res_id, &entries[..cnt]).is_ok()
                {
                    self.gpu3d_res_backing.push(ResBacking3d { res_id, frame, shared });
                } else {
                    self.dma.unshare(shared);
                }
            }
        }
        let attach = encode_ctx_attach_resource(ctx_id, res_id);
        let _ = self.control_nodata(&attach, io_limit(CMD_TIMEOUT_NS), "CTX_ATTACH_RESOURCE");
        let Some(ep) = self.buffer_cap(res_id, false) else {
            let plan = self.gpu3d.destroy_resource(del_id, res_id).unwrap_or_default();
            self.execute_teardown(plan, SHUTDOWN_TIMEOUT_NS);
            return Err(gpu_ctx::Error::OutOfMemory);
        };
        Ok(gpu_ctx::CreateResource3dReply { buffer: ep, res_id })
    }

    fn attach_buffer(&mut self, buffer: Handle) -> Result<gpu_ctx::AttachBufferReply, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let self_obj = sys::inspect_slot(slots::SPACE, granted(grant::SERVICE).0).ok().flatten().map(|s| s.object);
        let buf_slot = sys::inspect_slot(slots::SPACE, buffer.cap().0).ok().flatten().ok_or(gpu_ctx::Error::InvalidArg)?;
        if buf_slot.ty != ObjectType::Endpoint || Some(buf_slot.object) != self_obj {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        if (buf_slot.badge >> BADGE_TAG_SHIFT) != BADGE_TAG_GPU_BUF {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        let (_, res_id) = self.gpu3d.resource_of(buf_slot.badge & BADGE_OBJECT).map_err(map_ctx_err)?;
        let newly_attached = self.gpu3d.attach_resource_to_ctx(del_id, ctx_id, res_id).map_err(map_ctx_err)?;
        if newly_attached {
            let cmd = encode_ctx_attach_resource(ctx_id, res_id);
            if self.control_nodata(&cmd, io_limit(CMD_TIMEOUT_NS), "CTX_ATTACH_RESOURCE").is_err() {
                self.gpu3d.detach_resource_from_ctx(ctx_id, res_id);
                return Err(gpu_ctx::Error::Hardware);
            }
        }
        Ok(gpu_ctx::AttachBufferReply { res_id })
    }

    fn submit_3d(
        &mut self,
        cmd_frame: Handle,
        offset: u32,
        len: u32,
        ring_idx: u8,
        want_fence: bool,
        notify: Option<Handle>,
    ) -> Result<gpu_ctx::Submit3dReply<Handle>, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let bits = match sys::inspect_slot(slots::SPACE, cmd_frame.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && (s.rights.0 & Rights::READ.0) != 0 => s.bits,
            _ => return Err(gpu_ctx::Error::BadMemory),
        };
        let frame_bytes = 1u64.checked_shl(bits as u32).ok_or(gpu_ctx::Error::BadMemory)?;
        self.gpu3d.validate_submit_3d(del_id, ctx_id, offset, len, frame_bytes, ring_idx).map_err(map_ctx_err)?;

        if let Some(ref n) = notify {
            let ok = matches!(
                sys::inspect_slot(slots::SPACE, n.cap().0),
                Ok(Some(s)) if s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0
            );
            if !ok {
                return Err(gpu_ctx::Error::BadMemory);
            }
        }

        if want_fence {
            // The queue is everyone's, and how long these are in it is up to
            // whoever submits them: each client has a few, and there is
            // always room for the rest.
            let pending = &self.gpu3d_pending_submits;
            if pending.len() >= MAX_FENCED_SUBMITS || pending.iter().filter(|p| p.delegation_id == del_id).count() >= MAX_FENCED_PER_CLIENT
            {
                return Err(gpu_ctx::Error::OutOfMemory);
            }
        }
        let hdr_dma = self.dma.memory(12, false).map_err(|_| gpu_ctx::Error::OutOfMemory)?;
        let resp_dma = self.dma.memory(12, true).map_err(|_| gpu_ctx::Error::OutOfMemory)?;
        resp_dma.shared().write_bytes(0, &[0u8; CTRL_HDR_LEN]);

        // Zero-copy IOMMU share of caller's command frame when possible; bounded DMA copy fallback otherwise.
        let (payload_addr, cmd_shared, cmd_dma_opt) = if let Ok(sh) = self.dma.share(cmd_frame.cap(), bits, false) {
            (sh.address + u64::from(offset), Some((cmd_frame, sh)), None)
        } else {
            let lent = mem::Lent::map(cmd_frame.cap(), bits, Rights::READ).map_err(|_| gpu_ctx::Error::BadMemory)?;
            let dma_bits = frame_bits_for((len as usize).max(4096)).ok_or(gpu_ctx::Error::InvalidArg)?;
            let buf = self.dma.memory(dma_bits, false).map_err(|_| gpu_ctx::Error::OutOfMemory)?;
            let mut tmp = [0u8; 4096];
            let mut copied = 0usize;
            while copied < len as usize {
                let chunk = ((len as usize) - copied).min(tmp.len());
                lent.region().read_bytes(offset as usize + copied, &mut tmp[..chunk]);
                buf.shared().write_bytes(copied, &tmp[..chunk]);
                copied += chunk;
            }
            let addr = buf.device_address();
            (addr, None, Some(buf))
        };

        let timeout_ns = io_limit(CMD_TIMEOUT_NS);
        if self.controlq.room() < 3 && self.wait_present_until(|g| g.controlq.room() >= 3, timeout_ns, "SUBMIT_3D room").is_err() {
            if let Some((_, sh)) = cmd_shared {
                self.dma.unshare(sh);
            }
            return Err(gpu_ctx::Error::Hardware);
        }
        let fence = match want_fence.then(|| self.fence_for(del_id, ctx_id, ring_idx)).transpose() {
            Ok(fence) => fence,
            Err(e) => {
                if let Some((_, sh)) = cmd_shared {
                    self.dma.unshare(sh);
                }
                return Err(e);
            }
        };
        hdr_dma.shared().write_bytes(0, &encode_submit_3d_hdr(ctx_id, len, fence.as_ref().map(|f| f.0), ring_idx));
        dma::write_barrier();
        let token = self.alloc_token();
        let bufs = [
            Buffer { address: hdr_dma.device_address(), len: CMD_SUBMIT_3D_HDR_LEN as u32, device_writes: false },
            Buffer { address: payload_addr, len, device_writes: false },
            Buffer { address: resp_dma.device_address(), len: CTRL_HDR_LEN as u32, device_writes: true },
        ];
        if self.controlq.add(&bufs, token).is_err() {
            if let Some((_, sh)) = cmd_shared {
                self.dma.unshare(sh);
            }
            if let Some((seq, _)) = fence {
                let _ = self.gpu3d.destroy_fence(seq);
            }
            return Err(gpu_ctx::Error::Hardware);
        }
        self.controlq.notify();

        if let Some((fseq, ep)) = fence {
            if let Some(notify) = notify {
                self.notify_fence(fseq, notify);
            }
            self.gpu3d_pending_submits.push(PendingSubmit3d {
                token,
                delegation_id: del_id,
                ctx_id,
                ring_idx,
                fence_seq: fseq,
                _hdr_dma: hdr_dma,
                _resp_dma: resp_dma,
                _cmd_dma: cmd_dma_opt,
                cmd_shared,
            });
            Ok(gpu_ctx::Submit3dReply { fence: Some(ep), fence_seq: fseq })
        } else {
            let wait_res = self.wait_admin_token(token, timeout_ns, "SUBMIT_3D");
            if let Some((_, sh)) = cmd_shared {
                self.dma.unshare(sh);
            }
            let written = wait_res.map_err(|_| gpu_ctx::Error::Hardware)?;
            if (written as usize) < CTRL_HDR_LEN {
                return Err(gpu_ctx::Error::Hardware);
            }
            let mut resp = [0u8; CTRL_HDR_LEN];
            resp_dma.shared().read_bytes(0, &mut resp);
            decode_nodata_resp(&resp).map_err(|_| gpu_ctx::Error::Hardware)?;
            Ok(gpu_ctx::Submit3dReply { fence: None, fence_seq: 0 })
        }
    }

    fn transfer_to_host_3d(
        &mut self,
        res_id: u32,
        box3d: gpu_ctx::Box3d,
        offset: u64,
        level: u32,
        stride: u32,
        layer_stride: u32,
    ) -> Result<gpu_ctx::TransferToHost3dReply, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let _ = self.gpu3d.check_context(del_id, ctx_id).map_err(map_ctx_err)?;
        let _ = self.gpu3d.check_resource_access(del_id, res_id, true).map_err(map_ctx_err)?;
        dma::write_barrier();
        let b = GpuBox3d { x: box3d.x, y: box3d.y, z: box3d.z, w: box3d.width, h: box3d.height, d: box3d.depth };
        let cmd = encode_transfer_3d(true, ctx_id, res_id, b, offset, level, stride, layer_stride);
        self.control_nodata(&cmd, io_limit(CMD_TIMEOUT_NS), "TRANSFER_TO_HOST_3D").map_err(|_| gpu_ctx::Error::Hardware)?;
        Ok(gpu_ctx::TransferToHost3dReply {})
    }

    fn transfer_from_host_3d(
        &mut self,
        res_id: u32,
        box3d: gpu_ctx::Box3d,
        offset: u64,
        level: u32,
        stride: u32,
        layer_stride: u32,
    ) -> Result<gpu_ctx::TransferFromHost3dReply, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let _ = self.gpu3d.check_context(del_id, ctx_id).map_err(map_ctx_err)?;
        let _ = self.gpu3d.check_resource_access(del_id, res_id, true).map_err(map_ctx_err)?;
        let b = GpuBox3d { x: box3d.x, y: box3d.y, z: box3d.z, w: box3d.width, h: box3d.height, d: box3d.depth };
        let cmd = encode_transfer_3d(false, ctx_id, res_id, b, offset, level, stride, layer_stride);
        self.control_nodata(&cmd, io_limit(CMD_TIMEOUT_NS), "TRANSFER_FROM_HOST_3D").map_err(|_| gpu_ctx::Error::Hardware)?;
        Ok(gpu_ctx::TransferFromHost3dReply {})
    }

    fn completed_fence(&mut self, ring_idx: u8) -> Result<gpu_ctx::CompletedFenceReply, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let _ = self.drain_controlq();
        let ctx = self.gpu3d.check_context(del_id, ctx_id).map_err(map_ctx_err)?;
        if (ring_idx as usize) >= gpu3d::MAX_FENCE_RINGS {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        Ok(gpu_ctx::CompletedFenceReply { seq: ctx.completed_fences[ring_idx as usize] })
    }

    fn destroy(&mut self) -> Result<gpu_ctx::DestroyReply, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let plan = self.gpu3d.destroy_context(del_id, ctx_id).map_err(map_ctx_err)?;
        self.execute_teardown(plan, io_limit(CMD_TIMEOUT_NS));
        Ok(gpu_ctx::DestroyReply {})
    }

    fn import_buffer(&mut self, buffer: Handle, want_frame: bool) -> Result<gpu_ctx::ImportBufferReply<Handle>, gpu_ctx::Error> {
        let (del_id, ctx_id) = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let self_obj = sys::inspect_slot(slots::SPACE, granted(grant::SERVICE).0).ok().flatten().map(|s| s.object);
        let buf_slot = sys::inspect_slot(slots::SPACE, buffer.cap().0).ok().flatten().ok_or(gpu_ctx::Error::InvalidArg)?;
        if buf_slot.ty != ObjectType::Endpoint || Some(buf_slot.object) != self_obj {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        if (buf_slot.badge >> BADGE_TAG_SHIFT) != BADGE_TAG_GPU_BUF {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        let (_, res_id) = self.gpu3d.resource_of(buf_slot.badge & BADGE_OBJECT).map_err(map_ctx_err)?;
        let newly_attached = self.gpu3d.attach_resource_to_ctx(del_id, ctx_id, res_id).map_err(map_ctx_err)?;
        if newly_attached {
            let cmd = encode_ctx_attach_resource(ctx_id, res_id);
            if self.control_nodata(&cmd, io_limit(CMD_TIMEOUT_NS), "CTX_ATTACH_RESOURCE").is_err() {
                self.gpu3d.detach_resource_from_ctx(ctx_id, res_id);
                return Err(gpu_ctx::Error::Hardware);
            }
        }
        let (size, width, height, stride, format, blob_mem, owner_del, mut map_cache) = {
            let r = self.gpu3d.resource(res_id).map_err(map_ctx_err)?;
            (r.size, r.width, r.height, r.stride, r.format, r.blob_mem, r.owner_delegation, r.map_cache)
        };
        let frame = if want_frame {
            if let Some(backing) = self.gpu3d_res_backing.iter().find(|b| b.res_id == res_id) {
                map_cache = gpu3d::MAP_CACHE_CACHED;
                Some(derive_frame_handle(backing.frame.cap(), Rights::READ).ok_or(gpu_ctx::Error::Hardware)?)
            } else if blob_mem == BLOB_MEM_HOST3D {
                let frame_cap = self.map_window(owner_del, res_id).map_err(|_| gpu_ctx::Error::Hardware)?;
                map_cache = self.gpu3d.resource(res_id).map_err(map_ctx_err)?.map_cache;
                Some(derive_frame_handle(frame_cap, Rights::READ).ok_or(gpu_ctx::Error::Hardware)?)
            } else {
                None
            }
        } else {
            None
        };
        Ok(gpu_ctx::ImportBufferReply { res_id, size, width, height, stride, format, map_cache, frame })
    }

    fn import_fence(&mut self, fence: Handle, notify: Handle) -> Result<gpu_ctx::ImportFenceReply, gpu_ctx::Error> {
        let _ = self.gpu3d.context_of(self.caller & BADGE_OBJECT).map_err(map_ctx_err)?;
        let self_obj = sys::inspect_slot(slots::SPACE, granted(grant::SERVICE).0).ok().flatten().map(|s| s.object);
        let f_slot = sys::inspect_slot(slots::SPACE, fence.cap().0).ok().flatten().ok_or(gpu_ctx::Error::InvalidArg)?;
        if f_slot.ty != ObjectType::Endpoint || Some(f_slot.object) != self_obj || (f_slot.badge >> BADGE_TAG_SHIFT) != BADGE_TAG_GPU_FENCE
        {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        let n_ok = matches!(
            sys::inspect_slot(slots::SPACE, notify.cap().0),
            Ok(Some(s)) if s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0
        );
        if !n_ok {
            return Err(gpu_ctx::Error::InvalidArg);
        }
        let seq = f_slot.badge & BADGE_OBJECT;
        let _ = self.drain_controlq();
        let (_, signaled) = self.gpu3d.fence_status(seq).map_err(map_ctx_err)?;
        if signaled {
            let _ = sys::signal(notify.cap());
            return Ok(gpu_ctx::ImportFenceReply { already_signaled: true });
        }
        self.notify_fence(seq, notify);
        Ok(gpu_ctx::ImportFenceReply { already_signaled: false })
    }
}

impl gpu_buf::Server<Handle> for Gpu {
    fn info(&mut self) -> Result<gpu_buf::InfoReply, gpu_buf::Error> {
        let (del_id, res_id) = self.gpu3d.resource_of(self.caller & BADGE_OBJECT).map_err(map_buf_err)?;
        let exported = (self.caller & BADGE_BUF_EXPORTED) != 0;
        let r = if exported {
            self.gpu3d.resource(res_id).map_err(map_buf_err)?
        } else {
            self.gpu3d.check_resource_access(del_id, res_id, false).map_err(map_buf_err)?
        };
        Ok(gpu_buf::InfoReply {
            info: gpu_buf::BufferInfo {
                res_id: r.res_id,
                size: r.size,
                blob_id: r.blob_id,
                blob_mem: r.blob_mem,
                blob_flags: r.blob_flags,
                width: r.width,
                height: r.height,
                stride: r.stride,
                format: r.format,
                map_cache: r.map_cache,
            },
        })
    }

    fn map(&mut self) -> Result<gpu_buf::MapReply<Handle>, gpu_buf::Error> {
        let (del_id, res_id) = self.gpu3d.resource_of(self.caller & BADGE_OBJECT).map_err(map_buf_err)?;
        let exported = (self.caller & BADGE_BUF_EXPORTED) != 0;
        let r = if exported {
            self.gpu3d.resource(res_id).map_err(map_buf_err)?
        } else {
            self.gpu3d.check_resource_access(del_id, res_id, false).map_err(map_buf_err)?
        };
        let blob_mem = r.blob_mem;
        let owner_del = r.owner_delegation;
        // Guest-backed blobs (`Guest` / `Host3dGuest` / backed 3D resources) return a derived
        // capability to that buffer's own isolated `Frame` (zero cross-client SHM exposure).
        if let Some(backing) = self.gpu3d_res_backing.iter().find(|b| b.res_id == res_id) {
            let rights = if exported { Rights::READ } else { Rights(Rights::READ.0 | Rights::WRITE.0) };
            let cap = derive_frame_handle(backing.frame.cap(), rights).ok_or(gpu_buf::Error::Hardware)?;
            return Ok(gpu_buf::MapReply { frame: cap, map_cache: gpu3d::MAP_CACHE_CACHED });
        }
        // Host3D mappable blob: map via VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB inside driver-managed SHM,
        // then carve an isolated power-of-two `Frame` capability from the SHM BAR Device Untyped
        // covering ONLY `[shm_off, shm_off + shm_len)` (zero cross-client SHM exposure).
        if blob_mem == BLOB_MEM_HOST3D {
            let frame_cap = self.map_window(owner_del, res_id)?;
            let cache = self.gpu3d.resource(res_id).map_err(map_buf_err)?.map_cache;
            let rights = if exported { Rights::READ } else { Rights(Rights::READ.0 | Rights::WRITE.0) };
            let cap = derive_frame_handle(frame_cap, rights).ok_or(gpu_buf::Error::Hardware)?;
            return Ok(gpu_buf::MapReply { frame: cap, map_cache: cache });
        }
        Err(gpu_buf::Error::Unsupported)
    }

    fn unmap(&mut self) -> Result<gpu_buf::UnmapReply, gpu_buf::Error> {
        let (del_id, res_id) = self.own_buffer()?;
        self.unmap_window(del_id, res_id)?;
        Ok(gpu_buf::UnmapReply {})
    }

    fn export(&mut self, width: u32, height: u32, stride: u32, format: u32) -> Result<gpu_buf::ExportReply<Handle>, gpu_buf::Error> {
        let (del_id, res_id) = self.own_buffer()?;
        self.gpu3d.export_resource(del_id, res_id, width, height, stride, format).map_err(map_buf_err)?;
        let shared = self.buffer_cap(res_id, true).ok_or(gpu_buf::Error::Hardware)?;
        Ok(gpu_buf::ExportReply { shared })
    }

    fn destroy(&mut self) -> Result<gpu_buf::DestroyReply, gpu_buf::Error> {
        let (del_id, res_id) = self.own_buffer()?;
        let plan = self.gpu3d.destroy_resource(del_id, res_id).map_err(map_buf_err)?;
        self.execute_teardown(plan, io_limit(CMD_TIMEOUT_NS));
        Ok(gpu_buf::DestroyReply {})
    }
}

impl gpu_fence::Server<Handle> for Gpu {
    fn status(&mut self) -> Result<gpu_fence::StatusReply, gpu_fence::Error> {
        let seq = self.caller & BADGE_OBJECT;
        let _ = self.drain_controlq();
        let (ring_idx, signaled) = self.gpu3d.fence_status(seq).map_err(map_fence_err)?;
        Ok(gpu_fence::StatusReply { seq, ring_idx, signaled })
    }

    fn signal_on(&mut self, notify: Handle) -> Result<gpu_fence::SignalOnReply, gpu_fence::Error> {
        let seq = self.caller & BADGE_OBJECT;
        let ok = matches!(
            sys::inspect_slot(slots::SPACE, notify.cap().0),
            Ok(Some(s)) if s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0
        );
        if !ok {
            return Err(gpu_fence::Error::InvalidArg);
        }
        let _ = self.drain_controlq();
        let (_, signaled) = self.gpu3d.fence_status(seq).map_err(map_fence_err)?;
        if signaled {
            let _ = sys::signal(notify.cap());
            return Ok(gpu_fence::SignalOnReply { already_signaled: true });
        }
        self.notify_fence(seq, notify);
        Ok(gpu_fence::SignalOnReply { already_signaled: false })
    }

    fn destroy(&mut self) -> Result<gpu_fence::DestroyReply, gpu_fence::Error> {
        let seq = self.caller & BADGE_OBJECT;
        self.gpu3d.destroy_fence(seq).map_err(map_fence_err)?;
        self.gpu3d_fence_notifies.retain(|n| n.seq != seq);
        Ok(gpu_fence::DestroyReply {})
    }
}

fn s_rights(cap: Cap) -> u8 {
    sys::inspect_slot(slots::SPACE, cap.0).ok().flatten().map_or(0, |s| s.rights.0)
}

/// Probe Virtio-GPU PCI `VIRTIO_PCI_CAP_SHM` (`shmid == SHM_ID_HOST_VISIBLE = 1`),
/// returning `(bar_idx, bar_offset, len_bytes)` when present.
fn probe_shm_host_visible(device: &Device) -> Option<(usize, u64, u64)> {
    let config = device.config();
    let reg = config.registers();
    for (id, at) in config.capabilities() {
        if id != CAP_VENDOR || reg.read8(at + 2) < 24 || at + 24 > reg.len() {
            continue;
        }
        let kind = reg.read8(at + 3);
        let bar = reg.read8(at + 4) as usize;
        let shmid = reg.read8(at + 5);
        if kind == VIRTIO_PCI_CAP_SHM && shmid == SHM_ID_HOST_VISIBLE {
            let off_lo = u64::from(reg.read32(at + 8));
            let len_lo = u64::from(reg.read32(at + 12));
            let off_hi = u64::from(reg.read32(at + 16));
            let len_hi = u64::from(reg.read32(at + 20));
            let off = off_lo | (off_hi << 32);
            let len = len_lo | (len_hi << 32);
            if len > 0 {
                return Some((bar, off, len));
            }
        }
    }
    None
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
        match badge >> BADGE_TAG_SHIFT {
            BADGE_TAG_GPU_DEV => gpu_dev::dispatch(self, request, caps, reply, reply_caps),
            BADGE_TAG_GPU_CTX => gpu_ctx::dispatch(self, request, caps, reply, reply_caps),
            BADGE_TAG_GPU_BUF => gpu_buf::dispatch(self, request, caps, reply, reply_caps),
            BADGE_TAG_GPU_FENCE => gpu_fence::dispatch(self, request, caps, reply, reply_caps),
            _ => device::dispatch(self, request, caps, reply, reply_caps),
        }
    }

    fn signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 || self.end_requested {
            self.shutdown();
        }
        if bits & SIG_GPU_GRANT_REVOKED != 0 {
            self.check_revoked_gpu_watches();
        }
        // Drain completed async present batches and fenced 3D submissions.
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
    let negotiated = transport.negotiate(&dma, F_RING_EVENT_IDX | WANTED_3D_FEATURES, 0)?;

    let supports_3d = (negotiated & F_VIRGL) != 0;
    let supports_edid = (negotiated & F_EDID) != 0;
    let supports_blob = (negotiated & F_RESOURCE_BLOB) != 0;
    let supports_context_init = (negotiated & F_CONTEXT_INIT) != 0;
    let supports_blob_align = (negotiated & F_BLOB_ALIGNMENT) != 0;

    if transport.queues() < 2 {
        return Err(DeviceError::Missing("controlq and cursorq virtqueues"));
    }
    let cfg = transport.device_config().ok_or(DeviceError::Missing("virtio-gpu device configuration"))?;
    if cfg.len() < CFG_MIN_LEN {
        return Err(DeviceError::Protocol("virtio-gpu device configuration is too short"));
    }
    let num_scanouts = transport.read_config(|| cfg.read32(CFG_NUM_SCANOUTS))?;
    let num_capsets = if supports_3d && cfg.len() >= CFG_NUM_CAPSETS + 4 {
        transport.read_config(|| cfg.read32(CFG_NUM_CAPSETS))?.min(MAX_CAPSETS)
    } else {
        0
    };
    let blob_alignment = if supports_blob_align && cfg.len() >= CFG_BLOB_ALIGNMENT + 4 {
        transport.read_config(|| cfg.read32(CFG_BLOB_ALIGNMENT))?.max(4096)
    } else {
        4096
    };
    let (gpu3d_shm_pool, gpu3d_shm_bar_off, host_visible_bytes) = if let Some((bar_idx, bar_off, shm_len)) = probe_shm_host_visible(&device)
        && let Some(pool) = device.window(bar_idx)
    {
        let usable = shm_len.min(pool.len().saturating_sub(bar_off));
        (Some(pool), bar_off, usable)
    } else {
        (None, 0, 0)
    };
    let gpu3d_vendor = u32::from(device.config().vendor());
    let gpu3d_device = u32::from(device.config().device());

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

    let gpu3d_bus = matches!(sys::inspect_slot(slots::SPACE, granted(grant::BUS).0), Ok(Some(s)) if s.ty == ObjectType::Endpoint)
        .then(|| dev_mgr::Client::<Channel, Handle>::from(Channel::new(granted(grant::BUS))));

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
        gpu3d: Gpu3dState::new(
            supports_3d,
            supports_blob,
            supports_context_init,
            supports_edid,
            blob_alignment,
            host_visible_bytes,
            Vec::new(),
        ),
        gpu3d_shm_pool,
        gpu3d_shm_bar_off,
        gpu3d_vendor,
        gpu3d_device,
        gpu3d_published_id: None,
        gpu3d_bus,
        gpu3d_root_ep: None,
        gpu3d_watches: Vec::new(),
        gpu3d_res_backing: Vec::new(),
        gpu3d_pending_submits: Vec::new(),
        gpu3d_fence_notifies: Vec::new(),
        gpu3d_capset_buf: Vec::new(),
        gpu3d_idl_capsets: Vec::new(),
        caller: 0,
    };

    // Discover 3D / Venus capability sets when hardware offers VIRTIO_GPU_F_VIRGL.
    if supports_3d && num_capsets > 0 {
        let mut capsets = Vec::new();
        let mut idl_capsets = Vec::new();
        for idx in 0..num_capsets {
            let cmd = encode_get_capset_info(idx);
            let mut raw = [0u8; RESP_CAPSET_INFO_LEN];
            if let Ok(written) = gpu.control_cmd_resp(&cmd, &mut raw, io_limit(CMD_TIMEOUT_NS), "GET_CAPSET_INFO")
                && let Ok(ci) = decode_capset_info(&raw[..written])
                && ci.capset_id != 0
            {
                capsets.push(ci);
                idl_capsets.push(gpu_dev::CapsetInfo { capset_id: ci.capset_id, max_version: ci.max_version, max_size: ci.max_size });
            }
        }
        gpu.gpu3d =
            Gpu3dState::new(supports_3d, supports_blob, supports_context_init, supports_edid, blob_alignment, host_visible_bytes, capsets);
        gpu.gpu3d_idl_capsets = idl_capsets;
    }

    let info_resp = gpu.get_display_info()?;
    let table = OutputTable::from_display_info(&info_resp, num_scanouts).map_err(proto_to_device)?;

    gpu.outputs.try_reserve_exact(table.len()).map_err(|_| sys::Error::NoMemory)?;
    gpu.idl_outputs.try_reserve_exact(table.len()).map_err(|_| sys::Error::NoMemory)?;

    let mut descs: Vec<OutputDesc> = table.iter().copied().collect();
    // Query hardware EDID refresh rates when VIRTIO_GPU_F_EDID is negotiated.
    if supports_edid {
        let mut raw = [0u8; RESP_EDID_LEN];
        for d in &mut descs {
            let cmd = encode_get_edid(d.scanout_id);
            if let Ok(written) = gpu.control_cmd_resp(&cmd, &mut raw, io_limit(CMD_TIMEOUT_NS), "GET_EDID")
                && let Ok(edid) = decode_edid(&raw[..written])
                && let Some((_, _, hz_mhz)) = parse_edid_preferred_mode(edid)
            {
                d.refresh_mhz = hz_mhz;
            }
        }
    }
    gpu.rebuild(&descs)?;

    // Publish `Class::Gpu` on `devmgr` when 3D/Venus or Blob resources are offered.
    if (supports_3d || supports_blob)
        && let Some(root_ep) = derive_service_cap(badge(BADGE_TAG_GPU_DEV, 0))
        && let Some(pub_ep) = derive_service_cap(badge(BADGE_TAG_GPU_DEV, 0))
        && let Some(bus) = gpu.gpu3d_bus.as_mut()
    {
        match bus.publish(dev_mgr::Class::Gpu, "virtio-gpu", pub_ep) {
            Ok(rep) => {
                gpu.gpu3d_published_id = Some(rep.id);
                gpu.gpu3d_root_ep = Some(root_ep);
                println!(
                    "virtio-gpu: published Class::Gpu ({:#x}) 3d={} blob={} venus={} capsets={} shm={} MiB",
                    rep.id,
                    supports_3d,
                    supports_blob,
                    gpu.gpu3d.supports_venus,
                    gpu.gpu3d.capsets.len(),
                    host_visible_bytes / (1024 * 1024),
                );
            }
            Err(e) => {
                let _ = root_ep.revoke();
                println!("virtio-gpu: publish Class::Gpu refused: {e:?}");
            }
        }
    }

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
