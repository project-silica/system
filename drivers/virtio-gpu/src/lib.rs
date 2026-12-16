//! Pure `#![no_std]` Virtio 1.2 §5.7 2D GPU protocol wire encoding/decoding,
//! multi-output layout state machine, and request/cursor validation.
//!
//! All multi-byte wire fields are encoded and decoded explicitly in little-endian
//! byte order over slices (`#![forbid(unsafe_code)]`; zero raw transmutes).
#![no_std]
#![forbid(unsafe_code)]

pub mod gpu3d;

use silica_driver::framebuffer;

// ---------------------------------------------------------------------------
// Virtio 1.2 §5.7 configuration space & protocol constants
// ---------------------------------------------------------------------------

/// Device config offset: pending event flags (read-only by driver).
pub const CFG_EVENTS_READ: usize = 0x00;
/// Device config offset: event flags to clear (write-only by driver).
pub const CFG_EVENTS_CLEAR: usize = 0x04;
/// Device config offset: maximum number of scanouts supported (1..=16).
pub const CFG_NUM_SCANOUTS: usize = 0x08;
/// Device config offset: number of capability sets (unused in 2D mode).
pub const CFG_NUM_CAPSETS: usize = 0x0C;
/// Minimum device-specific configuration length (through `num_scanouts`).
pub const CFG_MIN_LEN: usize = 0x0C;

/// Config event bit: display configuration has changed.
pub const EVENT_DISPLAY: u32 = 1 << 0;

/// Virtio 1.2 §5.7.6.7 maximum scanouts in `RESP_OK_DISPLAY_INFO`.
pub const MAX_SCANOUTS: usize = 16;
/// Maximum simultaneous outputs managed by this driver.
pub const MAX_OUTPUTS: usize = 4;
/// Maximum accepted output width or height in pixels.
pub const MAX_DIM: u32 = 16_384;
/// Nominal refresh rate reported when Virtio-GPU provides none (60 Hz).
pub const DEFAULT_REFRESH_MHZ: u32 = 60_000;

/// Hardware cursor width and height in pixels (Virtio 1.2 §5.7.6.8).
pub const CURSOR_WIDTH: u32 = 64;
pub const CURSOR_HEIGHT: u32 = 64;
/// Byte size of a 64x64 4-bpp hardware cursor image.
pub const CURSOR_BYTES: usize = (CURSOR_WIDTH as usize) * (CURSOR_HEIGHT as usize) * 4;

/// Maximum scatter-gather backing entries encoded into a single 4 KiB command page.
pub const MAX_BACKING_ENTRIES: usize = (4096 - RESOURCE_ATTACH_BACKING_HDR_LEN) / MEM_ENTRY_LEN;

/// Number of concurrent `TRANSFER_TO_HOST_2D + RESOURCE_FLUSH` batch slots in the
/// 4 KiB control DMA command/response pages (`[0..1024)`).
pub const PRESENT_SLOTS: usize = 8;
/// Byte stride per present batch slot (64 B transfer + 64 B flush).
pub const PRESENT_SLOT_STRIDE: usize = 128;
/// Byte offset of the `RESOURCE_FLUSH` command/response within a present batch slot.
pub const PRESENT_FLUSH_OFFSET: usize = 64;
/// Byte offset of the dedicated synchronous admin command/response region (`[1024..4096)`).
pub const ADMIN_BUF_OFFSET: usize = PRESENT_SLOTS * PRESENT_SLOT_STRIDE;
/// Byte capacity of the dedicated synchronous admin command/response region.
pub const ADMIN_BUF_LEN: usize = 4096 - ADMIN_BUF_OFFSET;
/// Maximum scatter-gather backing entries that fit in the synchronous admin region.
pub const ADMIN_MAX_BACKING_ENTRIES: usize = (ADMIN_BUF_LEN - RESOURCE_ATTACH_BACKING_HDR_LEN) / MEM_ENTRY_LEN;
/// Maximum byte length per `MemEntry` when splitting large zero-copy client frames (1 GiB).
const ZERO_COPY_CHUNK_BYTES: usize = 1 << 30;

// 2D control commands (controlq, queue 0)
pub const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const CMD_SET_SCANOUT: u32 = 0x0103;
pub const CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
pub const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;

// Cursor commands (cursorq, queue 1)
pub const CMD_UPDATE_CURSOR: u32 = 0x0300;
pub const CMD_MOVE_CURSOR: u32 = 0x0301;

// Success responses
pub const RESP_OK_NODATA: u32 = 0x1100;
pub const RESP_OK_DISPLAY_INFO: u32 = 0x1101;

// Error responses
pub const RESP_ERR_UNSPEC: u32 = 0x1200;
pub const RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
pub const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

// Control header flags
pub const FLAG_FENCE: u32 = 1 << 0;

// Pixel formats (Virtio 1.2 §5.7.6.7 `enum virtio_gpu_formats`)
/// Little-endian `[B, G, R, A]` in memory (used for 64x64 hardware cursor).
pub const FORMAT_B8G8R8A8_UNORM: u32 = 1;
/// Little-endian `[B, G, R, X]` in memory (matches `silica.display.Device.Format.bgrx`).
pub const FORMAT_B8G8R8X8_UNORM: u32 = 2;
pub const FORMAT_A8R8G8B8_UNORM: u32 = 3;
pub const FORMAT_X8R8G8B8_UNORM: u32 = 4;
pub const FORMAT_R8G8B8A8_UNORM: u32 = 67;
/// `VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM` (68).
pub const FORMAT_X8B8G8R8_UNORM: u32 = 68;
pub const FORMAT_A8B8G8R8_UNORM: u32 = 121;
/// Little-endian `[R, G, B, X]` in memory (matches `silica.display.Device.Format.rgbx`).
pub const FORMAT_R8G8B8X8_UNORM: u32 = 134;

// Wire struct byte sizes
pub const CTRL_HDR_LEN: usize = 24;
pub const RECT_LEN: usize = 16;
pub const DISPLAY_ONE_LEN: usize = 24;
pub const RESP_DISPLAY_INFO_LEN: usize = CTRL_HDR_LEN + MAX_SCANOUTS * DISPLAY_ONE_LEN; // 408
pub const RESOURCE_CREATE_2D_LEN: usize = CTRL_HDR_LEN + 16; // 40
pub const RESOURCE_UNREF_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const SET_SCANOUT_LEN: usize = CTRL_HDR_LEN + RECT_LEN + 8; // 48
pub const RESOURCE_FLUSH_LEN: usize = CTRL_HDR_LEN + RECT_LEN + 8; // 48
pub const TRANSFER_TO_HOST_2D_LEN: usize = CTRL_HDR_LEN + RECT_LEN + 16; // 56
pub const RESOURCE_ATTACH_BACKING_HDR_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const MEM_ENTRY_LEN: usize = 16;
pub const RESOURCE_DETACH_BACKING_LEN: usize = CTRL_HDR_LEN + 8; // 32
pub const CURSOR_POS_LEN: usize = 16;
pub const CURSOR_CMD_LEN: usize = CTRL_HDR_LEN + CURSOR_POS_LEN + 16; // 56

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Protocol, wire-decoding, or validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// Wire buffer is shorter than required for the message type.
    Truncated,
    /// Output buffer supplied to an encoder is too small.
    BufferTooSmall,
    /// `RESOURCE_ATTACH_BACKING` had 0 or too many memory entries.
    InvalidBackingEntries,
    /// Device returned a `VIRTIO_GPU_RESP_ERR_*` code.
    DeviceRefused(u32),
    /// Device returned an unexpected response type code.
    UnexpectedResponse(u32),
    /// Device reported `num_scanouts == 0` or `> MAX_SCANOUTS`.
    InvalidScanoutCount(u32),
    /// An enabled scanout reported zero, oversized, or overflowing geometry.
    InvalidMode,
    /// `RESP_OK_DISPLAY_INFO` reported zero enabled scanouts.
    NoEnabledOutputs,
    /// Present rectangle, stride, or offset lies outside screen or frame.
    Outside,
    /// Cursor hotspot lies outside 64x64.
    HotspotOutside,
    /// Cursor position lies outside valid output bounds.
    PositionOutside,
}

// ---------------------------------------------------------------------------
// Little-endian slice helpers (zero unsafe)
// ---------------------------------------------------------------------------

#[inline]
fn put_u32(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(dst: &mut [u8], off: usize, v: u64) {
    dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn get_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn get_u64(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3], src[off + 4], src[off + 5], src[off + 6], src[off + 7]])
}

// ---------------------------------------------------------------------------
// Wire structures
// ---------------------------------------------------------------------------

/// `struct virtio_gpu_ctrl_hdr` (24 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtrlHdr {
    pub kind: u32,
    pub flags: u32,
    pub fence_id: u64,
    pub ctx_id: u32,
    pub ring_idx: u8,
}

impl CtrlHdr {
    /// Construct a plain header with only the command/response `kind` set.
    pub const fn new(kind: u32) -> Self {
        Self { kind, flags: 0, fence_id: 0, ctx_id: 0, ring_idx: 0 }
    }

    /// Encode into the first 24 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) {
        put_u32(dst, 0, self.kind);
        put_u32(dst, 4, self.flags);
        put_u64(dst, 8, self.fence_id);
        put_u32(dst, 16, self.ctx_id);
        dst[20] = self.ring_idx;
        dst[21] = 0;
        dst[22] = 0;
        dst[23] = 0;
    }

    /// Decode from the first 24 bytes of `src`.
    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < CTRL_HDR_LEN {
            return Err(ProtoError::Truncated);
        }
        Ok(Self { kind: get_u32(src, 0), flags: get_u32(src, 4), fence_id: get_u64(src, 8), ctx_id: get_u32(src, 16), ring_idx: src[20] })
    }

    /// Whether `kind` is any `VIRTIO_GPU_RESP_ERR_*` code (`0x1200..0x1300`).
    pub const fn is_err(self) -> bool {
        self.kind >= RESP_ERR_UNSPEC && self.kind < 0x1300
    }
}

/// `struct virtio_gpu_rect` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl GpuRect {
    /// Encode into the first 16 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) {
        put_u32(dst, 0, self.x);
        put_u32(dst, 4, self.y);
        put_u32(dst, 8, self.width);
        put_u32(dst, 12, self.height);
    }

    /// Decode from the first 16 bytes of `src`.
    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < RECT_LEN {
            return Err(ProtoError::Truncated);
        }
        Ok(Self { x: get_u32(src, 0), y: get_u32(src, 4), width: get_u32(src, 8), height: get_u32(src, 12) })
    }
}

/// `struct virtio_gpu_display_one` (24 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayOne {
    pub rect: GpuRect,
    pub enabled: u32,
    pub flags: u32,
}

impl DisplayOne {
    /// Encode into the first 24 bytes of `dst`.
    pub fn encode(&self, dst: &mut [u8]) {
        self.rect.encode(&mut dst[..RECT_LEN]);
        put_u32(dst, 16, self.enabled);
        put_u32(dst, 20, self.flags);
    }

    /// Decode from the first 24 bytes of `src`.
    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < DISPLAY_ONE_LEN {
            return Err(ProtoError::Truncated);
        }
        Ok(Self { rect: GpuRect::decode(&src[..RECT_LEN])?, enabled: get_u32(src, 16), flags: get_u32(src, 20) })
    }
}

/// Decoded `struct virtio_gpu_resp_display_info` (408 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    pub hdr: CtrlHdr,
    pub pmodes: [DisplayOne; MAX_SCANOUTS],
}

/// `struct virtio_gpu_mem_entry` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemEntry {
    pub addr: u64,
    pub length: u32,
}

/// `struct virtio_gpu_cursor_pos` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CursorPos {
    pub scanout_id: u32,
    pub x: i32,
    pub y: i32,
}

// ---------------------------------------------------------------------------
// Command encoders
// ---------------------------------------------------------------------------

/// Encode `VIRTIO_GPU_CMD_GET_DISPLAY_INFO` (24 bytes).
pub fn encode_get_display_info() -> [u8; CTRL_HDR_LEN] {
    let mut buf = [0u8; CTRL_HDR_LEN];
    CtrlHdr::new(CMD_GET_DISPLAY_INFO).encode(&mut buf);
    buf
}

/// Encode `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D` (40 bytes).
pub fn encode_resource_create_2d(resource_id: u32, format: u32, width: u32, height: u32) -> [u8; RESOURCE_CREATE_2D_LEN] {
    let mut buf = [0u8; RESOURCE_CREATE_2D_LEN];
    CtrlHdr::new(CMD_RESOURCE_CREATE_2D).encode(&mut buf);
    put_u32(&mut buf, 24, resource_id);
    put_u32(&mut buf, 28, format);
    put_u32(&mut buf, 32, width);
    put_u32(&mut buf, 36, height);
    buf
}

/// Encode `VIRTIO_GPU_CMD_RESOURCE_UNREF` (32 bytes).
pub fn encode_resource_unref(resource_id: u32) -> [u8; RESOURCE_UNREF_LEN] {
    let mut buf = [0u8; RESOURCE_UNREF_LEN];
    CtrlHdr::new(CMD_RESOURCE_UNREF).encode(&mut buf);
    put_u32(&mut buf, 24, resource_id);
    put_u32(&mut buf, 28, 0);
    buf
}

/// Encode `VIRTIO_GPU_CMD_SET_SCANOUT` (48 bytes).
pub fn encode_set_scanout(rect: GpuRect, scanout_id: u32, resource_id: u32) -> [u8; SET_SCANOUT_LEN] {
    let mut buf = [0u8; SET_SCANOUT_LEN];
    CtrlHdr::new(CMD_SET_SCANOUT).encode(&mut buf);
    rect.encode(&mut buf[24..40]);
    put_u32(&mut buf, 40, scanout_id);
    put_u32(&mut buf, 44, resource_id);
    buf
}

/// Encode `VIRTIO_GPU_CMD_RESOURCE_FLUSH` (48 bytes).
pub fn encode_resource_flush(rect: GpuRect, resource_id: u32) -> [u8; RESOURCE_FLUSH_LEN] {
    let mut buf = [0u8; RESOURCE_FLUSH_LEN];
    CtrlHdr::new(CMD_RESOURCE_FLUSH).encode(&mut buf);
    rect.encode(&mut buf[24..40]);
    put_u32(&mut buf, 40, resource_id);
    put_u32(&mut buf, 44, 0);
    buf
}

/// Encode `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D` (56 bytes).
pub fn encode_transfer_to_host_2d(rect: GpuRect, offset: u64, resource_id: u32) -> [u8; TRANSFER_TO_HOST_2D_LEN] {
    let mut buf = [0u8; TRANSFER_TO_HOST_2D_LEN];
    CtrlHdr::new(CMD_TRANSFER_TO_HOST_2D).encode(&mut buf);
    rect.encode(&mut buf[24..40]);
    put_u64(&mut buf, 40, offset);
    put_u32(&mut buf, 48, resource_id);
    put_u32(&mut buf, 52, 0);
    buf
}

/// Encode `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING` + scatter-gather entries into `out`.
/// Returns total encoded byte length (`32 + 16 * entries.len()`).
pub fn encode_resource_attach_backing(resource_id: u32, entries: &[MemEntry], out: &mut [u8]) -> Result<usize, ProtoError> {
    if entries.is_empty() || entries.len() > MAX_BACKING_ENTRIES {
        return Err(ProtoError::InvalidBackingEntries);
    }
    let total = RESOURCE_ATTACH_BACKING_HDR_LEN + entries.len() * MEM_ENTRY_LEN;
    if out.len() < total {
        return Err(ProtoError::BufferTooSmall);
    }
    CtrlHdr::new(CMD_RESOURCE_ATTACH_BACKING).encode(&mut out[..CTRL_HDR_LEN]);
    put_u32(out, 24, resource_id);
    put_u32(out, 28, entries.len() as u32);
    for (i, entry) in entries.iter().enumerate() {
        let base = RESOURCE_ATTACH_BACKING_HDR_LEN + i * MEM_ENTRY_LEN;
        put_u64(out, base, entry.addr);
        put_u32(out, base + 8, entry.length);
        put_u32(out, base + 12, 0);
    }
    Ok(total)
}

/// Encode `VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING` (32 bytes).
pub fn encode_resource_detach_backing(resource_id: u32) -> [u8; RESOURCE_DETACH_BACKING_LEN] {
    let mut buf = [0u8; RESOURCE_DETACH_BACKING_LEN];
    CtrlHdr::new(CMD_RESOURCE_DETACH_BACKING).encode(&mut buf);
    put_u32(&mut buf, 24, resource_id);
    put_u32(&mut buf, 28, 0);
    buf
}

/// Encode `VIRTIO_GPU_CMD_UPDATE_CURSOR` (56 bytes; `resource_id == 0` hides the cursor).
pub fn encode_update_cursor(pos: CursorPos, resource_id: u32, hot_x: u32, hot_y: u32) -> [u8; CURSOR_CMD_LEN] {
    let mut buf = [0u8; CURSOR_CMD_LEN];
    CtrlHdr::new(CMD_UPDATE_CURSOR).encode(&mut buf);
    put_u32(&mut buf, 24, pos.scanout_id);
    put_u32(&mut buf, 28, pos.x as u32);
    put_u32(&mut buf, 32, pos.y as u32);
    put_u32(&mut buf, 36, 0);
    put_u32(&mut buf, 40, resource_id);
    put_u32(&mut buf, 44, hot_x);
    put_u32(&mut buf, 48, hot_y);
    put_u32(&mut buf, 52, 0);
    buf
}

/// Encode `VIRTIO_GPU_CMD_MOVE_CURSOR` (56 bytes).
///
/// Carries the active `resource_id` and hotspot (`hot_x`, `hot_y`) alongside
/// `pos`: QEMU's virtio-gpu cursor handler checks `resource_id != 0` when
/// updating display cursor visibility, so leaving `resource_id == 0` hides the
/// hardware cursor on pointer movement.
pub fn encode_move_cursor(pos: CursorPos, resource_id: u32, hot_x: u32, hot_y: u32) -> [u8; CURSOR_CMD_LEN] {
    let mut buf = [0u8; CURSOR_CMD_LEN];
    CtrlHdr::new(CMD_MOVE_CURSOR).encode(&mut buf);
    put_u32(&mut buf, 24, pos.scanout_id);
    put_u32(&mut buf, 28, pos.x as u32);
    put_u32(&mut buf, 32, pos.y as u32);
    put_u32(&mut buf, 36, 0);
    put_u32(&mut buf, 40, resource_id);
    put_u32(&mut buf, 44, hot_x);
    put_u32(&mut buf, 48, hot_y);
    put_u32(&mut buf, 52, 0);
    buf
}

// ---------------------------------------------------------------------------
// Response decoders
// ---------------------------------------------------------------------------

/// Decode a `VIRTIO_GPU_RESP_OK_NODATA` control response (at least 24 bytes).
pub fn decode_nodata_resp(src: &[u8]) -> Result<CtrlHdr, ProtoError> {
    let hdr = CtrlHdr::decode(src)?;
    if hdr.kind == RESP_OK_NODATA {
        Ok(hdr)
    } else if hdr.is_err() {
        Err(ProtoError::DeviceRefused(hdr.kind))
    } else {
        Err(ProtoError::UnexpectedResponse(hdr.kind))
    }
}

/// Decode a `VIRTIO_GPU_RESP_OK_DISPLAY_INFO` control response (at least 408 bytes).
pub fn decode_display_info(src: &[u8]) -> Result<DisplayInfo, ProtoError> {
    let hdr = CtrlHdr::decode(src)?;
    if hdr.is_err() {
        return Err(ProtoError::DeviceRefused(hdr.kind));
    }
    if hdr.kind != RESP_OK_DISPLAY_INFO {
        return Err(ProtoError::UnexpectedResponse(hdr.kind));
    }
    if src.len() < RESP_DISPLAY_INFO_LEN {
        return Err(ProtoError::Truncated);
    }
    let mut pmodes = [DisplayOne::default(); MAX_SCANOUTS];
    for (i, slot) in pmodes.iter_mut().enumerate() {
        let off = CTRL_HDR_LEN + i * DISPLAY_ONE_LEN;
        *slot = DisplayOne::decode(&src[off..off + DISPLAY_ONE_LEN])?;
    }
    Ok(DisplayInfo { hdr, pmodes })
}

// ---------------------------------------------------------------------------
// Output table & virtual desktop layout state machine
// ---------------------------------------------------------------------------

/// One validated, enabled output discovered from `GET_DISPLAY_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputDesc {
    /// Stable protocol output identifier (`0` for the primary output).
    pub id: u32,
    /// Underlying Virtio-GPU scanout index (`0..16`).
    pub scanout_id: u32,
    /// Width in pixels (`1..=MAX_DIM`).
    pub width: u32,
    /// Height in pixels (`1..=MAX_DIM`).
    pub height: u32,
    /// Virtual desktop X origin in pixels.
    pub x: i32,
    /// Virtual desktop Y origin in pixels.
    pub y: i32,
    /// Nominal refresh rate in millihertz (`60_000` for 60 Hz).
    pub refresh_mhz: u32,
    /// Whether this output is connected.
    pub connected: bool,
}

impl OutputDesc {
    /// Byte size of the linear 4-bpp backing buffer for this output.
    pub fn backing_bytes(&self) -> Option<usize> {
        backing_bytes(self.width, self.height)
    }
}

/// Fixed-capacity table of validated Virtio-GPU outputs (up to [`MAX_OUTPUTS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputTable {
    entries: [Option<OutputDesc>; MAX_OUTPUTS],
    len: usize,
}

impl OutputTable {
    /// Build a validated output table from `GET_DISPLAY_INFO` and config `num_scanouts`.
    ///
    /// Rules enforced:
    /// - `num_scanouts` must be in `1..=MAX_SCANOUTS`.
    /// - Every enabled scanout within `0..num_scanouts` must have non-zero dimensions
    ///   `<= MAX_DIM` (`16384`) and non-overflowing `(x, y)` coordinates (`<= i32::MAX`).
    /// - At least one scanout must be enabled; at most [`MAX_OUTPUTS`] are taken.
    /// - When 2 or more outputs are enabled and the device reports `(0, 0)` for all of
    ///   them (common in QEMU `-device virtio-gpu-pci,max_outputs=2`), outputs are laid
    ///   out horizontally left-to-right starting at `(0, 0)`.
    pub fn from_display_info(info: &DisplayInfo, num_scanouts: u32) -> Result<Self, ProtoError> {
        if num_scanouts == 0 || (num_scanouts as usize) > MAX_SCANOUTS {
            return Err(ProtoError::InvalidScanoutCount(num_scanouts));
        }
        let mut entries = [None; MAX_OUTPUTS];
        let mut len = 0usize;
        let limit = num_scanouts as usize;

        for (scanout_id, pmode) in info.pmodes[..limit].iter().enumerate() {
            if pmode.enabled == 0 {
                continue;
            }
            let r = pmode.rect;
            if r.width == 0 || r.height == 0 || r.width > MAX_DIM || r.height > MAX_DIM {
                return Err(ProtoError::InvalidMode);
            }
            if backing_bytes(r.width, r.height).is_none() {
                return Err(ProtoError::InvalidMode);
            }
            let Ok(x) = i32::try_from(r.x) else {
                return Err(ProtoError::InvalidMode);
            };
            let Ok(y) = i32::try_from(r.y) else {
                return Err(ProtoError::InvalidMode);
            };
            if len < MAX_OUTPUTS {
                entries[len] = Some(OutputDesc {
                    id: len as u32,
                    scanout_id: scanout_id as u32,
                    width: r.width,
                    height: r.height,
                    x,
                    y,
                    refresh_mhz: DEFAULT_REFRESH_MHZ,
                    connected: true,
                });
                len += 1;
            }
        }

        if len == 0 {
            return Err(ProtoError::NoEnabledOutputs);
        }

        // If QEMU reports multiple enabled scanouts all positioned at (0, 0),
        // synthesize a non-overlapping left-to-right virtual desktop layout.
        if len >= 2 && entries[..len].iter().all(|e| e.is_some_and(|o| o.x == 0 && o.y == 0)) {
            let mut cursor_x: i32 = 0;
            for out in entries[..len].iter_mut().flatten() {
                out.x = cursor_x;
                out.y = 0;
                cursor_x = cursor_x.checked_add(out.width as i32).ok_or(ProtoError::InvalidMode)?;
            }
        }

        Ok(Self { entries, len })
    }

    /// Number of discovered outputs (`1..=MAX_OUTPUTS`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the table has no outputs (always false for constructed tables).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Look up an output by its protocol `id`.
    pub fn get(&self, id: u32) -> Option<&OutputDesc> {
        let idx = id as usize;
        if idx < self.len { self.entries[idx].as_ref() } else { None }
    }

    /// Iterate over all discovered outputs in `id` order.
    pub fn iter(&self) -> impl Iterator<Item = &OutputDesc> {
        self.entries[..self.len].iter().filter_map(Option::as_ref)
    }
}

// ---------------------------------------------------------------------------
// Backing, Present, Transfer, and Cursor validation
// ---------------------------------------------------------------------------

/// Compute the byte size of a `width x height` 4-bpp linear backing buffer.
pub fn backing_bytes(width: u32, height: u32) -> Option<usize> {
    if width == 0 || height == 0 || width > MAX_DIM || height > MAX_DIM {
        return None;
    }
    let bytes = u64::from(width).checked_mul(u64::from(height))?.checked_mul(4)?;
    usize::try_from(bytes).ok()
}

/// Validate a `present` / `present_output` call against output geometry and client frame size.
///
/// Returns `Ok(false)` for an empty rectangle (`width == 0 || height == 0`),
/// `Ok(true)` for a valid non-empty rectangle, or `Err(ProtoError::Outside)`.
pub fn validate_present(mode_w: u32, mode_h: u32, rect: GpuRect, offset: u64, stride: u32, frame_len: u64) -> Result<bool, ProtoError> {
    if rect.width == 0 || rect.height == 0 {
        return Ok(false);
    }
    let x_end = u64::from(rect.x).checked_add(u64::from(rect.width));
    let y_end = u64::from(rect.y).checked_add(u64::from(rect.height));
    let on_screen = x_end.is_some_and(|e| e <= u64::from(mode_w)) && y_end.is_some_and(|e| e <= u64::from(mode_h));
    let last = framebuffer::byte_end(offset, rect.width, rect.height, stride);
    if !on_screen || last.is_none_or(|l| l > frame_len) {
        return Err(ProtoError::Outside);
    }
    Ok(true)
}

/// Compute the byte offset in a linear 4-bpp backing buffer for the top-left pixel
/// `(rect.x, rect.y)` of a `TRANSFER_TO_HOST_2D` command.
pub fn transfer_offset(rect: GpuRect, mode_w: u32) -> Option<u64> {
    let pixel_idx = u64::from(rect.y).checked_mul(u64::from(mode_w))?.checked_add(u64::from(rect.x))?;
    pixel_idx.checked_mul(4)
}

/// Build `RESOURCE_ATTACH_BACKING` scatter-gather entries for a contiguous zero-copy
/// client DMA frame starting at `dma_addr` with byte length `frame_bytes`.
///
/// Enforces `scanout_bytes > 0`, `frame_bytes >= scanout_bytes`, and non-overflowing
/// `dma_addr + frame_bytes`. Splits frames larger than 1 GiB into 1 GiB `MemEntry`
/// segments so `MemEntry.length: u32` never truncates. Returns `(entry_count, attached_bytes)`.
pub fn build_zero_copy_entries(
    dma_addr: u64,
    frame_bytes: usize,
    scanout_bytes: usize,
    out: &mut [MemEntry],
) -> Result<(usize, usize), ProtoError> {
    if scanout_bytes == 0 || frame_bytes < scanout_bytes {
        return Err(ProtoError::Outside);
    }
    if dma_addr.checked_add(frame_bytes as u64).is_none() {
        return Err(ProtoError::Outside);
    }
    let mut rem = frame_bytes;
    let mut cur = dma_addr;
    let mut count = 0usize;
    while rem > 0 {
        if count >= out.len() || count >= MAX_BACKING_ENTRIES {
            return Err(ProtoError::InvalidBackingEntries);
        }
        let chunk = rem.min(ZERO_COPY_CHUNK_BYTES);
        out[count] = MemEntry { addr: cur, length: chunk as u32 };
        cur += chunk as u64;
        rem -= chunk;
        count += 1;
    }
    Ok((count, frame_bytes))
}

/// Returns true when a validated `present` / `present_output` request can be served
/// purely via zero-copy `TRANSFER_TO_HOST_2D` from an IOMMU-attached client frame
/// with zero CPU pixel copies.
///
/// Per Virtio 1.2 §5.7.6.7, `TRANSFER_TO_HOST_2D` advances each row in backing memory
/// by the 2D resource's full width (`mode_w * 4` bytes) starting at `offset`. Zero-copy
/// is therefore exact whenever `rect.height == 1` (stride unused) or `stride == mode_w`,
/// and the transferred byte span lies within `attached_len` and QEMU's 32-bit `src_offset`
/// range (`<= u32::MAX`).
pub fn can_zero_copy_present(mode_w: u32, rect: GpuRect, offset: u64, stride: u32, attached_len: usize) -> bool {
    if rect.width == 0 || rect.height == 0 {
        return true;
    }
    if rect.height > 1 && stride != mode_w {
        return false;
    }
    let row_stride = if rect.height == 1 { rect.width } else { mode_w };
    let limit = (attached_len as u64).min(u64::from(u32::MAX));
    framebuffer::byte_end(offset, rect.width, rect.height, row_stride).is_some_and(|end| end <= limit)
}

/// Returns true when a validated multi-row present with arbitrary `stride` can be
/// served zero-copy via single-row `TRANSFER_TO_HOST_2D` commands directly from the
/// client's IOMMU-attached frame (zero driver framebuffer allocation, zero CPU copies).
pub fn can_strided_zero_copy_present(rect: GpuRect, offset: u64, stride: u32, attached_len: usize) -> bool {
    if rect.width == 0 || rect.height == 0 {
        return true;
    }
    if stride < rect.width {
        return false;
    }
    let limit = (attached_len as u64).min(u64::from(u32::MAX));
    framebuffer::byte_end(offset, rect.width, rect.height, stride).is_some_and(|end| end <= limit)
}

/// Return `(xfer_offset, flush_offset)` in the 4 KiB control DMA command/response pages
/// for present batch slot `slot_idx` (`0..PRESENT_SLOTS`).
pub const fn present_slot_offsets(slot_idx: usize) -> Option<(usize, usize)> {
    if slot_idx >= PRESENT_SLOTS {
        return None;
    }
    let base = slot_idx * PRESENT_SLOT_STRIDE;
    Some((base, base + PRESENT_FLUSH_OFFSET))
}

/// Active `TRANSFER_TO_HOST_2D + RESOURCE_FLUSH` batch tracked by [`PresentPool`].
#[derive(Debug)]
struct PresentSlot<D> {
    output: u32,
    xfer_token: u64,
    flush_token: u64,
    xfer_written: Option<u32>,
    flush_written: Option<u32>,
    submitted_at: u64,
    done: D,
}

/// Completed present batch returned by [`PresentPool::complete_token`].
#[derive(Debug, PartialEq, Eq)]
pub struct CompletedPresent<D> {
    pub slot_idx: usize,
    pub output: u32,
    pub xfer_written: u32,
    pub flush_written: u32,
    pub done: D,
}

/// Outcome of feeding one `controlq` completion `(token, written)` into [`PresentPool`].
#[derive(Debug, PartialEq, Eq)]
pub enum TokenMatch<D> {
    /// Token did not belong to any in-flight present batch.
    Unknown,
    /// Matched one half of a batch; the companion command is still in flight.
    Partial { slot_idx: usize },
    /// Both `TRANSFER_TO_HOST_2D` and `RESOURCE_FLUSH` completed; slot is now reclaimed.
    Finished(CompletedPresent<D>),
}

/// Fixed-capacity pool of [`PRESENT_SLOTS`] concurrent async present batches so
/// multiple outputs can pipeline `TRANSFER_TO_HOST_2D + RESOURCE_FLUSH` in parallel
/// without overwriting each other's DMA command/response buffers.
#[derive(Debug)]
pub struct PresentPool<D> {
    slots: [Option<PresentSlot<D>>; PRESENT_SLOTS],
    active: usize,
}

impl<D> Default for PresentPool<D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D> PresentPool<D> {
    /// Create an empty present batch pool.
    pub const fn new() -> Self {
        Self { slots: [const { None }; PRESENT_SLOTS], active: 0 }
    }

    /// Number of currently in-flight present batches (`0..=PRESENT_SLOTS`).
    pub const fn active_count(&self) -> usize {
        self.active
    }

    /// Whether no present batches are currently in flight.
    pub const fn is_empty(&self) -> bool {
        self.active == 0
    }

    /// Whether at least one batch slot is free.
    pub const fn has_free_slot(&self) -> bool {
        self.active < PRESENT_SLOTS
    }

    /// Whether `output` currently has an in-flight present batch.
    pub fn has_output(&self, output: u32) -> bool {
        self.slots.iter().flatten().any(|s| s.output == output)
    }

    /// Submission timestamp of the oldest in-flight present batch, or `None` when idle.
    pub fn oldest_submitted_at(&self) -> Option<u64> {
        self.slots.iter().flatten().map(|s| s.submitted_at).min()
    }

    /// Reserve a free slot for a `(xfer_token, flush_token)` batch on `output`.
    /// Returns the allocated slot index (`0..PRESENT_SLOTS`), or `None` if full
    /// or if the two tokens are not distinct.
    pub fn alloc(&mut self, output: u32, xfer_token: u64, flush_token: u64, submitted_at: u64, done: D) -> Option<usize> {
        if xfer_token == flush_token {
            return None;
        }
        let idx = self.slots.iter().position(Option::is_none)?;
        self.slots[idx] =
            Some(PresentSlot { output, xfer_token, flush_token, xfer_written: None, flush_written: None, submitted_at, done });
        self.active += 1;
        Some(idx)
    }

    /// Release an allocated slot (e.g., if queue submission fails before notifying).
    pub fn cancel_slot(&mut self, slot_idx: usize) -> Option<D> {
        let slot = self.slots.get_mut(slot_idx)?.take()?;
        self.active -= 1;
        Some(slot.done)
    }

    /// Record completion of `token` with `written` bytes from `controlq`.
    pub fn complete_token(&mut self, token: u64, written: u32) -> TokenMatch<D> {
        for (idx, entry) in self.slots.iter_mut().enumerate() {
            let Some(slot) = entry.as_mut() else {
                continue;
            };
            if slot.xfer_token == token && slot.xfer_written.is_none() {
                slot.xfer_written = Some(written);
            } else if slot.flush_token == token && slot.flush_written.is_none() {
                slot.flush_written = Some(written);
            } else {
                continue;
            }
            if let (Some(xw), Some(fw)) = (slot.xfer_written, slot.flush_written) {
                let done_slot = entry.take().expect("matched slot is present");
                self.active -= 1;
                return TokenMatch::Finished(CompletedPresent {
                    slot_idx: idx,
                    output: done_slot.output,
                    xfer_written: xw,
                    flush_written: fw,
                    done: done_slot.done,
                });
            }
            return TokenMatch::Partial { slot_idx: idx };
        }
        TokenMatch::Unknown
    }
}

/// Validated action to perform on `cursorq` / `controlq` for a `set_cursor` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorAction {
    /// Upload new 64x64 RGBA pixels and issue `UPDATE_CURSOR`.
    UploadAndShow { x: i32, y: i32, hot_x: u32, hot_y: u32 },
    /// Cursor already uploaded with same hotspot: issue fast `MOVE_CURSOR`.
    Move { x: i32, y: i32 },
    /// Cursor already uploaded, hotspot changed: issue `UPDATE_CURSOR` with existing resource.
    UpdateHotspot { x: i32, y: i32, hot_x: u32, hot_y: u32 },
    /// Hide the hardware cursor (`UPDATE_CURSOR` with `resource_id = 0`).
    Hide,
}

/// Sentinel `(x, y)` coordinate used with `pixels == None` to explicitly hide an active cursor.
pub const CURSOR_HIDE_COORD: i32 = i32::MIN;

/// Validate `set_cursor` arguments and decide the Virtio-GPU cursor action.
#[allow(clippy::too_many_arguments)]
pub fn validate_cursor(
    mode_w: u32,
    mode_h: u32,
    x: i32,
    y: i32,
    hot_x: u32,
    hot_y: u32,
    has_pixels: bool,
    cursor_visible: bool,
    cur_hot_x: u32,
    cur_hot_y: u32,
) -> Result<CursorAction, ProtoError> {
    if hot_x >= CURSOR_WIDTH || hot_y >= CURSOR_HEIGHT {
        return Err(ProtoError::HotspotOutside);
    }
    if !has_pixels && x == CURSOR_HIDE_COORD && y == CURSOR_HIDE_COORD {
        return Ok(CursorAction::Hide);
    }
    let min_x = -(CURSOR_WIDTH as i32);
    let min_y = -(CURSOR_HEIGHT as i32);
    let max_x = mode_w as i32;
    let max_y = mode_h as i32;
    if x < min_x || x > max_x || y < min_y || y > max_y {
        return Err(ProtoError::PositionOutside);
    }
    if has_pixels {
        Ok(CursorAction::UploadAndShow { x, y, hot_x, hot_y })
    } else if !cursor_visible {
        Ok(CursorAction::Hide)
    } else if hot_x == cur_hot_x && hot_y == cur_hot_y {
        Ok(CursorAction::Move { x, y })
    } else {
        Ok(CursorAction::UpdateHotspot { x, y, hot_x, hot_y })
    }
}

/// Convert one 4-byte `[R, G, B, A]` pixel to a little-endian `B8G8R8A8_UNORM` word
/// (`[B, G, R, A]` in memory, matching QEMU's hardware cursor `PIXMAN_a8r8g8b8` layout).
#[inline]
pub const fn rgba_to_bgra_u32(rgba: [u8; 4]) -> u32 {
    u32::from_le_bytes([rgba[2], rgba[1], rgba[0], rgba[3]])
}

/// Smallest power-of-two `bits` (`>= 12`) such that `2^bits >= bytes`, or `None` on overflow.
pub const fn frame_bits_for(bytes: usize) -> Option<u8> {
    if bytes == 0 {
        return Some(12);
    }
    let aligned = if bytes < 4096 { 4096 } else { bytes };
    let Some(pow2) = aligned.checked_next_power_of_two() else {
        return None;
    };
    Some(pow2.trailing_zeros() as u8)
}

/// Plan one row copy across a list of power-of-two chunk sizes (`>= 4096`, each pixel-aligned).
///
/// Invokes `copy_piece(chunk_idx, local_dst_byte, src_byte_offset, pixel_count)` for each
/// contiguous segment of the row. Returns `Err(ProtoError::Outside)` if `dst + width * 4`
/// exceeds the total backing capacity.
pub fn split_row_across_chunks(
    chunk_lens: &[usize],
    dst_byte: usize,
    src_byte: usize,
    width_pixels: u32,
    mut copy_piece: impl FnMut(usize, usize, usize, u32),
) -> Result<(), ProtoError> {
    if width_pixels == 0 {
        return Ok(());
    }
    if !dst_byte.is_multiple_of(4) {
        return Err(ProtoError::Outside);
    }
    let mut remaining_px = width_pixels;
    let mut cur_dst = dst_byte;
    let mut cur_src = src_byte;
    let mut chunk_start = 0usize;

    for (idx, &len) in chunk_lens.iter().enumerate() {
        if !len.is_multiple_of(4) {
            return Err(ProtoError::Outside);
        }
        let Some(chunk_end) = chunk_start.checked_add(len) else {
            return Err(ProtoError::Outside);
        };
        if cur_dst >= chunk_start && cur_dst < chunk_end {
            let local_dst = cur_dst - chunk_start;
            let avail_bytes = len - local_dst;
            let take_px = remaining_px.min((avail_bytes / 4) as u32);
            if take_px > 0 {
                copy_piece(idx, local_dst, cur_src, take_px);
                let moved = (take_px as usize) * 4;
                cur_dst = cur_dst.checked_add(moved).ok_or(ProtoError::Outside)?;
                cur_src = cur_src.checked_add(moved).ok_or(ProtoError::Outside)?;
                remaining_px -= take_px;
                if remaining_px == 0 {
                    return Ok(());
                }
            }
        }
        chunk_start = chunk_end;
    }

    Err(ProtoError::Outside)
}

// ---------------------------------------------------------------------------
// Comprehensive Host Unit & DST Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn make_display_info_bytes(pmodes: &[DisplayOne]) -> [u8; RESP_DISPLAY_INFO_LEN] {
        let mut buf = [0u8; RESP_DISPLAY_INFO_LEN];
        CtrlHdr::new(RESP_OK_DISPLAY_INFO).encode(&mut buf[..CTRL_HDR_LEN]);
        for (i, pm) in pmodes.iter().enumerate().take(MAX_SCANOUTS) {
            let off = CTRL_HDR_LEN + i * DISPLAY_ONE_LEN;
            pm.encode(&mut buf[off..off + DISPLAY_ONE_LEN]);
        }
        buf
    }

    #[test]
    fn ctrl_hdr_encode_decode_roundtrip() {
        let hdr = CtrlHdr { kind: CMD_TRANSFER_TO_HOST_2D, flags: FLAG_FENCE, fence_id: 0x1122_3344_5566_7788, ctx_id: 7, ring_idx: 3 };
        let mut buf = [0xAAu8; CTRL_HDR_LEN];
        hdr.encode(&mut buf);
        assert_eq!(&buf[0..4], &CMD_TRANSFER_TO_HOST_2D.to_le_bytes());
        assert_eq!(&buf[4..8], &FLAG_FENCE.to_le_bytes());
        assert_eq!(&buf[8..16], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&buf[16..20], &7u32.to_le_bytes());
        assert_eq!(buf[20], 3);
        assert_eq!(&buf[21..24], &[0, 0, 0]);
        assert_eq!(CtrlHdr::decode(&buf), Ok(hdr));
    }

    #[test]
    fn command_wire_layouts_match_virtio_1_2() {
        let info = encode_get_display_info();
        assert_eq!(info.len(), 24);
        assert_eq!(CtrlHdr::decode(&info).unwrap().kind, CMD_GET_DISPLAY_INFO);

        let create = encode_resource_create_2d(42, FORMAT_B8G8R8X8_UNORM, 1280, 800);
        assert_eq!(create.len(), 40);
        assert_eq!(get_u32(&create, 0), CMD_RESOURCE_CREATE_2D);
        assert_eq!(get_u32(&create, 24), 42);
        assert_eq!(get_u32(&create, 28), 2);
        assert_eq!(get_u32(&create, 32), 1280);
        assert_eq!(get_u32(&create, 36), 800);

        let unref = encode_resource_unref(42);
        assert_eq!(unref.len(), 32);
        assert_eq!(get_u32(&unref, 0), CMD_RESOURCE_UNREF);
        assert_eq!(get_u32(&unref, 24), 42);
        assert_eq!(get_u32(&unref, 28), 0);

        let r = GpuRect { x: 10, y: 20, width: 300, height: 200 };
        let scanout = encode_set_scanout(r, 1, 2);
        assert_eq!(scanout.len(), 48);
        assert_eq!(get_u32(&scanout, 0), CMD_SET_SCANOUT);
        assert_eq!(GpuRect::decode(&scanout[24..40]), Ok(r));
        assert_eq!(get_u32(&scanout, 40), 1);
        assert_eq!(get_u32(&scanout, 44), 2);

        let flush = encode_resource_flush(r, 2);
        assert_eq!(flush.len(), 48);
        assert_eq!(get_u32(&flush, 0), CMD_RESOURCE_FLUSH);
        assert_eq!(GpuRect::decode(&flush[24..40]), Ok(r));
        assert_eq!(get_u32(&flush, 40), 2);
        assert_eq!(get_u32(&flush, 44), 0);

        let xfer = encode_transfer_to_host_2d(r, 0x1_0000_0040, 2);
        assert_eq!(xfer.len(), 56);
        assert_eq!(get_u32(&xfer, 0), CMD_TRANSFER_TO_HOST_2D);
        assert_eq!(GpuRect::decode(&xfer[24..40]), Ok(r));
        assert_eq!(get_u64(&xfer, 40), 0x1_0000_0040);
        assert_eq!(get_u32(&xfer, 48), 2);
        assert_eq!(get_u32(&xfer, 52), 0);

        let detach = encode_resource_detach_backing(2);
        assert_eq!(detach.len(), 32);
        assert_eq!(get_u32(&detach, 0), CMD_RESOURCE_DETACH_BACKING);
        assert_eq!(get_u32(&detach, 24), 2);

        let upd = encode_update_cursor(CursorPos { scanout_id: 1, x: -5, y: 120 }, 101, 12, 34);
        assert_eq!(upd.len(), 56);
        assert_eq!(get_u32(&upd, 0), CMD_UPDATE_CURSOR);
        assert_eq!(get_u32(&upd, 24), 1);
        assert_eq!(get_u32(&upd, 28) as i32, -5);
        assert_eq!(get_u32(&upd, 32) as i32, 120);
        assert_eq!(get_u32(&upd, 40), 101);
        assert_eq!(get_u32(&upd, 44), 12);
        assert_eq!(get_u32(&upd, 48), 34);

        let mov = encode_move_cursor(CursorPos { scanout_id: 0, x: 400, y: 300 }, 101, 12, 34);
        assert_eq!(mov.len(), 56);
        assert_eq!(get_u32(&mov, 0), CMD_MOVE_CURSOR);
        assert_eq!(get_u32(&mov, 24), 0);
        assert_eq!(get_u32(&mov, 28), 400);
        assert_eq!(get_u32(&mov, 32), 300);
        assert_eq!(get_u32(&mov, 40), 101);
        assert_eq!(get_u32(&mov, 44), 12);
        assert_eq!(get_u32(&mov, 48), 34);
    }

    #[test]
    fn attach_backing_encoding_and_bounds() {
        let entries = [MemEntry { addr: 0x10_0020_0000, length: 0x20_0000 }, MemEntry { addr: 0x10_0040_0000, length: 0x10_0000 }];
        let mut out = [0u8; 128];
        let n = encode_resource_attach_backing(7, &entries, &mut out).unwrap();
        assert_eq!(n, 32 + 2 * 16);
        assert_eq!(get_u32(&out, 0), CMD_RESOURCE_ATTACH_BACKING);
        assert_eq!(get_u32(&out, 24), 7);
        assert_eq!(get_u32(&out, 28), 2);
        assert_eq!(get_u64(&out, 32), 0x10_0020_0000);
        assert_eq!(get_u32(&out, 40), 0x20_0000);
        assert_eq!(get_u64(&out, 48), 0x10_0040_0000);
        assert_eq!(get_u32(&out, 56), 0x10_0000);

        // Empty entries refused.
        assert_eq!(encode_resource_attach_backing(7, &[], &mut out), Err(ProtoError::InvalidBackingEntries));
        // Too-small buffer refused.
        let mut tiny = [0u8; 63];
        assert_eq!(encode_resource_attach_backing(7, &entries, &mut tiny), Err(ProtoError::BufferTooSmall));
        // Too many entries refused.
        let huge = vec![MemEntry { addr: 0x1000, length: 0x1000 }; MAX_BACKING_ENTRIES + 1];
        let mut big = vec![0u8; 8192];
        assert_eq!(encode_resource_attach_backing(7, &huge, &mut big), Err(ProtoError::InvalidBackingEntries));
    }

    #[test]
    fn response_decoders_reject_hostile_and_truncated_payloads() {
        // Truncated nodata
        assert_eq!(decode_nodata_resp(&[0u8; 23]), Err(ProtoError::Truncated));

        // Valid nodata
        let mut ok = [0u8; CTRL_HDR_LEN];
        CtrlHdr::new(RESP_OK_NODATA).encode(&mut ok);
        assert_eq!(decode_nodata_resp(&ok).unwrap().kind, RESP_OK_NODATA);

        // Device error responses
        for code in [
            RESP_ERR_UNSPEC,
            RESP_ERR_OUT_OF_MEMORY,
            RESP_ERR_INVALID_SCANOUT_ID,
            RESP_ERR_INVALID_RESOURCE_ID,
            RESP_ERR_INVALID_CONTEXT_ID,
            RESP_ERR_INVALID_PARAMETER,
        ] {
            let mut err = [0u8; CTRL_HDR_LEN];
            CtrlHdr::new(code).encode(&mut err);
            assert_eq!(decode_nodata_resp(&err), Err(ProtoError::DeviceRefused(code)));
            assert_eq!(decode_display_info(&err), Err(ProtoError::DeviceRefused(code)));
        }

        // Unexpected response kind
        let mut bogus = [0u8; RESP_DISPLAY_INFO_LEN];
        CtrlHdr::new(0xDEAD_BEEF).encode(&mut bogus);
        assert_eq!(decode_nodata_resp(&bogus), Err(ProtoError::UnexpectedResponse(0xDEAD_BEEF)));
        assert_eq!(decode_display_info(&bogus), Err(ProtoError::UnexpectedResponse(0xDEAD_BEEF)));

        // Truncated display info (header claims RESP_OK_DISPLAY_INFO, payload short by 1 byte)
        let full = make_display_info_bytes(&[]);
        assert_eq!(decode_display_info(&full[..RESP_DISPLAY_INFO_LEN - 1]), Err(ProtoError::Truncated));
        assert_eq!(decode_display_info(&full[..CTRL_HDR_LEN]), Err(ProtoError::Truncated));
        assert!(decode_display_info(&full).is_ok());
    }

    #[test]
    fn dual_output_layout_synthesizes_horizontal_positions_when_all_zero() {
        let pmodes = [
            DisplayOne { rect: GpuRect { x: 0, y: 0, width: 1280, height: 800 }, enabled: 1, flags: 0 },
            DisplayOne { rect: GpuRect { x: 0, y: 0, width: 1920, height: 1080 }, enabled: 1, flags: 0 },
        ];
        let raw = make_display_info_bytes(&pmodes);
        let info = decode_display_info(&raw).unwrap();
        let table = OutputTable::from_display_info(&info, 2).unwrap();
        assert_eq!(table.len(), 2);
        let o0 = table.get(0).unwrap();
        let o1 = table.get(1).unwrap();
        assert_eq!((o0.id, o0.scanout_id, o0.x, o0.y, o0.width, o0.height), (0, 0, 0, 0, 1280, 800));
        assert_eq!((o1.id, o1.scanout_id, o1.x, o1.y, o1.width, o1.height), (1, 1, 1280, 0, 1920, 1080));
        assert_eq!(o0.refresh_mhz, DEFAULT_REFRESH_MHZ);
        assert!(o0.connected && o1.connected);
        assert!(table.get(2).is_none());
    }

    #[test]
    fn explicit_output_positions_and_non_contiguous_scanouts_are_preserved() {
        let pmodes = [
            DisplayOne { rect: GpuRect { x: 0, y: 0, width: 1024, height: 768 }, enabled: 1, flags: 0 },
            DisplayOne { rect: GpuRect { x: 0, y: 0, width: 0, height: 0 }, enabled: 0, flags: 0 },
            DisplayOne { rect: GpuRect { x: 0, y: 768, width: 1024, height: 768 }, enabled: 1, flags: 0 },
        ];
        let info = decode_display_info(&make_display_info_bytes(&pmodes)).unwrap();
        let table = OutputTable::from_display_info(&info, 4).unwrap();
        assert_eq!(table.len(), 2);
        assert_eq!((table.get(0).unwrap().scanout_id, table.get(0).unwrap().x, table.get(0).unwrap().y), (0, 0, 0));
        assert_eq!((table.get(1).unwrap().scanout_id, table.get(1).unwrap().x, table.get(1).unwrap().y), (2, 0, 768));
    }

    #[test]
    fn output_table_caps_at_max_outputs_and_rejects_bad_modes() {
        // 6 enabled outputs capped to MAX_OUTPUTS (4)
        let six = [DisplayOne { rect: GpuRect { x: 0, y: 0, width: 800, height: 600 }, enabled: 1, flags: 0 }; 6];
        let info = decode_display_info(&make_display_info_bytes(&six)).unwrap();
        let table = OutputTable::from_display_info(&info, 6).unwrap();
        assert_eq!(table.len(), MAX_OUTPUTS);
        assert_eq!(table.get(3).unwrap().x, 2400);

        // Zero enabled outputs
        let none = decode_display_info(&make_display_info_bytes(&[])).unwrap();
        assert_eq!(OutputTable::from_display_info(&none, 2), Err(ProtoError::NoEnabledOutputs));

        // Invalid num_scanouts
        assert_eq!(OutputTable::from_display_info(&info, 0), Err(ProtoError::InvalidScanoutCount(0)));
        assert_eq!(OutputTable::from_display_info(&info, 17), Err(ProtoError::InvalidScanoutCount(17)));

        // Zero width on enabled scanout
        let zero_w = [DisplayOne { rect: GpuRect { x: 0, y: 0, width: 0, height: 800 }, enabled: 1, flags: 0 }];
        assert_eq!(
            OutputTable::from_display_info(&decode_display_info(&make_display_info_bytes(&zero_w)).unwrap(), 1),
            Err(ProtoError::InvalidMode)
        );

        // Oversized width (> 16384)
        let huge_w = [DisplayOne { rect: GpuRect { x: 0, y: 0, width: MAX_DIM + 1, height: 800 }, enabled: 1, flags: 0 }];
        assert_eq!(
            OutputTable::from_display_info(&decode_display_info(&make_display_info_bytes(&huge_w)).unwrap(), 1),
            Err(ProtoError::InvalidMode)
        );

        // Overflowing origin coordinate (> i32::MAX)
        let bad_x = [DisplayOne { rect: GpuRect { x: (i32::MAX as u32) + 1, y: 0, width: 640, height: 480 }, enabled: 1, flags: 0 }];
        assert_eq!(
            OutputTable::from_display_info(&decode_display_info(&make_display_info_bytes(&bad_x)).unwrap(), 1),
            Err(ProtoError::InvalidMode)
        );
    }

    #[test]
    fn present_validation_catches_overflows_and_out_of_bounds() {
        let frame = 1280u64 * 800 * 4;
        // Full screen
        assert_eq!(validate_present(1280, 800, GpuRect { x: 0, y: 0, width: 1280, height: 800 }, 0, 1280, frame), Ok(true));
        // Empty rect is a valid no-op
        assert_eq!(validate_present(1280, 800, GpuRect { x: 1280, y: 800, width: 0, height: 10 }, 0, 0, 0), Ok(false));
        assert_eq!(validate_present(1280, 800, GpuRect { x: 0, y: 0, width: 10, height: 0 }, u64::MAX, 0, 0), Ok(false));
        // Partial rect with unaligned byte offset
        assert_eq!(validate_present(1280, 800, GpuRect { x: 100, y: 50, width: 64, height: 32 }, 3, 128, frame), Ok(true));
        // Off by 1 pixel right
        assert_eq!(validate_present(1280, 800, GpuRect { x: 1200, y: 0, width: 81, height: 10 }, 0, 100, frame), Err(ProtoError::Outside));
        // x + width u32 wraparound attack
        assert_eq!(
            validate_present(1280, 800, GpuRect { x: u32::MAX, y: 0, width: 10, height: 10 }, 0, 10, frame),
            Err(ProtoError::Outside)
        );
        // stride < width
        assert_eq!(validate_present(1280, 800, GpuRect { x: 0, y: 0, width: 64, height: 2 }, 0, 63, frame), Err(ProtoError::Outside));
        // offset overflow
        assert_eq!(
            validate_present(1280, 800, GpuRect { x: 0, y: 0, width: 1, height: 1 }, u64::MAX - 2, 1, u64::MAX),
            Err(ProtoError::Outside)
        );
        // Off by 1 byte past frame_len
        let exact = framebuffer::byte_end(0, 10, 10, 10).unwrap();
        assert_eq!(validate_present(1280, 800, GpuRect { x: 0, y: 0, width: 10, height: 10 }, 0, 10, exact), Ok(true));
        assert_eq!(validate_present(1280, 800, GpuRect { x: 0, y: 0, width: 10, height: 10 }, 0, 10, exact - 1), Err(ProtoError::Outside));
    }

    #[test]
    fn transfer_offset_and_rgba_bgra_conversion() {
        assert_eq!(transfer_offset(GpuRect { x: 0, y: 0, width: 10, height: 10 }, 1280), Some(0));
        assert_eq!(transfer_offset(GpuRect { x: 10, y: 5, width: 20, height: 20 }, 1280), Some((5 * 1280 + 10) * 4));
        assert_eq!(rgba_to_bgra_u32([0x11, 0x22, 0x33, 0xFF]).to_le_bytes(), [0x33, 0x22, 0x11, 0xFF]);
    }

    #[test]
    fn cursor_hotspot_and_bounds_validation() {
        // Upload valid
        assert_eq!(
            validate_cursor(1280, 800, 100, 200, 0, 0, true, false, 0, 0),
            Ok(CursorAction::UploadAndShow { x: 100, y: 200, hot_x: 0, hot_y: 0 })
        );
        // Edge hotspot (63, 63) and partially off left/top (-64, -64)
        assert_eq!(
            validate_cursor(1280, 800, -64, -64, 63, 63, true, false, 0, 0),
            Ok(CursorAction::UploadAndShow { x: -64, y: -64, hot_x: 63, hot_y: 63 })
        );
        // Hotspot >= 64 refused
        assert_eq!(validate_cursor(1280, 800, 0, 0, 64, 0, true, false, 0, 0), Err(ProtoError::HotspotOutside));
        assert_eq!(validate_cursor(1280, 800, 0, 0, 0, 64, false, true, 0, 0), Err(ProtoError::HotspotOutside));
        // Position outside refused
        assert_eq!(validate_cursor(1280, 800, -65, 0, 0, 0, true, false, 0, 0), Err(ProtoError::PositionOutside));
        assert_eq!(validate_cursor(1280, 800, 1281, 0, 0, 0, true, false, 0, 0), Err(ProtoError::PositionOutside));
        assert_eq!(validate_cursor(1280, 800, 0, 801, 0, 0, false, true, 0, 0), Err(ProtoError::PositionOutside));
        // Move with same hotspot
        assert_eq!(validate_cursor(1280, 800, 50, 60, 4, 4, false, true, 4, 4), Ok(CursorAction::Move { x: 50, y: 60 }));
        // Move with changed hotspot triggers UpdateHotspot
        assert_eq!(
            validate_cursor(1280, 800, 50, 60, 8, 8, false, true, 4, 4),
            Ok(CursorAction::UpdateHotspot { x: 50, y: 60, hot_x: 8, hot_y: 8 })
        );
        // Hide sentinel
        assert_eq!(validate_cursor(1280, 800, CURSOR_HIDE_COORD, CURSOR_HIDE_COORD, 0, 0, false, true, 0, 0), Ok(CursorAction::Hide));
        // No pixels when not visible -> Hide
        assert_eq!(validate_cursor(1280, 800, 0, 0, 0, 0, false, false, 0, 0), Ok(CursorAction::Hide));
    }

    #[test]
    fn split_row_across_chunks_handles_boundaries_exactly() {
        let chunks = [4096usize, 4096usize, 4096usize];
        let mut pieces: Vec<(usize, usize, usize, u32)> = Vec::new();
        // Start 12 bytes (3 pixels) before end of chunk 0, copy 10 pixels (40 bytes) -> 3 px in chunk 0, 7 px in chunk 1.
        split_row_across_chunks(&chunks, 4096 - 12, 100, 10, |idx, local, src, px| {
            pieces.push((idx, local, src, px));
        })
        .unwrap();
        assert_eq!(pieces, vec![(0, 4084, 100, 3), (1, 0, 112, 7)]);

        // Row exceeding total backing size fails cleanly.
        let err = split_row_across_chunks(&chunks, 12280, 0, 3, |_, _, _, _| {});
        assert_eq!(err, Err(ProtoError::Outside));

        // Unaligned destination byte offset near chunk boundary never underflows/panics.
        let err = split_row_across_chunks(&chunks, 4093, 0, 4, |_, _, _, _| {});
        assert_eq!(err, Err(ProtoError::Outside));
    }

    #[test]
    fn zero_copy_backing_entries_and_command_encoding() {
        let scanout_bytes = backing_bytes(1280, 800).unwrap(); // 4_096_000
        let frame_bytes = 1usize << 22; // 4 MiB (4_194_304 >= 4_096_000)
        let dma_addr = 0x0000_0010_4000_0000u64;
        let mut entries = [MemEntry::default(); 8];

        let (count, attached) = build_zero_copy_entries(dma_addr, frame_bytes, scanout_bytes, &mut entries).unwrap();
        assert_eq!(count, 1);
        assert_eq!(attached, frame_bytes);
        assert_eq!(entries[0], MemEntry { addr: dma_addr, length: frame_bytes as u32 });

        // Encode RESOURCE_ATTACH_BACKING + RESOURCE_DETACH_BACKING and verify wire bytes.
        let mut wire = [0u8; 128];
        let n = encode_resource_attach_backing(1, &entries[..count], &mut wire).unwrap();
        assert_eq!(n, RESOURCE_ATTACH_BACKING_HDR_LEN + MEM_ENTRY_LEN);
        assert_eq!(get_u32(&wire, 0), CMD_RESOURCE_ATTACH_BACKING);
        assert_eq!(get_u32(&wire, 24), 1);
        assert_eq!(get_u32(&wire, 28), 1);
        assert_eq!(get_u64(&wire, 32), dma_addr);
        assert_eq!(get_u32(&wire, 40), frame_bytes as u32);
        assert_eq!(get_u32(&wire, 44), 0);

        let detach = encode_resource_detach_backing(1);
        assert_eq!(get_u32(&detach, 0), CMD_RESOURCE_DETACH_BACKING);
        assert_eq!(get_u32(&detach, 24), 1);

        // Strict bounds: frame smaller than scanout refused.
        assert_eq!(build_zero_copy_entries(dma_addr, scanout_bytes - 1, scanout_bytes, &mut entries), Err(ProtoError::Outside));
        // Zero scanout size refused.
        assert_eq!(build_zero_copy_entries(dma_addr, frame_bytes, 0, &mut entries), Err(ProtoError::Outside));
        // DMA address overflow refused.
        assert_eq!(build_zero_copy_entries(u64::MAX - 4095, 8192, 4096, &mut entries), Err(ProtoError::Outside));
        // Large (> 1 GiB) frame splits cleanly into 1 GiB MemEntries.
        let two_gib = 1usize << 31;
        let (big_count, big_attached) = build_zero_copy_entries(0x1_0000_0000, two_gib, scanout_bytes, &mut entries).unwrap();
        assert_eq!(big_count, 2);
        assert_eq!(big_attached, two_gib);
        assert_eq!(entries[0], MemEntry { addr: 0x1_0000_0000, length: 1 << 30 });
        assert_eq!(entries[1], MemEntry { addr: 0x1_4000_0000, length: 1 << 30 });
    }

    #[test]
    fn zero_copy_present_eligibility_and_dirty_rect_transfer_offsets() {
        let mode_w = 1920u32;
        let mode_h = 1080u32;
        let attached_len = 1usize << 24; // 16 MiB (>= 1920*1080*4 = 8_294_400)

        // Arbitrary dirty rects with stride == mode_w.
        let cases = [
            GpuRect { x: 0, y: 0, width: 1920, height: 1080 },
            GpuRect { x: 1, y: 1, width: 1, height: 1 },
            GpuRect { x: 37, y: 213, width: 511, height: 277 },
            GpuRect { x: 1919, y: 1079, width: 1, height: 1 },
            GpuRect { x: 1000, y: 500, width: 920, height: 580 },
        ];
        for r in cases {
            let off = transfer_offset(r, mode_w).unwrap();
            assert_eq!(off, (u64::from(r.y) * u64::from(mode_w) + u64::from(r.x)) * 4);
            assert_eq!(validate_present(mode_w, mode_h, r, off, mode_w, attached_len as u64), Ok(true));
            assert!(can_zero_copy_present(mode_w, r, off, mode_w, attached_len));
            let xfer = encode_transfer_to_host_2d(r, off, 2);
            assert_eq!(GpuRect::decode(&xfer[24..40]), Ok(r));
            assert_eq!(get_u64(&xfer, 40), off);
            assert_eq!(get_u32(&xfer, 48), 2);
        }

        // Double-buffered second page at +8_294_400 inside 16 MiB frame still zero-copy!
        let r = GpuRect { x: 64, y: 32, width: 128, height: 64 };
        let page2_off = 8_294_400u64 + transfer_offset(r, mode_w).unwrap();
        assert!(can_zero_copy_present(mode_w, r, page2_off, mode_w, attached_len));

        // Single-row rect with non-mode_w stride is still zero-copy (stride unused on 1 row).
        assert!(can_zero_copy_present(mode_w, GpuRect { x: 10, y: 20, width: 64, height: 1 }, 0, 64, attached_len));

        // Multi-row rect with stride != mode_w must fall back (returns false).
        assert!(!can_zero_copy_present(mode_w, GpuRect { x: 10, y: 20, width: 64, height: 2 }, 0, 64, attached_len));

        // Offset extending past attached_len returns false.
        assert!(!can_zero_copy_present(
            mode_w,
            GpuRect { x: 0, y: 0, width: 100, height: 10 },
            (attached_len - 16) as u64,
            mode_w,
            attached_len
        ));

        // Offset exceeding QEMU's 32-bit `src_offset` limit must fall back to Copied.
        let huge_attached = usize::MAX;
        assert!(!can_zero_copy_present(
            mode_w,
            GpuRect { x: 0, y: 0, width: 16, height: 1 },
            u64::from(u32::MAX) - 16,
            mode_w,
            huge_attached
        ));
    }

    #[test]
    fn present_pool_multi_slot_alloc_out_of_order_reclaim_and_deadlines() {
        let mut pool: PresentPool<Option<u32>> = PresentPool::new();
        assert!(pool.is_empty());
        assert!(pool.has_free_slot());
        assert_eq!(pool.oldest_submitted_at(), None);

        // Verify slot offsets never overlap each other or the admin region.
        for s in 0..PRESENT_SLOTS {
            let (xo, fo) = present_slot_offsets(s).unwrap();
            assert_eq!(xo, s * PRESENT_SLOT_STRIDE);
            assert_eq!(fo, xo + PRESENT_FLUSH_OFFSET);
            assert!(fo + PRESENT_FLUSH_OFFSET <= ADMIN_BUF_OFFSET);
        }
        assert_eq!(present_slot_offsets(PRESENT_SLOTS), None);
        const { assert!(ADMIN_BUF_OFFSET + ADMIN_BUF_LEN == 4096) };

        // Fill all 8 slots across 4 outputs.
        let mut allocated = Vec::new();
        for i in 0..PRESENT_SLOTS {
            let out = (i % MAX_OUTPUTS) as u32;
            let t_xfer = (i as u64) * 2 + 10;
            let t_flush = (i as u64) * 2 + 11;
            let ts = 1_000 + (i as u64) * 100;
            let idx = pool.alloc(out, t_xfer, t_flush, ts, Some(i as u32)).unwrap();
            assert_eq!(idx, i);
            allocated.push((idx, out, t_xfer, t_flush));
        }
        assert!(!pool.has_free_slot());
        assert_eq!(pool.active_count(), PRESENT_SLOTS);
        assert_eq!(pool.oldest_submitted_at(), Some(1_000));
        assert!(pool.has_output(0) && pool.has_output(3));
        // 9th allocation fails when full.
        assert_eq!(pool.alloc(0, 999, 1000, 9_999, None), None);

        // Complete slot 1 OUT OF ORDER (flush arrives before transfer!).
        assert_eq!(pool.complete_token(13, 24), TokenMatch::Partial { slot_idx: 1 });
        // Duplicate completion of already-completed token 13 is rejected as Unknown.
        assert_eq!(pool.complete_token(13, 24), TokenMatch::Unknown);
        assert_eq!(
            pool.complete_token(12, 24),
            TokenMatch::Finished(CompletedPresent { slot_idx: 1, output: 1, xfer_written: 24, flush_written: 24, done: Some(1) })
        );
        assert_eq!(pool.active_count(), PRESENT_SLOTS - 1);
        assert!(pool.has_free_slot());
        // Oldest is still slot 0 (1_000).
        assert_eq!(pool.oldest_submitted_at(), Some(1_000));

        // Reclaimed slot 1 is immediately reused.
        assert_eq!(pool.alloc(1, 200, 201, 2_500, Some(99)), Some(1));
        assert!(!pool.has_free_slot());

        // Complete slot 0 -> oldest advances to slot 2 (1_200).
        assert_eq!(pool.complete_token(10, 24), TokenMatch::Partial { slot_idx: 0 });
        assert!(matches!(pool.complete_token(11, 24), TokenMatch::Finished(c) if c.slot_idx == 0 && c.done == Some(0)));
        assert_eq!(pool.oldest_submitted_at(), Some(1_200));

        // Cancel slot 1 returns its done payload and frees it.
        assert_eq!(pool.cancel_slot(1), Some(Some(99)));
        assert_eq!(pool.cancel_slot(1), None);

        // Drain remaining slots 2..8.
        for &(idx, out, tx, tf) in &allocated[2..] {
            assert_eq!(pool.complete_token(tx, 24), TokenMatch::Partial { slot_idx: idx });
            assert_eq!(
                pool.complete_token(tf, 24),
                TokenMatch::Finished(CompletedPresent {
                    slot_idx: idx,
                    output: out,
                    xfer_written: 24,
                    flush_written: 24,
                    done: Some(idx as u32),
                })
            );
        }
        assert!(pool.is_empty());
        assert_eq!(pool.oldest_submitted_at(), None);
        assert!(!pool.has_output(0));
        assert_eq!(pool.complete_token(10, 24), TokenMatch::Unknown);
        // Distinct tokens are required for every batch.
        assert_eq!(pool.alloc(0, 77, 77, 3_000, None), None);
    }

    #[test]
    fn strided_zero_copy_present_validation() {
        let r = GpuRect { x: 0, y: 0, width: 64, height: 64 };
        // Non-scanout stride (64 != 1280) fails single-command zero-copy, succeeds strided zero-copy.
        assert!(!can_zero_copy_present(1280, r, 0, 64, 1280 * 800 * 4));
        assert!(can_strided_zero_copy_present(r, 0, 64, 1280 * 800 * 4));
        // Stride < rect.width or exceeding attached_len is rejected.
        assert!(!can_strided_zero_copy_present(r, 0, 32, 1280 * 800 * 4));
        assert!(!can_strided_zero_copy_present(r, 0, 64, 64 * 64 * 4 - 4));
        // Offsets above QEMU's 32-bit src_offset range are rejected.
        assert!(!can_strided_zero_copy_present(r, u64::from(u32::MAX), 64, usize::MAX));
    }

    #[test]
    fn hostile_response_boundaries_and_overflowing_layouts() {
        // Error boundary codes: 0x11FF is Unexpected, 0x1200..0x12FF is DeviceRefused, 0x1300 is Unexpected.
        for (code, expected_err) in [
            (0x11FFu32, ProtoError::UnexpectedResponse(0x11FF)),
            (0x1200u32, ProtoError::DeviceRefused(0x1200)),
            (0x12FFu32, ProtoError::DeviceRefused(0x12FF)),
            (0x1300u32, ProtoError::UnexpectedResponse(0x1300)),
        ] {
            let mut raw = [0u8; CTRL_HDR_LEN];
            CtrlHdr::new(code).encode(&mut raw);
            assert_eq!(decode_nodata_resp(&raw), Err(expected_err));
        }

        // Enabled scanouts past `num_scanouts` must be ignored.
        let pmodes = [
            DisplayOne { rect: GpuRect { x: 0, y: 0, width: 1024, height: 768 }, enabled: 1, flags: 0 },
            DisplayOne { rect: GpuRect { x: 0, y: 0, width: 0, height: 0 }, enabled: 1, flags: 0 }, // bad, but at index 1 >= num_scanouts=1
        ];
        let info = decode_display_info(&make_display_info_bytes(&pmodes)).unwrap();
        let table = OutputTable::from_display_info(&info, 1).unwrap();
        assert_eq!(table.len(), 1);

        // Non-zero negative-wrapping y coordinate (> i32::MAX) rejected.
        let bad_y = [DisplayOne { rect: GpuRect { x: 0, y: u32::MAX, width: 640, height: 480 }, enabled: 1, flags: 0 }];
        assert_eq!(
            OutputTable::from_display_info(&decode_display_info(&make_display_info_bytes(&bad_y)).unwrap(), 1),
            Err(ProtoError::InvalidMode)
        );
    }
}
