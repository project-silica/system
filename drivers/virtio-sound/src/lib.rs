//! Virtio 1.2 §5.14 Sound device protocol types, stream negotiation, and
//! period scheduler (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! This crate's library core is pure host-testable logic shared by the
//! `virtio-sound` Silica driver binary (`src/main.rs`). All wire structures
//! use explicit little-endian byte encoding/decoding with checked bounds so
//! malformed or hostile device responses fail closed without panicking.
#![no_std]
#![forbid(unsafe_code)]

pub use silica_audio;

use silica_audio::protocol::{Direction, Error, Format, Stats};
use silica_audio::{
    DIR_CAPTURE, DIR_PLAYBACK, HEADER_BYTES, OFF_READ_POS, OFF_WAKE_FLAGS, OFF_WRITE_POS, available_frames, frame_bytes, frame_spans,
    free_frames,
};

// ---------------------------------------------------------------------------
// Virtio-Sound 1.2 (§5.14) Constants
// ---------------------------------------------------------------------------

/// Virtqueue indices (Virtio 1.2 §5.14.2).
pub const VQ_CONTROL: u16 = 0;
pub const VQ_EVENT: u16 = 1;
pub const VQ_TX: u16 = 2;
pub const VQ_RX: u16 = 3;
/// Total number of virtqueues defined by Virtio 1.2 §5.14.2.
pub const VQ_COUNT: u16 = 4;

/// Optional feature bit: device supports control elements (§5.14.3).
pub const F_CTLS: u64 = 1 << 0;

/// PCM dataflow directions (§5.14.6.6).
pub const D_OUTPUT: u8 = 0;
pub const D_INPUT: u8 = 1;

/// Control request codes (§5.14.6).
pub const R_JACK_INFO: u32 = 0x0001;
pub const R_JACK_REMAP: u32 = 0x0002;
pub const R_PCM_INFO: u32 = 0x0100;
pub const R_PCM_SET_PARAMS: u32 = 0x0101;
pub const R_PCM_PREPARE: u32 = 0x0102;
pub const R_PCM_RELEASE: u32 = 0x0103;
pub const R_PCM_START: u32 = 0x0104;
pub const R_PCM_STOP: u32 = 0x0105;
pub const R_CHMAP_INFO: u32 = 0x0200;

/// Asynchronous event codes on `eventq` (§5.14.6.2).
pub const EVT_JACK_CONNECTED: u32 = 0x1000;
pub const EVT_JACK_DISCONNECTED: u32 = 0x1001;
pub const EVT_PCM_PERIOD_ELAPSED: u32 = 0x1100;
pub const EVT_PCM_XRUN: u32 = 0x1101;

/// Common status codes (§5.14.6).
pub const S_OK: u32 = 0x8000;
pub const S_BAD_MSG: u32 = 0x8001;
pub const S_NOT_SUPP: u32 = 0x8002;
pub const S_IO_ERR: u32 = 0x8003;

/// PCM sample format indices (§5.14.6.6.1).
pub const FMT_S16: u8 = 5;
pub const FMT_S24: u8 = 15;
pub const FMT_FLOAT: u8 = 19;

/// PCM frame rate indices (§5.14.6.6.1).
pub const RATE_5512: u8 = 0;
pub const RATE_8000: u8 = 1;
pub const RATE_11025: u8 = 2;
pub const RATE_16000: u8 = 3;
pub const RATE_22050: u8 = 4;
pub const RATE_32000: u8 = 5;
pub const RATE_44100: u8 = 6;
pub const RATE_48000: u8 = 7;
pub const RATE_64000: u8 = 8;
pub const RATE_88200: u8 = 9;
pub const RATE_96000: u8 = 10;
pub const RATE_176400: u8 = 11;
pub const RATE_192000: u8 = 12;
pub const RATE_384000: u8 = 13;

/// Packed wire sizes in bytes.
pub const CONFIG_SIZE: usize = 12;
pub const HDR_SIZE: usize = 4;
pub const EVENT_SIZE: usize = 8;
pub const QUERY_INFO_SIZE: usize = 16;
pub const PCM_HDR_SIZE: usize = 8;
pub const PCM_INFO_SIZE: usize = 32;
pub const PCM_SET_PARAMS_SIZE: usize = 24;
/// `struct virtio_snd_pcm_xfer` is 4 bytes (`le32 stream_id`, §5.14.6.6.3).
pub const PCM_XFER_SIZE: usize = 4;
/// `struct virtio_snd_pcm_status` is 8 bytes (`le32 status` + `le32 latency_bytes`, §5.14.6.6.3).
pub const PCM_STATUS_SIZE: usize = 8;

/// Upper bound on PCM streams queried from device configuration (prevents
/// hostile devices from requesting unbounded control response allocations).
pub const MAX_STREAMS: usize = 64;

/// Number of pipelined DMA period buffers kept in flight while streaming.
pub const PERIOD_COUNT: usize = 4;

/// Default DMA period length in PCM frames (10 ms @ 48 kHz = 480 frames).
pub const DEFAULT_PERIOD_FRAMES: u32 = 480;

/// Byte stride per DMA period buffer slot (supports up to 8 KiB/period, e.g.
/// 96 kHz stereo F32LE = 7680 B). Four slots fit in one 32 KiB DMA frame.
pub const PERIOD_STRIDE_BYTES: usize = 8192;

/// Power-of-two size in bits of one direction's DMA period data frame (32 KiB).
pub const PERIOD_DMA_BITS: u8 = 15;

/// Maximum client-lent ring frame size in bits (16 MiB) accepted by `open_stream`.
pub const MAX_RING_BITS: u8 = 24;

/// Bulk bounce chunk size when `src` and `dst` have mismatched 8-byte alignment
/// phases (2048 B covers a full 1920 B 48 kHz stereo S16LE period in one call).
const COPY_CHUNK: usize = 2048;
/// Small silence slice for leading/trailing sub-word bytes in `zero_period`.
const ZERO8: [u8; 8] = [0u8; 8];

// ---------------------------------------------------------------------------
// Wire Helpers & Errors
// ---------------------------------------------------------------------------

/// Wire-level decoding or device protocol error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer was shorter than the wire structure or declared payload.
    Truncated,
    /// Status word is not a valid `VIRTIO_SND_S_*` code.
    InvalidStatus(u32),
    /// Device returned a valid non-OK status code.
    DeviceStatus(Status),
    /// PCM direction byte is neither `D_OUTPUT` (0) nor `D_INPUT` (1).
    InvalidDirection(u8),
    /// `channels_min` / `channels_max` range is invalid (`min == 0` or `min > max`).
    InvalidChannels { min: u8, max: u8 },
}

/// Validated Virtio-Sound status code (§5.14.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    BadMsg,
    NotSupp,
    IoErr,
}

impl Status {
    /// Decode a raw `le32` status code; rejects any value outside `0x8000..=0x8003`.
    pub const fn from_raw(raw: u32) -> Result<Self, WireError> {
        match raw {
            S_OK => Ok(Self::Ok),
            S_BAD_MSG => Ok(Self::BadMsg),
            S_NOT_SUPP => Ok(Self::NotSupp),
            S_IO_ERR => Ok(Self::IoErr),
            other => Err(WireError::InvalidStatus(other)),
        }
    }

    /// Wire representation of this status code.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Ok => S_OK,
            Self::BadMsg => S_BAD_MSG,
            Self::NotSupp => S_NOT_SUPP,
            Self::IoErr => S_IO_ERR,
        }
    }
}

/// Bitmask for a Virtio-Sound format index (`1 << fmt`).
pub const fn fmt_bit(fmt: u8) -> u64 {
    if fmt < 64 { 1u64 << fmt } else { 0 }
}

/// Bitmask for a Virtio-Sound rate index (`1 << rate`).
pub const fn rate_bit(rate: u8) -> u64 {
    if rate < 64 { 1u64 << rate } else { 0 }
}

/// Sample rate in Hz for a Virtio-Sound `VIRTIO_SND_PCM_RATE_*` index.
pub const fn rate_hz(rate: u8) -> Option<u32> {
    match rate {
        RATE_5512 => Some(5_512),
        RATE_8000 => Some(8_000),
        RATE_11025 => Some(11_025),
        RATE_16000 => Some(16_000),
        RATE_22050 => Some(22_050),
        RATE_32000 => Some(32_000),
        RATE_44100 => Some(44_100),
        RATE_48000 => Some(48_000),
        RATE_64000 => Some(64_000),
        RATE_88200 => Some(88_200),
        RATE_96000 => Some(96_000),
        RATE_176400 => Some(176_400),
        RATE_192000 => Some(192_000),
        RATE_384000 => Some(384_000),
        _ => None,
    }
}

fn read_le32(buf: &[u8], off: usize) -> Result<u32, WireError> {
    let slice = buf.get(off..off + 4).ok_or(WireError::Truncated)?;
    let bytes: [u8; 4] = slice.try_into().map_err(|_| WireError::Truncated)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_le64(buf: &[u8], off: usize) -> Result<u64, WireError> {
    let slice = buf.get(off..off + 8).ok_or(WireError::Truncated)?;
    let bytes: [u8; 8] = slice.try_into().map_err(|_| WireError::Truncated)?;
    Ok(u64::from_le_bytes(bytes))
}

// ---------------------------------------------------------------------------
// Wire Structs (Virtio 1.2 §5.14)
// ---------------------------------------------------------------------------

/// Virtio-Sound device configuration space (`struct virtio_snd_config`, §5.14.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceConfig {
    pub jacks: u32,
    pub streams: u32,
    pub chmaps: u32,
}

impl DeviceConfig {
    /// Decode 12 bytes of device configuration space.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < CONFIG_SIZE {
            return Err(WireError::Truncated);
        }
        Ok(Self { jacks: read_le32(buf, 0)?, streams: read_le32(buf, 4)?, chmaps: read_le32(buf, 8)? })
    }

    /// Encode to 12 little-endian bytes.
    pub fn encode(self) -> [u8; CONFIG_SIZE] {
        let mut out = [0u8; CONFIG_SIZE];
        out[0..4].copy_from_slice(&self.jacks.to_le_bytes());
        out[4..8].copy_from_slice(&self.streams.to_le_bytes());
        out[8..12].copy_from_slice(&self.chmaps.to_le_bytes());
        out
    }

    /// Stream count clamped to [`MAX_STREAMS`].
    pub const fn bounded_streams(self) -> usize {
        if self.streams as usize > MAX_STREAMS { MAX_STREAMS } else { self.streams as usize }
    }
}

/// Common 4-byte header (`struct virtio_snd_hdr`, §5.14.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hdr {
    pub code: u32,
}

impl Hdr {
    pub const fn new(code: u32) -> Self {
        Self { code }
    }

    pub fn encode(self) -> [u8; HDR_SIZE] {
        self.code.to_le_bytes()
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        Ok(Self { code: read_le32(buf, 0)? })
    }

    /// Decode a 4-byte control response header as a validated [`Status`].
    pub fn decode_status(buf: &[u8]) -> Result<Status, WireError> {
        let hdr = Self::decode(buf)?;
        Status::from_raw(hdr.code)
    }
}

/// Asynchronous device event (`struct virtio_snd_event`, §5.14.6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub code: u32,
    pub data: u32,
}

impl Event {
    pub fn encode(self) -> [u8; EVENT_SIZE] {
        let mut out = [0u8; EVENT_SIZE];
        out[0..4].copy_from_slice(&self.code.to_le_bytes());
        out[4..8].copy_from_slice(&self.data.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < EVENT_SIZE {
            return Err(WireError::Truncated);
        }
        Ok(Self { code: read_le32(buf, 0)?, data: read_le32(buf, 4)? })
    }
}

/// Item information query request (`struct virtio_snd_query_info`, §5.14.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryInfo {
    pub code: u32,
    pub start_id: u32,
    pub count: u32,
    pub size: u32,
}

impl QueryInfo {
    /// Construct an `R_PCM_INFO` query for `count` streams starting at `start_id`.
    pub const fn pcm_info(start_id: u32, count: u32) -> Self {
        Self { code: R_PCM_INFO, start_id, count, size: PCM_INFO_SIZE as u32 }
    }

    pub fn encode(self) -> [u8; QUERY_INFO_SIZE] {
        let mut out = [0u8; QUERY_INFO_SIZE];
        out[0..4].copy_from_slice(&self.code.to_le_bytes());
        out[4..8].copy_from_slice(&self.start_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.count.to_le_bytes());
        out[12..16].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < QUERY_INFO_SIZE {
            return Err(WireError::Truncated);
        }
        Ok(Self { code: read_le32(buf, 0)?, start_id: read_le32(buf, 4)?, count: read_le32(buf, 8)?, size: read_le32(buf, 12)? })
    }
}

/// PCM control header (`struct virtio_snd_pcm_hdr`, §5.14.6.6.2).
/// Used for `R_PCM_PREPARE`, `R_PCM_RELEASE`, `R_PCM_START`, and `R_PCM_STOP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmHdr {
    pub code: u32,
    pub stream_id: u32,
}

impl PcmHdr {
    pub const fn new(code: u32, stream_id: u32) -> Self {
        Self { code, stream_id }
    }

    pub const fn prepare(stream_id: u32) -> Self {
        Self::new(R_PCM_PREPARE, stream_id)
    }

    pub const fn release(stream_id: u32) -> Self {
        Self::new(R_PCM_RELEASE, stream_id)
    }

    pub const fn start(stream_id: u32) -> Self {
        Self::new(R_PCM_START, stream_id)
    }

    pub const fn stop(stream_id: u32) -> Self {
        Self::new(R_PCM_STOP, stream_id)
    }

    pub fn encode(self) -> [u8; PCM_HDR_SIZE] {
        let mut out = [0u8; PCM_HDR_SIZE];
        out[0..4].copy_from_slice(&self.code.to_le_bytes());
        out[4..8].copy_from_slice(&self.stream_id.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < PCM_HDR_SIZE {
            return Err(WireError::Truncated);
        }
        Ok(Self { code: read_le32(buf, 0)?, stream_id: read_le32(buf, 4)? })
    }
}

/// PCM stream capability descriptor (`struct virtio_snd_pcm_info`, §5.14.6.6.2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcmInfo {
    pub hda_fn_nid: u32,
    pub features: u32,
    pub formats: u64,
    pub rates: u64,
    pub direction: u8,
    pub channels_min: u8,
    pub channels_max: u8,
}

impl PcmInfo {
    pub fn encode(self) -> [u8; PCM_INFO_SIZE] {
        let mut out = [0u8; PCM_INFO_SIZE];
        out[0..4].copy_from_slice(&self.hda_fn_nid.to_le_bytes());
        out[4..8].copy_from_slice(&self.features.to_le_bytes());
        out[8..16].copy_from_slice(&self.formats.to_le_bytes());
        out[16..24].copy_from_slice(&self.rates.to_le_bytes());
        out[24] = self.direction;
        out[25] = self.channels_min;
        out[26] = self.channels_max;
        out
    }

    /// Decode and validate a 32-byte `PcmInfo` descriptor.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < PCM_INFO_SIZE {
            return Err(WireError::Truncated);
        }
        let direction = buf[24];
        if direction != D_OUTPUT && direction != D_INPUT {
            return Err(WireError::InvalidDirection(direction));
        }
        let channels_min = buf[25];
        let channels_max = buf[26];
        if channels_min == 0 || channels_min > channels_max {
            return Err(WireError::InvalidChannels { min: channels_min, max: channels_max });
        }
        Ok(Self {
            hda_fn_nid: read_le32(buf, 0)?,
            features: read_le32(buf, 4)?,
            formats: read_le64(buf, 8)?,
            rates: read_le64(buf, 16)?,
            direction,
            channels_min,
            channels_max,
        })
    }

    /// Whether this stream supports `channels`, `virtio_format`, and `virtio_rate`.
    pub const fn supports(&self, channels: u8, virtio_format: u8, virtio_rate: u8) -> bool {
        channels >= self.channels_min
            && channels <= self.channels_max
            && (self.formats & fmt_bit(virtio_format)) != 0
            && (self.rates & rate_bit(virtio_rate)) != 0
    }
}

/// Decode an `R_PCM_INFO` response buffer (`virtio_snd_hdr` + `out.len()` `PcmInfo` items).
///
/// Fails closed if:
/// - the buffer is shorter than 4 bytes,
/// - the status code is invalid or non-`S_OK`,
/// - the payload is shorter than `out.len() * PCM_INFO_SIZE`,
/// - any `PcmInfo` item has an invalid direction or channel range.
pub fn decode_pcm_info_response(buf: &[u8], out: &mut [PcmInfo]) -> Result<usize, WireError> {
    let status = Hdr::decode_status(buf)?;
    if status != Status::Ok {
        return Err(WireError::DeviceStatus(status));
    }
    let needed = out.len().checked_mul(PCM_INFO_SIZE).and_then(|n| n.checked_add(HDR_SIZE)).ok_or(WireError::Truncated)?;
    if buf.len() < needed {
        return Err(WireError::Truncated);
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let start = HDR_SIZE + i * PCM_INFO_SIZE;
        *slot = PcmInfo::decode(&buf[start..start + PCM_INFO_SIZE])?;
    }
    Ok(out.len())
}

/// PCM stream parameter request (`struct virtio_snd_pcm_set_params`, §5.14.6.6.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmSetParams {
    pub stream_id: u32,
    pub buffer_bytes: u32,
    pub period_bytes: u32,
    pub features: u32,
    pub channels: u8,
    pub format: u8,
    pub rate: u8,
}

impl PcmSetParams {
    pub fn encode(self) -> [u8; PCM_SET_PARAMS_SIZE] {
        let mut out = [0u8; PCM_SET_PARAMS_SIZE];
        out[0..4].copy_from_slice(&R_PCM_SET_PARAMS.to_le_bytes());
        out[4..8].copy_from_slice(&self.stream_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.buffer_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.period_bytes.to_le_bytes());
        out[16..20].copy_from_slice(&self.features.to_le_bytes());
        out[20] = self.channels;
        out[21] = self.format;
        out[22] = self.rate;
        out[23] = 0;
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < PCM_SET_PARAMS_SIZE {
            return Err(WireError::Truncated);
        }
        let code = read_le32(buf, 0)?;
        if code != R_PCM_SET_PARAMS {
            return Err(WireError::InvalidStatus(code));
        }
        Ok(Self {
            stream_id: read_le32(buf, 4)?,
            buffer_bytes: read_le32(buf, 8)?,
            period_bytes: read_le32(buf, 12)?,
            features: read_le32(buf, 16)?,
            channels: buf[20],
            format: buf[21],
            rate: buf[22],
        })
    }
}

/// PCM I/O transfer header (`struct virtio_snd_pcm_xfer`, §5.14.6.6.3).
///
/// Per Virtio 1.2 §5.14.6.6.3, `virtio_snd_pcm_xfer` consists solely of a
/// 4-byte little-endian `stream_id` (followed directly by PCM frame bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmXfer {
    pub stream_id: u32,
}

impl PcmXfer {
    pub const fn new(stream_id: u32) -> Self {
        Self { stream_id }
    }

    pub fn encode(self) -> [u8; PCM_XFER_SIZE] {
        self.stream_id.to_le_bytes()
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        Ok(Self { stream_id: read_le32(buf, 0)? })
    }
}

/// PCM I/O transfer completion status (`struct virtio_snd_pcm_status`, §5.14.6.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcmStatus {
    pub status: Status,
    pub latency_bytes: u32,
}

impl PcmStatus {
    pub fn encode(self) -> [u8; PCM_STATUS_SIZE] {
        let mut out = [0u8; PCM_STATUS_SIZE];
        out[0..4].copy_from_slice(&self.status.raw().to_le_bytes());
        out[4..8].copy_from_slice(&self.latency_bytes.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < PCM_STATUS_SIZE {
            return Err(WireError::Truncated);
        }
        let status = Status::from_raw(read_le32(buf, 0)?)?;
        let latency_bytes = read_le32(buf, 4)?;
        Ok(Self { status, latency_bytes })
    }
}

// ---------------------------------------------------------------------------
// Stream Negotiation
// ---------------------------------------------------------------------------

/// Negotiated device-wide PCM geometry and discovered stream IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiatedDevice {
    pub playback_stream: Option<u32>,
    pub capture_stream: Option<u32>,
    pub channels: u32,
    pub sample_rate_hz: u32,
    pub period_frames: u32,
    pub frame_bytes: usize,
    pub period_bytes: usize,
    pub format: Format,
    pub virtio_format: u8,
    pub virtio_rate: u8,
}

impl NegotiatedDevice {
    /// Direction capability bitmask for `silica.audio.Device::Info::directions`.
    pub const fn directions_mask(&self) -> u32 {
        let mut mask = 0;
        if self.playback_stream.is_some() {
            mask |= DIR_PLAYBACK;
        }
        if self.capture_stream.is_some() {
            mask |= DIR_CAPTURE;
        }
        mask
    }

    /// Stream ID for `direction`, if exposed by the device.
    pub const fn stream_id(&self, direction: Direction) -> Option<u32> {
        match direction {
            Direction::Playback => self.playback_stream,
            Direction::Capture => self.capture_stream,
            Direction::Unknown(_) => None,
        }
    }

    /// Build `R_PCM_SET_PARAMS` for `stream_id` with `period_count` hardware periods.
    pub const fn set_params(&self, stream_id: u32, period_count: u32) -> PcmSetParams {
        let period_bytes = self.period_bytes as u32;
        PcmSetParams {
            stream_id,
            buffer_bytes: period_bytes.saturating_mul(period_count),
            period_bytes,
            features: 0,
            channels: self.channels as u8,
            format: self.virtio_format,
            rate: self.virtio_rate,
        }
    }
}

/// Format preference order: S16LE first (standard desktop/QEMU default), then S24LE, then F32LE.
const PREFERRED_FORMATS: [(u8, Format); 3] = [(FMT_S16, Format::PcmS16le), (FMT_S24, Format::PcmS24le), (FMT_FLOAT, Format::PcmF32le)];

/// Sample rate preference order: 48 kHz first, then 44.1 kHz, 96 kHz, 32 kHz, 16 kHz.
const PREFERRED_RATES: [(u8, u32); 5] =
    [(RATE_48000, 48_000), (RATE_44100, 44_100), (RATE_96000, 96_000), (RATE_32000, 32_000), (RATE_16000, 16_000)];

/// Channel count preference order: stereo first, then mono.
const PREFERRED_CHANNELS: [u8; 2] = [2, 1];

/// Negotiate playback (and matching capture, if exposed) stream geometry from
/// the `PcmInfo` descriptors returned by `R_PCM_INFO`.
///
/// Strongly prefers stereo 48 kHz S16LE (480 frames = 10 ms = 1920 bytes/period).
/// Falls back across supported channels/rates/formats while keeping
/// `period_bytes <= PERIOD_STRIDE_BYTES`.
pub fn negotiate_streams(infos: &[PcmInfo]) -> Option<NegotiatedDevice> {
    let has_playback = infos.iter().any(|p| p.direction == D_OUTPUT);
    let primary_dir = if has_playback { D_OUTPUT } else { D_INPUT };

    for &channels in &PREFERRED_CHANNELS {
        for &(virtio_rate, sample_rate_hz) in &PREFERRED_RATES {
            for &(virtio_format, format) in &PREFERRED_FORMATS {
                let Some(fb) = frame_bytes(u32::from(channels), format) else { continue };
                let period_frames = sample_rate_hz / 100; // 10 ms period (480 @ 48 kHz)
                if period_frames == 0 {
                    continue;
                }
                let Some(period_bytes) = (period_frames as usize).checked_mul(fb) else { continue };
                if period_bytes == 0 || period_bytes > PERIOD_STRIDE_BYTES {
                    continue;
                }

                let primary_id = infos
                    .iter()
                    .enumerate()
                    .find(|(_, p)| p.direction == primary_dir && p.supports(channels, virtio_format, virtio_rate))
                    .map(|(idx, _)| idx as u32);

                let Some(primary_id) = primary_id else { continue };

                let (playback_stream, capture_stream) = if primary_dir == D_OUTPUT {
                    let capture_id = infos
                        .iter()
                        .enumerate()
                        .find(|(_, p)| p.direction == D_INPUT && p.supports(channels, virtio_format, virtio_rate))
                        .map(|(idx, _)| idx as u32);
                    (Some(primary_id), capture_id)
                } else {
                    (None, Some(primary_id))
                };

                return Some(NegotiatedDevice {
                    playback_stream,
                    capture_stream,
                    channels: u32::from(channels),
                    sample_rate_hz,
                    period_frames,
                    frame_bytes: fb,
                    period_bytes,
                    format,
                    virtio_format,
                    virtio_rate,
                });
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Memory Abstractions (Shared by Silica Mmio & Host DST)
// ---------------------------------------------------------------------------

/// Byte-slice memory backing (DMA period buffers or shared ring regions).
pub trait ByteMem {
    /// Total byte length of this backing region.
    fn len(&self) -> usize;

    /// Whether this backing region is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Backing address offset modulo 8 (`0` means 8-byte aligned for `read_u64`/`write_u64`).
    fn align8_offset(&self, offset: usize) -> usize {
        offset & 7
    }

    /// Read one 64-bit little-endian word at an 8-byte aligned `offset`.
    fn read_u64(&self, offset: usize) -> u64 {
        let mut buf = [0u8; 8];
        self.read_bytes(offset, &mut buf);
        u64::from_le_bytes(buf)
    }

    /// Write one 64-bit little-endian word at an 8-byte aligned `offset`.
    fn write_u64(&self, offset: usize, value: u64) {
        self.write_bytes(offset, &value.to_le_bytes());
    }

    fn read_bytes(&self, offset: usize, out: &mut [u8]);
    fn write_bytes(&self, offset: usize, src: &[u8]);
}

/// Client-lent PCM ring memory accessed with acquire/release header ordering.
pub trait RingMem: ByteMem {
    fn load_acquire_u32(&self, offset: usize) -> u32;
    fn store_release_u32(&self, offset: usize, value: u32);
}

impl ByteMem for silica_rt::mmio::Mmio {
    fn len(&self) -> usize {
        silica_rt::mmio::Mmio::len(self)
    }

    fn align8_offset(&self, offset: usize) -> usize {
        self.addr().wrapping_add(offset) & 7
    }

    fn read_u64(&self, offset: usize) -> u64 {
        self.read64(offset)
    }

    fn write_u64(&self, offset: usize, value: u64) {
        self.write64(offset, value);
    }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) {
        silica_rt::mmio::Mmio::read_bytes(self, offset, out);
    }

    fn write_bytes(&self, offset: usize, src: &[u8]) {
        silica_rt::mmio::Mmio::write_bytes(self, offset, src);
    }
}

impl RingMem for silica_rt::mmio::Mmio {
    fn load_acquire_u32(&self, offset: usize) -> u32 {
        self.load_acquire32(offset)
    }

    fn store_release_u32(&self, offset: usize, value: u32) {
        self.store_release32(offset, value);
    }
}

/// Copy `len` contiguous bytes from `src[src_off..]` to `dst[dst_off..]`.
///
/// When `src_off` and `dst_off` share the same 8-byte alignment phase, peels
/// at most 7 lead bytes and copies 64-bit words directly (4x unrolled = 32 B
/// per iteration via `read_u64`/`write_u64`) without an intermediate bounce
/// buffer. When alignment phases differ (e.g. wraparound at an odd 4-byte
/// frame), performs bulk `read_bytes`/`write_bytes` transfers up to
/// [`COPY_CHUNK`] bytes at a time (16-byte `Mmio` bursts).
fn copy_mem<S: ByteMem, D: ByteMem>(src: &S, mut src_off: usize, dst: &D, mut dst_off: usize, mut len: usize) {
    if len == 0 {
        return;
    }
    let sa = src.align8_offset(src_off);
    let da = dst.align8_offset(dst_off);
    if sa == da {
        let lead = ((8 - sa) & 7).min(len);
        if lead > 0 {
            let mut tmp = [0u8; 8];
            src.read_bytes(src_off, &mut tmp[..lead]);
            dst.write_bytes(dst_off, &tmp[..lead]);
            src_off += lead;
            dst_off += lead;
            len -= lead;
        }
        while len >= 32 {
            let w0 = src.read_u64(src_off);
            let w1 = src.read_u64(src_off + 8);
            let w2 = src.read_u64(src_off + 16);
            let w3 = src.read_u64(src_off + 24);
            dst.write_u64(dst_off, w0);
            dst.write_u64(dst_off + 8, w1);
            dst.write_u64(dst_off + 16, w2);
            dst.write_u64(dst_off + 24, w3);
            src_off += 32;
            dst_off += 32;
            len -= 32;
        }
        while len >= 8 {
            dst.write_u64(dst_off, src.read_u64(src_off));
            src_off += 8;
            dst_off += 8;
            len -= 8;
        }
        if len > 0 {
            let mut tmp = [0u8; 8];
            src.read_bytes(src_off, &mut tmp[..len]);
            dst.write_bytes(dst_off, &tmp[..len]);
        }
        return;
    }

    let mut buf = [0u8; COPY_CHUNK];
    while len > 0 {
        let n = len.min(buf.len());
        src.read_bytes(src_off, &mut buf[..n]);
        dst.write_bytes(dst_off, &buf[..n]);
        src_off += n;
        dst_off += n;
        len -= n;
    }
}

/// Zero-fill `len` bytes of a DMA period buffer using aligned 64-bit stores.
fn zero_period<P: ByteMem>(period: &P, mut dst_off: usize, mut len: usize) {
    if len == 0 {
        return;
    }
    let lead = ((8 - period.align8_offset(dst_off)) & 7).min(len);
    if lead > 0 {
        period.write_bytes(dst_off, &ZERO8[..lead]);
        dst_off += lead;
        len -= lead;
    }
    while len >= 32 {
        period.write_u64(dst_off, 0);
        period.write_u64(dst_off + 8, 0);
        period.write_u64(dst_off + 16, 0);
        period.write_u64(dst_off + 24, 0);
        dst_off += 32;
        len -= 32;
    }
    while len >= 8 {
        period.write_u64(dst_off, 0);
        dst_off += 8;
        len -= 8;
    }
    if len > 0 {
        period.write_bytes(dst_off, &ZERO8[..len]);
    }
}

// ---------------------------------------------------------------------------
// Stream Scheduler & Period Ring Transfer State Machine
// ---------------------------------------------------------------------------

/// Lifecycle state of one PCM direction on the client-facing side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamState {
    Closed,
    Stopped,
    Running,
}

/// Virtio-Sound 1.2 §5.14.6.6 hardware PCM stream state machine.
///
/// Tracks the exact device-side state of a PCM stream so every control command
/// obeys QEMU `virtio-sound-pci` transition law:
/// `Idle -> SET_PARAMS -> ParamsSet -> PREPARE -> Prepared -> START -> Running`
/// `-> STOP -> Stopped -> RELEASE -> Idle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwPcmState {
    /// Initial or released state; accepts `R_PCM_SET_PARAMS`.
    Idle,
    /// Parameters configured; accepts `R_PCM_SET_PARAMS` or `R_PCM_PREPARE`.
    ParamsSet,
    /// Stream prepared; accepts `R_PCM_SET_PARAMS`, `R_PCM_PREPARE`, `R_PCM_START`, or `R_PCM_RELEASE`.
    Prepared,
    /// Stream actively running; accepts only `R_PCM_STOP`.
    Running,
    /// Stream stopped; accepts `R_PCM_START` or `R_PCM_RELEASE` (MUST release before `SET_PARAMS`).
    Stopped,
}

impl HwPcmState {
    /// Whether `R_PCM_SET_PARAMS` is legal in this state (§5.14.6.6.2.2).
    pub const fn can_set_params(self) -> bool {
        matches!(self, Self::Idle | Self::ParamsSet | Self::Prepared)
    }

    /// Whether `R_PCM_PREPARE` is legal in this state (§5.14.6.6.2.3).
    pub const fn can_prepare(self) -> bool {
        matches!(self, Self::ParamsSet | Self::Prepared)
    }

    /// Whether `R_PCM_START` is legal in this state (§5.14.6.6.2.4).
    pub const fn can_start(self) -> bool {
        matches!(self, Self::Prepared | Self::Stopped)
    }

    /// Whether `R_PCM_STOP` is required before `R_PCM_RELEASE` (§5.14.6.6.2.5).
    pub const fn needs_stop(self) -> bool {
        matches!(self, Self::Running)
    }

    /// Whether `R_PCM_RELEASE` is required to return the stream to `Idle`.
    pub const fn needs_release(self) -> bool {
        matches!(self, Self::Prepared | Self::Stopped)
    }

    /// Next control command required to bring the hardware stream to `Idle` (or `ParamsSet`),
    /// or `None` if no teardown command is needed or valid.
    pub const fn next_teardown_cmd(self) -> Option<u32> {
        match self {
            Self::Running => Some(R_PCM_STOP),
            Self::Stopped | Self::Prepared => Some(R_PCM_RELEASE),
            Self::Idle | Self::ParamsSet => None,
        }
    }

    /// Transition after a successful `R_PCM_SET_PARAMS`.
    pub const fn on_set_params(self) -> Option<Self> {
        if self.can_set_params() { Some(Self::ParamsSet) } else { None }
    }

    /// Transition after a successful `R_PCM_PREPARE`.
    pub const fn on_prepare(self) -> Option<Self> {
        if self.can_prepare() { Some(Self::Prepared) } else { None }
    }

    /// Transition after a successful `R_PCM_START`.
    pub const fn on_start(self) -> Option<Self> {
        if self.can_start() { Some(Self::Running) } else { None }
    }

    /// Transition after a successful `R_PCM_STOP`.
    pub const fn on_stop(self) -> Option<Self> {
        if self.needs_stop() { Some(Self::Stopped) } else { None }
    }

    /// Transition after a successful `R_PCM_RELEASE`.
    pub const fn on_release(self) -> Option<Self> {
        if self.needs_release() { Some(Self::Idle) } else { None }
    }
}

/// Summary of one playback period refill from client ring to DMA period buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefillReport {
    pub frames_copied: u32,
    pub underrun: bool,
}

/// Summary of one capture period drain from DMA period buffer to client ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrainReport {
    pub frames_received: u32,
    pub frames_written: u32,
    pub overrun: bool,
}

/// Classification of a virtqueue completion on `txq` or `rxq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionAction {
    /// Completion belonged to an older generation or a stopped/closed stream;
    /// the slot was reclaimed and must not be resubmitted.
    IgnoredStale { slot: usize },
    /// Normal completion with `S_OK`.
    Completed { slot: usize, latency_bytes: u32, data_bytes: u32 },
    /// Device returned a valid non-OK status code (`S_IO_ERR`, `S_BAD_MSG`, `S_NOT_SUPP`).
    DeviceError { slot: usize, status: Status },
    /// Device violated protocol (unknown slot, duplicate completion, short status write, or invalid status code).
    ProtocolError,
}

/// Encode `(generation, slot)` into a virtqueue request token.
pub const fn encode_token(generation: u32, slot: usize) -> u64 {
    ((generation as u64) << 16) | ((slot as u64) & 0xFFFF)
}

/// Decode a virtqueue request token into `(generation, slot)`.
pub const fn decode_token(token: u64) -> (u32, usize) {
    ((token >> 16) as u32, (token & 0xFFFF) as usize)
}

/// Pure, host-testable per-direction PCM stream scheduler and ring engine.
#[derive(Debug)]
pub struct StreamScheduler {
    direction: Direction,
    stream_id: u32,
    period_frames: u32,
    frame_bytes: usize,
    period_bytes: usize,
    max_periods: usize,
    state: StreamState,
    hw_state: HwPcmState,
    capacity_frames: u32,
    /// Driver's authoritative ring cursor: `read_pos` for playback, `write_pos` for capture.
    cursor: u32,
    frames_transferred: u64,
    underruns: u64,
    generation: u32,
    in_flight: [bool; PERIOD_COUNT],
    in_flight_count: usize,
}

impl StreamScheduler {
    /// Create a new closed scheduler for one stream direction.
    pub const fn new(
        direction: Direction,
        stream_id: u32,
        period_frames: u32,
        frame_bytes: usize,
        period_bytes: usize,
        max_periods: usize,
    ) -> Self {
        let clamped = if max_periods > PERIOD_COUNT { PERIOD_COUNT } else { max_periods };
        Self {
            direction,
            stream_id,
            period_frames,
            frame_bytes,
            period_bytes,
            max_periods: clamped,
            state: StreamState::Closed,
            hw_state: HwPcmState::Idle,
            capacity_frames: 0,
            cursor: 0,
            frames_transferred: 0,
            underruns: 0,
            generation: 1,
            in_flight: [false; PERIOD_COUNT],
            in_flight_count: 0,
        }
    }

    pub const fn direction(&self) -> Direction {
        self.direction
    }

    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub const fn state(&self) -> StreamState {
        self.state
    }

    pub const fn hw_state(&self) -> HwPcmState {
        self.hw_state
    }

    /// Record a successful `R_PCM_SET_PARAMS` hardware transition.
    pub fn note_hw_set_params(&mut self) -> bool {
        match self.hw_state.on_set_params() {
            Some(next) => {
                self.hw_state = next;
                true
            }
            None => false,
        }
    }

    /// Record a successful `R_PCM_PREPARE` hardware transition.
    pub fn note_hw_prepare(&mut self) -> bool {
        match self.hw_state.on_prepare() {
            Some(next) => {
                self.hw_state = next;
                true
            }
            None => false,
        }
    }

    /// Record a successful `R_PCM_START` hardware transition.
    pub fn note_hw_start(&mut self) -> bool {
        match self.hw_state.on_start() {
            Some(next) => {
                self.hw_state = next;
                true
            }
            None => false,
        }
    }

    /// Record a successful `R_PCM_STOP` hardware transition.
    pub fn note_hw_stop(&mut self) -> bool {
        match self.hw_state.on_stop() {
            Some(next) => {
                self.hw_state = next;
                true
            }
            None => false,
        }
    }

    /// Record a successful `R_PCM_RELEASE` hardware transition.
    pub fn note_hw_release(&mut self) -> bool {
        match self.hw_state.on_release() {
            Some(next) => {
                self.hw_state = next;
                true
            }
            None => false,
        }
    }

    pub const fn is_open(&self) -> bool {
        !matches!(self.state, StreamState::Closed)
    }

    pub const fn is_running(&self) -> bool {
        matches!(self.state, StreamState::Running)
    }

    pub const fn max_periods(&self) -> usize {
        self.max_periods
    }

    pub const fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }

    pub const fn period_frames(&self) -> u32 {
        self.period_frames
    }

    pub const fn period_bytes(&self) -> usize {
        self.period_bytes
    }

    pub const fn capacity_frames(&self) -> u32 {
        self.capacity_frames
    }

    pub const fn cursor(&self) -> u32 {
        self.cursor
    }

    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Attach a validated client ring of `capacity_frames` starting at `initial_cursor`.
    pub fn open(&mut self, capacity_frames: u32, initial_cursor: u32) -> Result<(), Error> {
        if self.is_open() {
            return Err(Error::InUse);
        }
        if capacity_frames < self.period_frames || self.max_periods == 0 {
            return Err(Error::BadMemory);
        }
        self.state = StreamState::Stopped;
        self.capacity_frames = capacity_frames;
        self.cursor = initial_cursor;
        self.frames_transferred = 0;
        self.underruns = 0;
        self.generation = self.generation.wrapping_add(1).max(1);
        Ok(())
    }

    /// Detach the client ring (after stopping hardware if needed).
    pub fn close(&mut self) {
        self.state = StreamState::Closed;
        self.capacity_frames = 0;
        self.generation = self.generation.wrapping_add(1).max(1);
    }

    /// Transition `Stopped -> Running`. Returns `Ok(true)` if the caller must
    /// issue `SET_PARAMS -> PREPARE -> START` and submit periods, or `Ok(false)`
    /// if already running.
    pub fn begin_start(&mut self) -> Result<bool, Error> {
        match self.state {
            StreamState::Closed => Err(Error::NotOpen),
            StreamState::Running => Ok(false),
            StreamState::Stopped => {
                self.state = StreamState::Running;
                Ok(true)
            }
        }
    }

    /// Roll back a failed `begin_start` if hardware setup failed.
    pub fn abort_start(&mut self) {
        if self.state == StreamState::Running {
            self.state = StreamState::Stopped;
            self.generation = self.generation.wrapping_add(1).max(1);
        }
    }

    /// Transition `Running -> Stopped`. Returns `Ok(true)` if the stream was
    /// running and hardware must receive `R_PCM_STOP` + `R_PCM_RELEASE`, or
    /// `Ok(false)` if already stopped.
    pub fn begin_stop(&mut self) -> Result<bool, Error> {
        match self.state {
            StreamState::Closed => Err(Error::NotOpen),
            StreamState::Stopped => Ok(false),
            StreamState::Running => {
                self.state = StreamState::Stopped;
                self.generation = self.generation.wrapping_add(1).max(1);
                Ok(true)
            }
        }
    }

    /// Reserve the next free period buffer slot for submission.
    pub fn take_free_slot(&mut self) -> Option<(usize, u64)> {
        if self.state != StreamState::Running {
            return None;
        }
        for slot in 0..self.max_periods {
            if !self.in_flight[slot] {
                self.in_flight[slot] = true;
                self.in_flight_count += 1;
                return Some((slot, encode_token(self.generation, slot)));
            }
        }
        None
    }

    /// Reserve a specific `slot` (e.g. immediately after reclaiming it on completion).
    pub fn take_slot(&mut self, slot: usize) -> Option<u64> {
        if self.state != StreamState::Running || slot >= self.max_periods || self.in_flight[slot] {
            return None;
        }
        self.in_flight[slot] = true;
        self.in_flight_count += 1;
        Some(encode_token(self.generation, slot))
    }

    /// Undo a slot reservation if `Queue::add` failed before submission.
    pub fn undo_slot(&mut self, slot: usize) {
        if slot < self.max_periods && self.in_flight[slot] {
            self.in_flight[slot] = false;
            self.in_flight_count -= 1;
        }
    }

    /// Fill DMA period `slot` (at byte offset `slot * PERIOD_STRIDE_BYTES`) from
    /// the client's playback ring using at most 2 contiguous word-aligned bulk
    /// transfers across the ring wrap boundary.
    ///
    /// Hostile ring pointers (`write_pos - read_pos > capacity_frames`) or
    /// out-of-bounds backing regions fail closed to 0 available frames: the
    /// period is filled with silence and `underruns` is incremented without
    /// panicking or advancing `read_pos` past valid data.
    pub fn fill_playback_period<R: RingMem, P: ByteMem>(&mut self, ring: &R, period: &P, slot: usize) -> RefillReport {
        if slot >= self.max_periods || self.period_bytes > PERIOD_STRIDE_BYTES {
            self.underruns = self.underruns.saturating_add(1);
            return RefillReport { frames_copied: 0, underrun: true };
        }
        let Some(dst_base) = slot.checked_mul(PERIOD_STRIDE_BYTES) else {
            self.underruns = self.underruns.saturating_add(1);
            return RefillReport { frames_copied: 0, underrun: true };
        };
        if dst_base.checked_add(self.period_bytes).is_none_or(|end| end > period.len()) {
            self.underruns = self.underruns.saturating_add(1);
            return RefillReport { frames_copied: 0, underrun: true };
        }
        if ring.len() < HEADER_BYTES {
            zero_period(period, dst_base, self.period_bytes);
            self.underruns = self.underruns.saturating_add(1);
            return RefillReport { frames_copied: 0, underrun: true };
        }

        let write_pos = ring.load_acquire_u32(OFF_WRITE_POS);
        let avail = available_frames(write_pos, self.cursor, self.capacity_frames);
        let take = avail.min(self.period_frames);

        let (copied_frames, copied_bytes) = if take > 0
            && let Some((o1, l1, o2, l2)) = frame_spans(self.cursor, take, self.capacity_frames, self.frame_bytes)
            && let Some(total) = l1.checked_add(l2)
            && total <= self.period_bytes
            && o1.checked_add(l1).is_some_and(|end| end <= ring.len())
            && o2.checked_add(l2).is_some_and(|end| end <= ring.len())
        {
            copy_mem(ring, o1, period, dst_base, l1);
            if l2 > 0 {
                copy_mem(ring, o2, period, dst_base + l1, l2);
            }
            self.cursor = self.cursor.wrapping_add(take);
            ring.store_release_u32(OFF_READ_POS, self.cursor);
            (take, total)
        } else {
            (0, 0)
        };

        let underrun = copied_frames < self.period_frames;
        if copied_bytes < self.period_bytes {
            zero_period(period, dst_base + copied_bytes, self.period_bytes - copied_bytes);
        }
        if underrun {
            self.underruns = self.underruns.saturating_add(1);
        }
        RefillReport { frames_copied: copied_frames, underrun }
    }

    /// Drain captured PCM frames from DMA period `slot` into the client's
    /// capture ring using at most 2 contiguous word-aligned bulk transfers
    /// across the ring wrap boundary. Hostile `read_pos` values or undersized
    /// buffers fail closed to 0 free frames (counts an overrun without
    /// overwriting unread memory or panicking).
    pub fn drain_capture_period<R: RingMem, P: ByteMem>(&mut self, ring: &R, period: &P, slot: usize, data_bytes: u32) -> DrainReport {
        let got_frames = (data_bytes as usize).checked_div(self.frame_bytes).map_or(0, |f| f.min(self.period_frames as usize) as u32);
        if slot >= self.max_periods || self.period_bytes > PERIOD_STRIDE_BYTES || ring.len() < HEADER_BYTES {
            let overrun = got_frames > 0;
            if overrun {
                self.underruns = self.underruns.saturating_add(1);
            }
            return DrainReport { frames_received: got_frames, frames_written: 0, overrun };
        }
        let Some(src_base) = slot.checked_mul(PERIOD_STRIDE_BYTES) else {
            let overrun = got_frames > 0;
            if overrun {
                self.underruns = self.underruns.saturating_add(1);
            }
            return DrainReport { frames_received: got_frames, frames_written: 0, overrun };
        };

        let read_pos = ring.load_acquire_u32(OFF_READ_POS);
        let free = free_frames(self.cursor, read_pos, self.capacity_frames);
        let put = got_frames.min(free);

        let mut written = 0u32;
        if put > 0
            && let Some((o1, l1, o2, l2)) = frame_spans(self.cursor, put, self.capacity_frames, self.frame_bytes)
            && let Some(total) = l1.checked_add(l2)
            && total <= self.period_bytes
            && src_base.checked_add(total).is_some_and(|end| end <= period.len())
            && o1.checked_add(l1).is_some_and(|end| end <= ring.len())
            && o2.checked_add(l2).is_some_and(|end| end <= ring.len())
        {
            copy_mem(period, src_base, ring, o1, l1);
            if l2 > 0 {
                copy_mem(period, src_base + l1, ring, o2, l2);
            }
            self.cursor = self.cursor.wrapping_add(put);
            ring.store_release_u32(OFF_WRITE_POS, self.cursor);
            written = put;
        }

        let overrun = written < got_frames;
        if overrun {
            self.underruns = self.underruns.saturating_add(1);
        }
        DrainReport { frames_received: got_frames, frames_written: written, overrun }
    }

    /// Process a virtqueue completion (`token`, `written` bytes, and the 8-byte
    /// `PcmStatus` read from the slot's status buffer).
    pub fn on_completion(&mut self, token: u64, written: u32, status_bytes: &[u8; PCM_STATUS_SIZE]) -> CompletionAction {
        let (epoch, slot) = decode_token(token);
        if slot >= self.max_periods || !self.in_flight[slot] {
            return CompletionAction::ProtocolError;
        }
        self.in_flight[slot] = false;
        self.in_flight_count -= 1;

        if epoch != self.generation || self.state != StreamState::Running {
            return CompletionAction::IgnoredStale { slot };
        }
        if (written as usize) < PCM_STATUS_SIZE {
            return CompletionAction::ProtocolError;
        }
        let Ok(pcm_status) = PcmStatus::decode(status_bytes) else {
            return CompletionAction::ProtocolError;
        };
        if pcm_status.status != Status::Ok {
            self.underruns = self.underruns.saturating_add(1);
            return CompletionAction::DeviceError { slot, status: pcm_status.status };
        }

        let data_bytes = written.saturating_sub(PCM_STATUS_SIZE as u32);
        let frames = match self.direction {
            Direction::Playback => u64::from(self.period_frames),
            Direction::Capture => {
                (data_bytes as usize).checked_div(self.frame_bytes).map_or(0, |f| f.min(self.period_frames as usize) as u64)
            }
            Direction::Unknown(_) => 0,
        };
        self.frames_transferred = self.frames_transferred.saturating_add(frames);
        CompletionAction::Completed { slot, latency_bytes: pcm_status.latency_bytes, data_bytes }
    }

    /// Record a hardware-reported XRUN event (`VIRTIO_SND_EVT_PCM_XRUN`).
    pub fn note_xrun(&mut self) {
        if self.state == StreamState::Running {
            self.underruns = self.underruns.saturating_add(1);
        }
    }

    /// Whether the client requested period-completion wakeups (`OFF_WAKE_FLAGS & 1 != 0`).
    pub fn client_wants_wake<R: RingMem>(ring: &R) -> bool {
        ring.len() >= OFF_WAKE_FLAGS + 4 && (ring.load_acquire_u32(OFF_WAKE_FLAGS) & 1 != 0)
    }

    /// Live telemetry for `silica.audio.Device::stats`.
    pub fn stats(&self) -> Result<Stats, Error> {
        if !self.is_open() {
            return Err(Error::NotOpen);
        }
        Ok(Stats { frames_transferred: self.frames_transferred, underruns: self.underruns, running: self.is_running() })
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Host Unit & DST Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use silica_audio::{MIN_RING_BYTES, OFF_CAPACITY, ring_capacity_frames};

    struct HostMem {
        buf: RefCell<Vec<u8>>,
        word_reads: core::cell::Cell<usize>,
        word_writes: core::cell::Cell<usize>,
    }

    impl HostMem {
        fn new(size: usize) -> Self {
            Self { buf: RefCell::new(vec![0u8; size]), word_reads: core::cell::Cell::new(0), word_writes: core::cell::Cell::new(0) }
        }

        fn write_u32(&self, off: usize, v: u32) {
            self.buf.borrow_mut()[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        fn read_u32(&self, off: usize) -> u32 {
            let b = self.buf.borrow();
            u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
        }

        fn slice(&self, off: usize, len: usize) -> Vec<u8> {
            self.buf.borrow()[off..off + len].to_vec()
        }

        fn word_ops(&self) -> (usize, usize) {
            (self.word_reads.get(), self.word_writes.get())
        }
    }

    impl ByteMem for HostMem {
        fn len(&self) -> usize {
            self.buf.borrow().len()
        }

        fn read_u64(&self, offset: usize) -> u64 {
            assert!(offset.is_multiple_of(8), "HostMem::read_u64 misaligned offset {offset}");
            self.word_reads.set(self.word_reads.get() + 1);
            let b = self.buf.borrow();
            u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
        }

        fn write_u64(&self, offset: usize, value: u64) {
            assert!(offset.is_multiple_of(8), "HostMem::write_u64 misaligned offset {offset}");
            self.word_writes.set(self.word_writes.get() + 1);
            let mut b = self.buf.borrow_mut();
            b[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        fn read_bytes(&self, offset: usize, out: &mut [u8]) {
            let b = self.buf.borrow();
            out.copy_from_slice(&b[offset..offset + out.len()]);
        }

        fn write_bytes(&self, offset: usize, src: &[u8]) {
            let mut b = self.buf.borrow_mut();
            b[offset..offset + src.len()].copy_from_slice(src);
        }
    }

    impl RingMem for HostMem {
        fn load_acquire_u32(&self, offset: usize) -> u32 {
            self.read_u32(offset)
        }

        fn store_release_u32(&self, offset: usize, value: u32) {
            self.write_u32(offset, value);
        }
    }

    fn write_client_frames(ring: &HostMem, pos: u32, frames: &[u32], cap: u32) {
        let (o1, l1, o2, l2) = frame_spans(pos, frames.len() as u32, cap, 4).unwrap();
        let mut raw = Vec::with_capacity(frames.len() * 4);
        for f in frames {
            raw.extend_from_slice(&f.to_le_bytes());
        }
        ring.write_bytes(o1, &raw[..l1]);
        if l2 > 0 {
            ring.write_bytes(o2, &raw[l1..l1 + l2]);
        }
    }

    fn read_period_frames(period: &HostMem, slot: usize, count: usize) -> Vec<u32> {
        let raw = period.slice(slot * PERIOD_STRIDE_BYTES, count * 4);
        raw.as_chunks::<4>().0.iter().map(|&c| u32::from_le_bytes(c)).collect()
    }

    #[test]
    fn wire_round_trips_and_exact_sizes() {
        let cfg = DeviceConfig { jacks: 2, streams: 4, chmaps: 1 };
        let cfg_bytes = cfg.encode();
        assert_eq!(cfg_bytes.len(), 12);
        assert_eq!(DeviceConfig::decode(&cfg_bytes).unwrap(), cfg);
        assert_eq!(DeviceConfig { jacks: 0, streams: 10_000, chmaps: 0 }.bounded_streams(), MAX_STREAMS);

        let qi = QueryInfo::pcm_info(0, 2);
        let qi_bytes = qi.encode();
        assert_eq!(qi_bytes.len(), 16);
        assert_eq!(QueryInfo::decode(&qi_bytes).unwrap(), qi);
        assert_eq!(qi.code, R_PCM_INFO);
        assert_eq!(qi.size, 32);

        let hdr = PcmHdr::start(3);
        let hdr_bytes = hdr.encode();
        assert_eq!(hdr_bytes.len(), 8);
        assert_eq!(PcmHdr::decode(&hdr_bytes).unwrap(), hdr);
        assert_eq!(PcmHdr::prepare(1).code, R_PCM_PREPARE);
        assert_eq!(PcmHdr::release(1).code, R_PCM_RELEASE);
        assert_eq!(PcmHdr::stop(1).code, R_PCM_STOP);

        let params = PcmSetParams {
            stream_id: 0,
            buffer_bytes: 7680,
            period_bytes: 1920,
            features: 0,
            channels: 2,
            format: FMT_S16,
            rate: RATE_48000,
        };
        let params_bytes = params.encode();
        assert_eq!(params_bytes.len(), 24);
        assert_eq!(PcmSetParams::decode(&params_bytes).unwrap(), params);
        // Check exact byte offsets per Virtio 1.2 §5.14.6.6.2.2.
        assert_eq!(u32::from_le_bytes(params_bytes[0..4].try_into().unwrap()), R_PCM_SET_PARAMS);
        assert_eq!(params_bytes[20], 2);
        assert_eq!(params_bytes[21], FMT_S16);
        assert_eq!(params_bytes[22], RATE_48000);
        assert_eq!(params_bytes[23], 0);

        let xfer = PcmXfer::new(7);
        let xfer_bytes = xfer.encode();
        assert_eq!(xfer_bytes.len(), 4);
        assert_eq!(PcmXfer::decode(&xfer_bytes).unwrap(), xfer);

        let status = PcmStatus { status: Status::Ok, latency_bytes: 3840 };
        let st_bytes = status.encode();
        assert_eq!(st_bytes.len(), 8);
        assert_eq!(PcmStatus::decode(&st_bytes).unwrap(), status);

        let evt = Event { code: EVT_PCM_XRUN, data: 1 };
        let evt_bytes = evt.encode();
        assert_eq!(evt_bytes.len(), 8);
        assert_eq!(Event::decode(&evt_bytes).unwrap(), evt);
    }

    #[test]
    fn hostile_and_truncated_wire_messages_fail_closed() {
        assert_eq!(DeviceConfig::decode(&[0u8; 11]), Err(WireError::Truncated));
        assert_eq!(Hdr::decode(&[0u8; 3]), Err(WireError::Truncated));
        assert_eq!(Event::decode(&[0u8; 7]), Err(WireError::Truncated));
        assert_eq!(QueryInfo::decode(&[0u8; 15]), Err(WireError::Truncated));
        assert_eq!(PcmHdr::decode(&[0u8; 7]), Err(WireError::Truncated));
        assert_eq!(PcmSetParams::decode(&[0u8; 23]), Err(WireError::Truncated));
        assert_eq!(PcmXfer::decode(&[0u8; 3]), Err(WireError::Truncated));
        assert_eq!(PcmStatus::decode(&[0u8; 7]), Err(WireError::Truncated));

        // Invalid status codes rejected.
        assert_eq!(Status::from_raw(0), Err(WireError::InvalidStatus(0)));
        assert_eq!(Status::from_raw(0x7FFF), Err(WireError::InvalidStatus(0x7FFF)));
        assert_eq!(Status::from_raw(0x8004), Err(WireError::InvalidStatus(0x8004)));
        let bad_st = [0xFF, 0xFF, 0x00, 0x00, 0, 0, 0, 0];
        assert_eq!(PcmStatus::decode(&bad_st), Err(WireError::InvalidStatus(0xFFFF)));

        // Non-OK status in R_PCM_INFO response.
        let mut out = [PcmInfo::default(); 1];
        assert_eq!(decode_pcm_info_response(&S_NOT_SUPP.to_le_bytes(), &mut out), Err(WireError::DeviceStatus(Status::NotSupp)));
        assert_eq!(decode_pcm_info_response(&S_IO_ERR.to_le_bytes(), &mut out), Err(WireError::DeviceStatus(Status::IoErr)));
        assert_eq!(decode_pcm_info_response(&S_BAD_MSG.to_le_bytes(), &mut out), Err(WireError::DeviceStatus(Status::BadMsg)));
        assert_eq!(decode_pcm_info_response(&0x1234_5678u32.to_le_bytes(), &mut out), Err(WireError::InvalidStatus(0x1234_5678)));

        // Truncated R_PCM_INFO payload after S_OK.
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&S_OK.to_le_bytes());
        trunc.extend_from_slice(&[0u8; 31]);
        assert_eq!(decode_pcm_info_response(&trunc, &mut out), Err(WireError::Truncated));

        // Invalid direction in PcmInfo.
        let mut bad_dir = PcmInfo {
            hda_fn_nid: 0,
            features: 0,
            formats: fmt_bit(FMT_S16),
            rates: rate_bit(RATE_48000),
            direction: 2,
            channels_min: 1,
            channels_max: 2,
        }
        .encode();
        assert_eq!(PcmInfo::decode(&bad_dir), Err(WireError::InvalidDirection(2)));

        // Invalid channel ranges (min == 0 or min > max).
        bad_dir[24] = D_OUTPUT;
        bad_dir[25] = 0;
        bad_dir[26] = 2;
        assert_eq!(PcmInfo::decode(&bad_dir), Err(WireError::InvalidChannels { min: 0, max: 2 }));

        bad_dir[25] = 4;
        bad_dir[26] = 2;
        assert_eq!(PcmInfo::decode(&bad_dir), Err(WireError::InvalidChannels { min: 4, max: 2 }));
    }

    #[test]
    fn stream_negotiation_prefers_stereo_48khz_s16le_and_pairs_capture() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&S_OK.to_le_bytes());
        let playback = PcmInfo {
            hda_fn_nid: 0,
            features: 0,
            formats: fmt_bit(FMT_S16) | fmt_bit(FMT_FLOAT),
            rates: rate_bit(RATE_44100) | rate_bit(RATE_48000),
            direction: D_OUTPUT,
            channels_min: 1,
            channels_max: 2,
        };
        let capture = PcmInfo {
            hda_fn_nid: 1,
            features: 0,
            formats: fmt_bit(FMT_S16),
            rates: rate_bit(RATE_48000),
            direction: D_INPUT,
            channels_min: 2,
            channels_max: 2,
        };
        resp.extend_from_slice(&playback.encode());
        resp.extend_from_slice(&capture.encode());

        let mut infos = [PcmInfo::default(); 2];
        assert_eq!(decode_pcm_info_response(&resp, &mut infos).unwrap(), 2);

        let dev = negotiate_streams(&infos).unwrap();
        assert_eq!(dev.playback_stream, Some(0));
        assert_eq!(dev.capture_stream, Some(1));
        assert_eq!(dev.directions_mask(), DIR_PLAYBACK | DIR_CAPTURE);
        assert_eq!(dev.channels, 2);
        assert_eq!(dev.sample_rate_hz, 48_000);
        assert_eq!(dev.period_frames, 480);
        assert_eq!(dev.frame_bytes, 4);
        assert_eq!(dev.period_bytes, 1920);
        assert_eq!(dev.format, Format::PcmS16le);
        assert_eq!(dev.virtio_format, FMT_S16);
        assert_eq!(dev.virtio_rate, RATE_48000);

        let sp = dev.set_params(0, PERIOD_COUNT as u32);
        assert_eq!(sp.buffer_bytes, 7680);
        assert_eq!(sp.period_bytes, 1920);
        assert_eq!(sp.channels, 2);
        assert_eq!(sp.format, FMT_S16);
        assert_eq!(sp.rate, RATE_48000);
    }

    #[test]
    fn stream_negotiation_fallbacks_and_unsupportable_devices() {
        // Fallback to mono 44.1 kHz F32LE capture-only stream.
        let mono_cap = PcmInfo {
            hda_fn_nid: 0,
            features: 0,
            formats: fmt_bit(FMT_FLOAT),
            rates: rate_bit(RATE_44100),
            direction: D_INPUT,
            channels_min: 1,
            channels_max: 1,
        };
        let dev = negotiate_streams(&[mono_cap]).unwrap();
        assert_eq!(dev.playback_stream, None);
        assert_eq!(dev.capture_stream, Some(0));
        assert_eq!(dev.directions_mask(), DIR_CAPTURE);
        assert_eq!(dev.channels, 1);
        assert_eq!(dev.sample_rate_hz, 44_100);
        assert_eq!(dev.period_frames, 441);
        assert_eq!(dev.format, Format::PcmF32le);
        assert_eq!(dev.period_bytes, 441 * 4);

        // Device offering only unsupported format (S8 = bit 3) returns None.
        let unsupported = PcmInfo {
            hda_fn_nid: 0,
            features: 0,
            formats: fmt_bit(3),
            rates: rate_bit(RATE_48000),
            direction: D_OUTPUT,
            channels_min: 2,
            channels_max: 2,
        };
        assert_eq!(negotiate_streams(&[unsupported]), None);
    }

    #[test]
    fn playback_ring_wraparound_refill_and_underrun_accounting() {
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, Format::PcmS16le).unwrap();
        assert_eq!(cap, 4080); // (16384 - 64) / 4
        let ring = HostMem::new(MIN_RING_BYTES);
        let periods = HostMem::new(1 << PERIOD_DMA_BITS);
        ring.write_u32(OFF_CAPACITY, cap);

        // Start near the tail of the 4080-frame ring so the first period wraps
        // across the end of the ring buffer back to offset HEADER_BYTES.
        let start_pos = cap - 200;
        ring.write_u32(OFF_READ_POS, start_pos);
        ring.write_u32(OFF_WRITE_POS, start_pos);
        ring.write_u32(OFF_WAKE_FLAGS, 1);

        let mut sched = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        sched.open(cap, start_pos).unwrap();
        assert!(sched.begin_start().unwrap());
        assert!(StreamScheduler::client_wants_wake(&ring));

        // Client produces 1.5 periods (720 frames) spanning the ring tail wrap.
        let samples: Vec<u32> = (0..720u32).map(|i| 0xA000_0000 | i).collect();
        write_client_frames(&ring, start_pos, &samples, cap);
        ring.write_u32(OFF_WRITE_POS, start_pos.wrapping_add(720));

        // Period 0: full 480 frames copied, zero underruns.
        let (slot0, tok0) = sched.take_free_slot().unwrap();
        assert_eq!(slot0, 0);
        let r0 = sched.fill_playback_period(&ring, &periods, slot0);
        assert_eq!(r0, RefillReport { frames_copied: 480, underrun: false });
        assert_eq!(ring.read_u32(OFF_READ_POS), start_pos.wrapping_add(480));
        assert_eq!(read_period_frames(&periods, slot0, 480), samples[..480]);

        // Period 1: only 240 frames left -> 240 copied + 240 silence + underrun counted!
        let (slot1, tok1) = sched.take_free_slot().unwrap();
        assert_eq!(slot1, 1);
        let r1 = sched.fill_playback_period(&ring, &periods, slot1);
        assert_eq!(r1, RefillReport { frames_copied: 240, underrun: true });
        assert_eq!(ring.read_u32(OFF_READ_POS), start_pos.wrapping_add(720));
        let got1 = read_period_frames(&periods, slot1, 480);
        assert_eq!(&got1[..240], &samples[480..720]);
        assert!(got1[240..].iter().all(|&s| s == 0));

        // Period 2: empty ring -> full silence + second underrun.
        let (slot2, _tok2) = sched.take_free_slot().unwrap();
        let r2 = sched.fill_playback_period(&ring, &periods, slot2);
        assert_eq!(r2, RefillReport { frames_copied: 0, underrun: true });
        assert!(read_period_frames(&periods, slot2, 480).iter().all(|&s| s == 0));

        // Complete period 0 and 1.
        let ok_status = PcmStatus { status: Status::Ok, latency_bytes: 1920 }.encode();
        assert_eq!(
            sched.on_completion(tok0, PCM_STATUS_SIZE as u32, &ok_status),
            CompletionAction::Completed { slot: 0, latency_bytes: 1920, data_bytes: 0 }
        );
        assert_eq!(
            sched.on_completion(tok1, PCM_STATUS_SIZE as u32, &ok_status),
            CompletionAction::Completed { slot: 1, latency_bytes: 1920, data_bytes: 0 }
        );
        let st = sched.stats().unwrap();
        assert_eq!(st.frames_transferred, 960);
        assert_eq!(st.underruns, 2);
        assert!(st.running);
    }

    #[test]
    fn hostile_client_ring_pointers_fail_closed_without_corrupting_cursor() {
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, Format::PcmS16le).unwrap();
        let ring = HostMem::new(MIN_RING_BYTES);
        let periods = HostMem::new(1 << PERIOD_DMA_BITS);

        let mut sched = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        sched.open(cap, 100).unwrap();
        sched.begin_start().unwrap();

        // Hostile client jumps write_pos way past capacity and scribbles over header's read_pos & capacity.
        ring.write_u32(OFF_WRITE_POS, 100 + cap + 500);
        ring.write_u32(OFF_READ_POS, 0xDEAD_BEEF);
        ring.write_u32(OFF_CAPACITY, 1);

        let (slot, _) = sched.take_free_slot().unwrap();
        let report = sched.fill_playback_period(&ring, &periods, slot);
        assert_eq!(report, RefillReport { frames_copied: 0, underrun: true });
        assert_eq!(sched.cursor(), 100);
        assert!(read_period_frames(&periods, slot, 480).iter().all(|&s| s == 0));
    }

    #[test]
    fn capture_drain_wraparound_and_overrun_accounting() {
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, Format::PcmS16le).unwrap();
        let ring = HostMem::new(MIN_RING_BYTES);
        let periods = HostMem::new(1 << PERIOD_DMA_BITS);

        let start_pos = cap - 100;
        let mut sched = StreamScheduler::new(Direction::Capture, 1, 480, 4, 1920, PERIOD_COUNT);
        sched.open(cap, start_pos).unwrap();
        sched.begin_start().unwrap();
        ring.write_u32(OFF_READ_POS, start_pos);

        // Fill DMA period slot 0 with known pattern.
        let pattern: Vec<u32> = (0..480u32).map(|i| 0xC000_0000 | i).collect();
        let mut raw = Vec::with_capacity(1920);
        for s in &pattern {
            raw.extend_from_slice(&s.to_le_bytes());
        }
        periods.write_bytes(0, &raw);

        let (slot, tok) = sched.take_free_slot().unwrap();
        let ok_status = PcmStatus { status: Status::Ok, latency_bytes: 0 }.encode();
        assert_eq!(
            sched.on_completion(tok, (1920 + PCM_STATUS_SIZE) as u32, &ok_status),
            CompletionAction::Completed { slot: 0, latency_bytes: 0, data_bytes: 1920 }
        );
        let dr = sched.drain_capture_period(&ring, &periods, slot, 1920);
        assert_eq!(dr, DrainReport { frames_received: 480, frames_written: 480, overrun: false });
        assert_eq!(ring.read_u32(OFF_WRITE_POS), start_pos + 480);

        // Verify wrapped data in client ring matches pattern byte-for-byte.
        let (o1, l1, o2, l2) = frame_spans(start_pos, 480, cap, 4).unwrap();
        assert_eq!(l1, 100 * 4);
        assert_eq!(l2, 380 * 4);
        let mut read_back = ring.slice(o1, l1);
        read_back.extend_from_slice(&ring.slice(o2, l2));
        assert_eq!(read_back, raw);

        // Hostile client moves read_pos way behind (diff > cap) -> free_frames == 0 -> overrun!
        ring.write_u32(OFF_READ_POS, start_pos.wrapping_sub(cap));
        let dr2 = sched.drain_capture_period(&ring, &periods, slot, 1920);
        assert_eq!(dr2, DrainReport { frames_received: 480, frames_written: 0, overrun: true });
        assert_eq!(sched.stats().unwrap().underruns, 1);
    }

    #[test]
    fn completion_error_handling_and_stale_generation_filtering() {
        let mut sched = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        sched.open(4080, 0).unwrap();
        sched.begin_start().unwrap();

        let (s0, t0) = sched.take_free_slot().unwrap();
        let (s1, t1) = sched.take_free_slot().unwrap();
        let (s2, t2) = sched.take_free_slot().unwrap();
        let (s3, t3) = sched.take_free_slot().unwrap();
        assert_eq!((s0, s1, s2, s3), (0, 1, 2, 3));
        assert_eq!(sched.take_free_slot(), None);
        assert_eq!(sched.in_flight_count(), 4);

        // Short completion (e.g. Fault::Short written = 1) -> ProtocolError.
        let ok_status = PcmStatus { status: Status::Ok, latency_bytes: 0 }.encode();
        assert_eq!(sched.on_completion(t0, 1, &ok_status), CompletionAction::ProtocolError);
        // Duplicate completion for slot 0 (no longer in flight) -> ProtocolError.
        assert_eq!(sched.on_completion(t0, 8, &ok_status), CompletionAction::ProtocolError);

        // Invalid raw status code -> ProtocolError.
        let bad_raw = [0x99, 0x99, 0, 0, 0, 0, 0, 0];
        assert_eq!(sched.on_completion(t1, 8, &bad_raw), CompletionAction::ProtocolError);

        // Valid device error status (S_IO_ERR) -> DeviceError + underrun counted.
        let io_err = PcmStatus { status: Status::IoErr, latency_bytes: 0 }.encode();
        assert_eq!(sched.on_completion(t2, 8, &io_err), CompletionAction::DeviceError { slot: 2, status: Status::IoErr });
        assert_eq!(sched.stats().unwrap().underruns, 1);

        // Stop stream before slot 3 completes -> completion is reclaimed as IgnoredStale.
        assert!(sched.begin_stop().unwrap());
        assert_eq!(sched.on_completion(t3, 8, &ok_status), CompletionAction::IgnoredStale { slot: 3 });
        assert_eq!(sched.in_flight_count(), 0);
        assert!(!sched.is_running());

        // Hardware XRUN only increments when running.
        sched.note_xrun();
        assert_eq!(sched.stats().unwrap().underruns, 1);
    }

    #[test]
    fn dst_continuous_playback_pipeline_zero_underrun_and_restart_cycles() {
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, Format::PcmS16le).unwrap();
        let ring = HostMem::new(MIN_RING_BYTES);
        let periods = HostMem::new(1 << PERIOD_DMA_BITS);
        let ok_status = PcmStatus { status: Status::Ok, latency_bytes: 1920 }.encode();

        let mut sched = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        sched.open(cap, 0).unwrap();
        assert_eq!(sched.open(cap, 0), Err(Error::InUse));

        // Run 3 start/stop cycles across 200 periods (~2 seconds of 48 kHz audio,
        // wrapping the 4080-frame ring >23 times) verifying bit-exact sample continuity.
        let mut client_write = 0u32;
        let mut next_sample = 1u32;
        let mut expected_out = 1u32;

        for _cycle in 0..3 {
            assert!(sched.begin_start().unwrap());
            assert!(!sched.begin_start().unwrap()); // idempotent start

            let mut queue: Vec<(usize, u64)> = Vec::new();
            // Pre-fill 4 periods from client before priming DMA slots.
            for _ in 0..PERIOD_COUNT {
                let batch: Vec<u32> = (0..480)
                    .map(|_| {
                        let v = next_sample;
                        next_sample = next_sample.wrapping_add(1);
                        v
                    })
                    .collect();
                write_client_frames(&ring, client_write, &batch, cap);
                client_write = client_write.wrapping_add(480);
                ring.write_u32(OFF_WRITE_POS, client_write);
            }
            for _ in 0..PERIOD_COUNT {
                let (slot, tok) = sched.take_free_slot().unwrap();
                let r = sched.fill_playback_period(&ring, &periods, slot);
                assert_eq!(r, RefillReport { frames_copied: 480, underrun: false });
                queue.push((slot, tok));
            }

            // Stream 64 more periods with continuous client replenishment.
            for step in 0..64 {
                let (done_slot, done_tok) = queue.remove(0);
                let out_frames = read_period_frames(&periods, done_slot, 480);
                for f in out_frames {
                    assert_eq!(f, expected_out, "sample mismatch at step {step}");
                    expected_out = expected_out.wrapping_add(1);
                }
                assert!(matches!(
                    sched.on_completion(done_tok, PCM_STATUS_SIZE as u32, &ok_status),
                    CompletionAction::Completed { slot, .. } if slot == done_slot
                ));

                // Client wakes on OFF_WAKE_FLAGS & 1 and supplies another period.
                ring.write_u32(OFF_WAKE_FLAGS, u32::from(step % 2 == 0));
                assert_eq!(StreamScheduler::client_wants_wake(&ring), step % 2 == 0);
                let batch: Vec<u32> = (0..480)
                    .map(|_| {
                        let v = next_sample;
                        next_sample = next_sample.wrapping_add(1);
                        v
                    })
                    .collect();
                write_client_frames(&ring, client_write, &batch, cap);
                client_write = client_write.wrapping_add(480);
                ring.write_u32(OFF_WRITE_POS, client_write);

                let tok = sched.take_slot(done_slot).unwrap();
                let r = sched.fill_playback_period(&ring, &periods, done_slot);
                assert_eq!(r, RefillReport { frames_copied: 480, underrun: false });
                queue.push((done_slot, tok));
            }

            // Stop stream and drain all remaining in-flight slots as stale.
            assert!(sched.begin_stop().unwrap());
            assert!(!sched.begin_stop().unwrap()); // idempotent stop
            for (slot, tok) in queue.drain(..) {
                // Advance expected_out for the 4 queued-but-unplayed periods.
                expected_out = expected_out.wrapping_add(480);
                assert_eq!(sched.on_completion(tok, PCM_STATUS_SIZE as u32, &ok_status), CompletionAction::IgnoredStale { slot });
            }
            assert_eq!(sched.in_flight_count(), 0);
        }

        let stats = sched.stats().unwrap();
        assert_eq!(stats.frames_transferred, 3 * 64 * 480);
        assert_eq!(stats.underruns, 0);
        assert!(!stats.running);

        sched.close();
        assert_eq!(sched.stats(), Err(Error::NotOpen));
        assert_eq!(sched.begin_start(), Err(Error::NotOpen));
        assert_eq!(sched.begin_stop(), Err(Error::NotOpen));
    }

    #[test]
    fn monotonic_u32_cursor_wraparound_works_cleanly() {
        // Power-of-two capacity stays congruent across u32::MAX wrap.
        let cap = 2048u32;
        let ring = HostMem::new(MIN_RING_BYTES);
        let periods = HostMem::new(1 << PERIOD_DMA_BITS);
        let start_pos = u32::MAX - 200;
        ring.write_u32(OFF_READ_POS, start_pos);
        ring.write_u32(OFF_WRITE_POS, start_pos);

        let mut sched = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        sched.open(cap, start_pos).unwrap();
        sched.begin_start().unwrap();

        let samples: Vec<u32> = (0..960u32).map(|i| 0x5500_0000 | i).collect();
        write_client_frames(&ring, start_pos, &samples, cap);
        ring.write_u32(OFF_WRITE_POS, start_pos.wrapping_add(960));

        let (s0, _) = sched.take_free_slot().unwrap();
        assert_eq!(sched.fill_playback_period(&ring, &periods, s0), RefillReport { frames_copied: 480, underrun: false });
        assert_eq!(read_period_frames(&periods, s0, 480), samples[..480]);
        assert_eq!(sched.cursor(), start_pos.wrapping_add(480));

        let (s1, _) = sched.take_free_slot().unwrap();
        assert_eq!(sched.fill_playback_period(&ring, &periods, s1), RefillReport { frames_copied: 480, underrun: false });
        assert_eq!(read_period_frames(&periods, s1, 480), samples[480..960]);
        assert_eq!(sched.cursor(), start_pos.wrapping_add(960));
    }

    #[test]
    fn bulk_copy_wraparound_aligned_odd_and_partial_exactness() {
        // 1) Stereo S16LE (4 B/frame): test aligned wrap (tail=200) and odd-frame wraps (tail=1, 3, 7)
        //    plus partial periods (1, 3, 13, 479 frames) verifying byte-for-byte match and silence fill.
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, Format::PcmS16le).unwrap();
        let periods = HostMem::new(1 << PERIOD_DMA_BITS);

        for &tail_frames in &[200u32, 1, 3, 7, 479] {
            for &avail_frames in &[480u32, 1, 3, 13, 479] {
                let ring = HostMem::new(MIN_RING_BYTES);
                let start_pos = cap - tail_frames;
                ring.write_u32(OFF_CAPACITY, cap);
                ring.write_u32(OFF_READ_POS, start_pos);

                let expected: Vec<u8> = (0..avail_frames as usize * 4).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
                let (o1, l1, o2, l2) = frame_spans(start_pos, avail_frames, cap, 4).unwrap();
                ring.write_bytes(o1, &expected[..l1]);
                if l2 > 0 {
                    ring.write_bytes(o2, &expected[l1..l1 + l2]);
                }
                ring.write_u32(OFF_WRITE_POS, start_pos.wrapping_add(avail_frames));

                // Pre-poison DMA period slot with 0xEE to prove silence zero-fill covers every tail byte.
                periods.write_bytes(PERIOD_STRIDE_BYTES, &vec![0xEEu8; 1920]);

                let mut sched = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
                sched.open(cap, start_pos).unwrap();
                sched.begin_start().unwrap();
                let (slot, _) = sched.take_free_slot().unwrap();
                assert_eq!(slot, 0);

                // Exercise slot 1 as well to verify non-zero slot offsets.
                let (slot1, _) = sched.take_free_slot().unwrap();
                let rep = sched.fill_playback_period(&ring, &periods, slot1);
                assert_eq!(rep, RefillReport { frames_copied: avail_frames, underrun: avail_frames < 480 });
                let got = periods.slice(slot1 * PERIOD_STRIDE_BYTES, 1920);
                assert_eq!(&got[..expected.len()], &expected[..], "tail={tail_frames} avail={avail_frames}");
                assert!(got[expected.len()..].iter().all(|&b| b == 0), "tail={tail_frames} avail={avail_frames} silence mismatch");

                // For aligned wrap (tail=200, avail=480), confirm 64-bit word fast path was used.
                if tail_frames == 200 && avail_frames == 480 {
                    let (reads, _) = ring.word_ops();
                    assert_eq!(reads, 1920 / 8, "aligned playback period must copy via 64-bit words");
                }
            }
        }

        // 2) Mono S16LE (2 B/frame) odd-byte-offset wraparound for both playback and capture.
        let mono_cap = ring_capacity_frames(MIN_RING_BYTES, 1, Format::PcmS16le).unwrap();
        let ring = HostMem::new(MIN_RING_BYTES);
        let start_pos = mono_cap - 5; // 10 bytes before end -> wraps after 10 bytes (offset % 8 == 2)!
        let raw_in: Vec<u8> = (0..480 * 2).map(|i| ((i * 37 + 5) & 0xFF) as u8).collect();
        periods.write_bytes(0, &raw_in);
        ring.write_u32(OFF_READ_POS, start_pos);

        let mut cap_sched = StreamScheduler::new(Direction::Capture, 1, 480, 2, 960, PERIOD_COUNT);
        cap_sched.open(mono_cap, start_pos).unwrap();
        cap_sched.begin_start().unwrap();
        let dr = cap_sched.drain_capture_period(&ring, &periods, 0, 960);
        assert_eq!(dr, DrainReport { frames_received: 480, frames_written: 480, overrun: false });
        let (o1, l1, o2, l2) = frame_spans(start_pos, 480, mono_cap, 2).unwrap();
        assert_eq!(l1, 10);
        assert_eq!(l2, 950);
        let mut out = ring.slice(o1, l1);
        out.extend_from_slice(&ring.slice(o2, l2));
        assert_eq!(out, raw_in);
    }

    #[test]
    fn hostile_client_ring_pointers_and_bounds_never_panic_or_oob() {
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, Format::PcmS16le).unwrap();
        let ring = HostMem::new(MIN_RING_BYTES);
        let periods = HostMem::new(1 << PERIOD_DMA_BITS);
        let cursor = 1_000u32;

        let hostile_write_positions = [
            cursor.wrapping_add(cap + 1),
            cursor.wrapping_add(cap + 9999),
            cursor.wrapping_sub(1),
            cursor.wrapping_sub(cap),
            cursor.wrapping_add(0x8000_0000),
            u32::MAX,
        ];
        let mut pb = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        pb.open(cap, cursor).unwrap();
        pb.begin_start().unwrap();
        for &bad_wp in &hostile_write_positions {
            ring.write_u32(OFF_WRITE_POS, bad_wp);
            periods.write_bytes(0, &vec![0xAAu8; 1920]);
            let rep = pb.fill_playback_period(&ring, &periods, 0);
            assert_eq!(rep, RefillReport { frames_copied: 0, underrun: true });
            assert_eq!(pb.cursor(), cursor);
            assert!(periods.slice(0, 1920).iter().all(|&b| b == 0));
        }
        // Out-of-range slot and undersized ring/period fail closed without panicking.
        assert_eq!(pb.fill_playback_period(&ring, &periods, PERIOD_COUNT), RefillReport { frames_copied: 0, underrun: true });
        let tiny = HostMem::new(16);
        assert_eq!(pb.fill_playback_period(&tiny, &periods, 0), RefillReport { frames_copied: 0, underrun: true });
        assert_eq!(pb.fill_playback_period(&ring, &tiny, 0), RefillReport { frames_copied: 0, underrun: true });
        assert!(!StreamScheduler::client_wants_wake(&tiny));

        // Capture hostile read_pos values (ahead of cursor or > cap behind cursor).
        let mut cap_sched = StreamScheduler::new(Direction::Capture, 1, 480, 4, 1920, PERIOD_COUNT);
        cap_sched.open(cap, cursor).unwrap();
        cap_sched.begin_start().unwrap();
        for &bad_rp in &[cursor.wrapping_add(1), cursor.wrapping_sub(cap), cursor.wrapping_sub(cap + 50), cursor.wrapping_add(0x8000_0000)]
        {
            ring.write_u32(OFF_READ_POS, bad_rp);
            let dr = cap_sched.drain_capture_period(&ring, &periods, 0, 1920);
            assert_eq!(dr, DrainReport { frames_received: 480, frames_written: 0, overrun: true });
            assert_eq!(cap_sched.cursor(), cursor);
        }
        assert_eq!(
            cap_sched.drain_capture_period(&ring, &periods, PERIOD_COUNT, 1920),
            DrainReport { frames_received: 480, frames_written: 0, overrun: true }
        );
        assert_eq!(
            cap_sched.drain_capture_period(&tiny, &periods, 0, 1920),
            DrainReport { frames_received: 480, frames_written: 0, overrun: true }
        );
    }

    #[test]
    fn virtio_1_2_hw_pcm_state_machine_enforces_strict_transitions() {
        let mut sched = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        assert_eq!(sched.hw_state(), HwPcmState::Idle);
        assert_eq!(sched.hw_state().next_teardown_cmd(), None);

        // Forbidden transitions from Idle: PREPARE, START, STOP, RELEASE must all be rejected.
        assert!(!sched.note_hw_prepare());
        assert!(!sched.note_hw_start());
        assert!(!sched.note_hw_stop());
        assert!(!sched.note_hw_release());
        assert_eq!(sched.hw_state(), HwPcmState::Idle);

        // Idle -> SET_PARAMS -> ParamsSet
        assert!(sched.note_hw_set_params());
        assert_eq!(sched.hw_state(), HwPcmState::ParamsSet);
        assert_eq!(sched.hw_state().next_teardown_cmd(), None);
        // Forbidden from ParamsSet: START, STOP, RELEASE
        assert!(!sched.note_hw_start());
        assert!(!sched.note_hw_stop());
        assert!(!sched.note_hw_release());
        // Re-applying SET_PARAMS from ParamsSet is legal (e.g., retry after refused PREPARE).
        assert!(sched.note_hw_set_params());
        assert_eq!(sched.hw_state(), HwPcmState::ParamsSet);

        // ParamsSet -> PREPARE -> Prepared
        assert!(sched.note_hw_prepare());
        assert_eq!(sched.hw_state(), HwPcmState::Prepared);
        assert_eq!(sched.hw_state().next_teardown_cmd(), Some(R_PCM_RELEASE));
        // Forbidden from Prepared: STOP
        assert!(!sched.note_hw_stop());

        // Prepared -> RELEASE -> Idle (rollback path when START fails)
        assert!(sched.note_hw_release());
        assert_eq!(sched.hw_state(), HwPcmState::Idle);

        // Full cycle: Idle -> SET_PARAMS -> PREPARE -> START -> STOP -> RELEASE -> Idle
        assert!(sched.note_hw_set_params());
        assert!(sched.note_hw_prepare());
        assert!(sched.note_hw_start());
        assert_eq!(sched.hw_state(), HwPcmState::Running);
        assert_eq!(sched.hw_state().next_teardown_cmd(), Some(R_PCM_STOP));
        // Forbidden from Running: SET_PARAMS, PREPARE, START, RELEASE
        assert!(!sched.note_hw_set_params());
        assert!(!sched.note_hw_prepare());
        assert!(!sched.note_hw_start());
        assert!(!sched.note_hw_release());

        // Running -> STOP -> Stopped
        assert!(sched.note_hw_stop());
        assert_eq!(sched.hw_state(), HwPcmState::Stopped);
        // Critical QEMU rule: Stopped MUST RELEASE before SET_PARAMS, and NEVER STOP twice!
        assert!(!sched.note_hw_set_params());
        assert!(!sched.note_hw_prepare());
        assert!(!sched.note_hw_stop());
        assert_eq!(sched.hw_state().next_teardown_cmd(), Some(R_PCM_RELEASE));

        // Stopped -> RELEASE -> Idle
        assert!(sched.note_hw_release());
        assert_eq!(sched.hw_state(), HwPcmState::Idle);
        assert_eq!(sched.hw_state().next_teardown_cmd(), None);

        // Stream reuse after full release: SET_PARAMS -> PREPARE -> START succeeds again.
        assert!(sched.note_hw_set_params());
        assert!(sched.note_hw_prepare());
        assert!(sched.note_hw_start());
        assert_eq!(sched.hw_state(), HwPcmState::Running);
    }
}
