#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
pub use silica_protocols::camera::device::{Error, FrameMeta, Mode, PixelFormat};

pub const CLASS_VIDEO: u8 = 0x0E;
pub const SUBCLASS_VIDEOCONTROL: u8 = 0x01;
pub const SUBCLASS_VIDEOSTREAMING: u8 = 0x02;

pub const DESC_INTERFACE: u8 = 0x04;
pub const DESC_ENDPOINT: u8 = 0x05;
pub const DESC_CS_INTERFACE: u8 = 0x24;
pub const DESC_SS_EP_COMPANION: u8 = 0x30;

pub const EP_ATTR_ISOCH: u8 = 0x01;

pub const VS_INPUT_HEADER: u8 = 0x01;
pub const VS_FORMAT_UNCOMPRESSED: u8 = 0x04;
pub const VS_FRAME_UNCOMPRESSED: u8 = 0x05;
pub const VS_FORMAT_MJPEG: u8 = 0x06;
pub const VS_FRAME_MJPEG: u8 = 0x07;

pub const UVC_REQ_SET_CUR: u8 = 0x01;
pub const UVC_REQ_GET_CUR: u8 = 0x81;
pub const UVC_BM_REQ_OUT_IFACE: u8 = 0x21;
pub const UVC_BM_REQ_IN_IFACE: u8 = 0xA1;

pub const VS_PROBE_CONTROL: u8 = 0x01;
pub const VS_COMMIT_CONTROL: u8 = 0x02;

pub const HDR_FID: u8 = 1 << 0;
pub const HDR_EOF: u8 = 1 << 1;
pub const HDR_PTS: u8 = 1 << 2;
pub const HDR_SCR: u8 = 1 << 3;
pub const HDR_RES: u8 = 1 << 4;
pub const HDR_STI: u8 = 1 << 5;
pub const HDR_ERR: u8 = 1 << 6;
pub const HDR_EOH: u8 = 1 << 7;

pub const GUID_YUY2: [u8; 16] = [0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71];

pub const GUID_NV12: [u8; 16] = [0x4E, 0x56, 0x31, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71];

pub const MAX_MODES: usize = 32;
pub const MAX_ALT_SETTINGS: usize = 16;
pub const MAX_CAMERA_WIDTH: u32 = 4096;
pub const MAX_CAMERA_HEIGHT: u32 = 2160;
pub const MIN_CAMERA_RING_BITS: u8 = 16;
pub const MAX_CAMERA_RING_BITS: u8 = 24;
pub const DEFAULT_RING_SLOTS: u32 = 3;
pub const MAX_DELEGATIONS: usize = 32;
pub const DELEGATED_BADGE_BIT: u64 = 1 << 63;

pub const fn delegation_id_of(badge: u64) -> Option<u32> {
    if badge & DELEGATED_BADGE_BIT != 0 {
        let id = (badge & 0xFFFF_FFFF) as u32;
        if id != 0 { Some(id) } else { None }
    } else {
        None
    }
}

pub const fn delegated_badge(camera_slot: u32, delegation_id: u32) -> u64 {
    DELEGATED_BADGE_BIT | ((camera_slot as u64 & 0xFFFF) << 32) | (delegation_id as u64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcAltSetting {
    pub alt_setting: u8,
    pub ep_addr: u8,
    pub max_packet_size: u16,
    pub max_burst: u8,
    pub interval: u8,
    pub bytes_per_interval: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcMode {
    pub format_index: u8,
    pub frame_index: u8,
    pub width: u32,
    pub height: u32,
    pub default_interval_100ns: u32,
    pub fps_num: u32,
    pub fps_den: u32,
    pub format: PixelFormat,
    pub max_frame_bytes: u32,
}

impl UvcMode {
    pub const fn to_proto(self) -> Mode {
        Mode { width: self.width, height: self.height, fps_num: self.fps_num, fps_den: self.fps_den, format: self.format }
    }

    pub const fn stride(&self) -> u32 {
        match self.format {
            PixelFormat::Yuy2 => self.width.saturating_mul(2),
            PixelFormat::Nv12 => self.width,
            PixelFormat::Bgra => self.width.saturating_mul(4),
            PixelFormat::Mjpeg | PixelFormat::Unknown(_) => 0,
        }
    }

    pub const fn required_slot_bytes(&self) -> u32 {
        let min_by_fmt = match self.format {
            PixelFormat::Yuy2 => self.width.saturating_mul(self.height).saturating_mul(2),
            PixelFormat::Nv12 => (self.width.saturating_mul(self.height).saturating_mul(3)) / 2,
            PixelFormat::Bgra => self.width.saturating_mul(self.height).saturating_mul(4),
            PixelFormat::Mjpeg | PixelFormat::Unknown(_) => {
                let est = self.width.saturating_mul(self.height);
                if est < 65_536 { 65_536 } else { est }
            }
        };
        let raw =
            if self.max_frame_bytes > min_by_fmt && self.max_frame_bytes <= (16 * 1024 * 1024) { self.max_frame_bytes } else { min_by_fmt };
        (raw.saturating_add(63)) & !63
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UvcDescriptor {
    pub vc_iface: u8,
    pub vs_iface: u8,
    pub vs_ep_addr: u8,
    pub modes: Vec<UvcMode>,
    pub alts: Vec<UvcAltSetting>,
}

pub const fn interval_100ns_to_fps(interval_100ns: u32) -> (u32, u32) {
    if interval_100ns == 0 {
        return (30, 1);
    }
    let num = 10_000_000u32;
    let den = interval_100ns;
    if num.is_multiple_of(den) {
        return (num / den, 1);
    }
    let rounded = (num + den / 2) / den;
    if rounded > 0 && rounded <= 240 { (rounded, 1) } else { (num, den) }
}

impl UvcDescriptor {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 9 || buf[0] < 9 || buf[1] != 0x02 {
            return None;
        }
        let total = u16::from_le_bytes([buf[2], buf[3]]) as usize;
        if total < 9 {
            return None;
        }
        let limit = buf.len().min(total);

        let mut vc_iface: Option<u8> = None;
        let mut vs_iface: Option<u8> = None;
        let mut vs_ep_addr: u8 = 0;
        let mut modes: Vec<UvcMode> = Vec::new();
        let mut alts: Vec<UvcAltSetting> = Vec::new();

        #[derive(Clone, Copy)]
        enum IfaceState {
            Other,
            VsAlt0,
            VsAlt(u8),
        }

        let mut cur_iface = IfaceState::Other;
        let mut cur_fmt: Option<(u8, PixelFormat)> = None;
        let mut last_alt_idx: Option<usize> = None;

        let mut pos = buf[0] as usize;
        let mut steps = 0usize;

        while pos + 2 <= limit && steps < 512 {
            steps += 1;
            let len = buf[pos] as usize;
            let ty = buf[pos + 1];
            if len < 2 || pos.checked_add(len).is_none_or(|end| end > limit) {
                break;
            }
            let d = &buf[pos..pos + len];
            match ty {
                DESC_INTERFACE if d.len() >= 9 => {
                    let iface_num = d[2];
                    let alt_setting = d[3];
                    let class = d[5];
                    let subclass = d[6];
                    last_alt_idx = None;
                    if class == CLASS_VIDEO && subclass == SUBCLASS_VIDEOCONTROL {
                        vc_iface.get_or_insert(iface_num);
                        cur_iface = IfaceState::Other;
                    } else if class == CLASS_VIDEO && subclass == SUBCLASS_VIDEOSTREAMING {
                        if let Some(existing) = vs_iface {
                            if existing != iface_num {
                                cur_iface = IfaceState::Other;
                                pos += len;
                                continue;
                            }
                        } else {
                            vs_iface = Some(iface_num);
                        }
                        if alt_setting == 0 {
                            cur_iface = IfaceState::VsAlt0;
                        } else {
                            cur_iface = IfaceState::VsAlt(alt_setting);
                        }
                    } else {
                        cur_iface = IfaceState::Other;
                    }
                }
                DESC_CS_INTERFACE if matches!(cur_iface, IfaceState::VsAlt0) && d.len() >= 3 => {
                    let subtype = d[2];
                    match subtype {
                        VS_INPUT_HEADER if d.len() >= 13 => {
                            vs_ep_addr = d[6];
                        }
                        VS_FORMAT_UNCOMPRESSED if d.len() >= 21 => {
                            let fmt_idx = d[3];
                            let guid = &d[5..21];
                            cur_fmt = if guid == GUID_YUY2 {
                                Some((fmt_idx, PixelFormat::Yuy2))
                            } else if guid == GUID_NV12 {
                                Some((fmt_idx, PixelFormat::Nv12))
                            } else {
                                None
                            };
                        }
                        VS_FORMAT_MJPEG if d.len() >= 5 => {
                            let fmt_idx = d[3];
                            cur_fmt = Some((fmt_idx, PixelFormat::Mjpeg));
                        }
                        VS_FRAME_UNCOMPRESSED | VS_FRAME_MJPEG if d.len() >= 26 => {
                            if let Some((fmt_idx, fmt)) = cur_fmt
                                && modes.len() < MAX_MODES
                            {
                                let expected_mjpeg = subtype == VS_FRAME_MJPEG;
                                let is_mjpeg = matches!(fmt, PixelFormat::Mjpeg);
                                if expected_mjpeg == is_mjpeg {
                                    let frame_idx = d[3];
                                    let width = u32::from(u16::from_le_bytes([d[5], d[6]]));
                                    let height = u32::from(u16::from_le_bytes([d[7], d[8]]));
                                    let max_frame_bytes = u32::from_le_bytes([d[17], d[18], d[19], d[20]]);
                                    let default_interval_100ns = u32::from_le_bytes([d[21], d[22], d[23], d[24]]);
                                    if width >= 16
                                        && height >= 16
                                        && width <= MAX_CAMERA_WIDTH
                                        && height <= MAX_CAMERA_HEIGHT
                                        && frame_idx != 0
                                    {
                                        let (fps_num, fps_den) = interval_100ns_to_fps(default_interval_100ns);
                                        modes.push(UvcMode {
                                            format_index: fmt_idx,
                                            frame_index: frame_idx,
                                            width,
                                            height,
                                            default_interval_100ns: if default_interval_100ns == 0 {
                                                333_333
                                            } else {
                                                default_interval_100ns
                                            },
                                            fps_num,
                                            fps_den,
                                            format: fmt,
                                            max_frame_bytes,
                                        });
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                DESC_ENDPOINT if d.len() >= 7 => {
                    if let IfaceState::VsAlt(alt_setting) = cur_iface {
                        let addr = d[2];
                        let attr = d[3];
                        let raw_mps = u16::from_le_bytes([d[4], d[5]]);
                        let interval = d[6];
                        let mps = raw_mps & 0x07FF;
                        let is_isoch_in = (attr & 3) == EP_ATTR_ISOCH && (addr & 0x80) != 0 && (addr & 0x0F) != 0;
                        if is_isoch_in && mps > 0 && alts.len() < MAX_ALT_SETTINGS {
                            let max_burst = ((raw_mps >> 11) & 3) as u8;
                            let bpi = u32::from(mps).saturating_mul(u32::from(max_burst) + 1);
                            let idx = alts.len();
                            alts.push(UvcAltSetting {
                                alt_setting,
                                ep_addr: addr,
                                max_packet_size: mps,
                                max_burst,
                                interval,
                                bytes_per_interval: bpi,
                            });
                            if vs_ep_addr == 0 {
                                vs_ep_addr = addr;
                            }
                            last_alt_idx = Some(idx);
                        } else {
                            last_alt_idx = None;
                        }
                    } else {
                        last_alt_idx = None;
                    }
                }
                DESC_SS_EP_COMPANION if d.len() >= 6 => {
                    if let Some(idx) = last_alt_idx
                        && let Some(alt) = alts.get_mut(idx)
                    {
                        alt.max_burst = d[2] & 0x0F;
                        let bpi = u16::from_le_bytes([d[4], d[5]]);
                        if bpi > 0 {
                            alt.bytes_per_interval = u32::from(bpi);
                        }
                    }
                    last_alt_idx = None;
                }
                _ => {}
            }
            pos += len;
        }

        let vc_iface = vc_iface?;
        let vs_iface = vs_iface?;
        if modes.is_empty() || alts.is_empty() {
            return None;
        }
        Some(Self { vc_iface, vs_iface, vs_ep_addr, modes, alts })
    }

    pub fn select_alt_for_bandwidth(&self, required_payload_bytes: u32) -> Option<UvcAltSetting> {
        let mut best_fit: Option<UvcAltSetting> = None;
        let mut largest: Option<UvcAltSetting> = None;
        for &alt in &self.alts {
            if alt.bytes_per_interval >= required_payload_bytes && best_fit.is_none_or(|b| alt.bytes_per_interval < b.bytes_per_interval) {
                best_fit = Some(alt);
            }
            if largest.is_none_or(|l| alt.bytes_per_interval > l.bytes_per_interval) {
                largest = Some(alt);
            }
        }
        best_fit.or(largest)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcProbeCommit {
    pub bm_hint: u16,
    pub format_index: u8,
    pub frame_index: u8,
    pub frame_interval: u32,
    pub max_video_frame_size: u32,
    pub max_payload_transfer_size: u32,
}

impl UvcProbeCommit {
    pub const LEN_UVC_1_1: usize = 26;

    pub const fn for_mode(mode: &UvcMode) -> Self {
        Self {
            bm_hint: 1,
            format_index: mode.format_index,
            frame_index: mode.frame_index,
            frame_interval: mode.default_interval_100ns,
            max_video_frame_size: mode.required_slot_bytes(),
            max_payload_transfer_size: 3072,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN_UVC_1_1] {
        let mut out = [0u8; Self::LEN_UVC_1_1];
        out[0..2].copy_from_slice(&self.bm_hint.to_le_bytes());
        out[2] = self.format_index;
        out[3] = self.frame_index;
        out[4..8].copy_from_slice(&self.frame_interval.to_le_bytes());
        out[18..22].copy_from_slice(&self.max_video_frame_size.to_le_bytes());
        out[22..26].copy_from_slice(&self.max_payload_transfer_size.to_le_bytes());
        out
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::LEN_UVC_1_1 {
            return None;
        }
        Some(Self {
            bm_hint: u16::from_le_bytes([buf[0], buf[1]]),
            format_index: buf[2],
            frame_index: buf[3],
            frame_interval: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            max_video_frame_size: u32::from_le_bytes([buf[18], buf[19], buf[20], buf[21]]),
            max_payload_transfer_size: u32::from_le_bytes([buf[22], buf[23], buf[24], buf[25]]),
        })
    }

    pub const fn setup_packet(vs_iface: u8, selector: u8, get: bool) -> [u8; 8] {
        let bm_req = if get { UVC_BM_REQ_IN_IFACE } else { UVC_BM_REQ_OUT_IFACE };
        let req = if get { UVC_REQ_GET_CUR } else { UVC_REQ_SET_CUR };
        let val = (selector as u16) << 8;
        let idx = vs_iface as u16;
        let len = Self::LEN_UVC_1_1 as u16;
        let [v0, v1] = val.to_le_bytes();
        let [i0, i1] = idx.to_le_bytes();
        let [l0, l1] = len.to_le_bytes();
        [bm_req, req, v0, v1, i0, i1, l0, l1]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadHeader {
    pub header_len: usize,
    pub fid: bool,
    pub eof: bool,
    pub error: bool,
    pub pts: Option<u32>,
}

pub fn parse_payload_packet(packet: &[u8]) -> Option<(PayloadHeader, &[u8])> {
    if packet.len() < 2 {
        return None;
    }
    let hlen = packet[0] as usize;
    if hlen < 2 || hlen > packet.len() {
        return None;
    }
    let info = packet[1];
    let has_pts = (info & HDR_PTS) != 0;
    let pts = if has_pts {
        if hlen < 6 {
            return None;
        }
        Some(u32::from_le_bytes([packet[2], packet[3], packet[4], packet[5]]))
    } else {
        None
    };
    let hdr = PayloadHeader { header_len: hlen, fid: (info & HDR_FID) != 0, eof: (info & HDR_EOF) != 0, error: (info & HDR_ERR) != 0, pts };
    Some((hdr, &packet[hlen..]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketOutcome {
    InProgress,
    Dropped,
    FrameReady { bytes: u32, seq: u64 },
}

#[derive(Clone, Debug)]
pub struct FrameReassembler {
    mode: UvcMode,
    cur_fid: Option<bool>,
    written: usize,
    corrupted: bool,
    seq: u64,
    dropped_frames: u64,
}

impl FrameReassembler {
    pub const fn new(mode: UvcMode) -> Self {
        Self { mode, cur_fid: None, written: 0, corrupted: false, seq: 0, dropped_frames: 0 }
    }

    pub const fn mode(&self) -> UvcMode {
        self.mode
    }

    pub const fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    pub fn reset(&mut self) {
        self.cur_fid = None;
        self.written = 0;
        self.corrupted = false;
    }

    pub fn push_packet(&mut self, packet: &[u8], dst: &mut [u8]) -> PacketOutcome {
        let Some((hdr, payload)) = parse_payload_packet(packet) else {
            self.corrupted = true;
            return PacketOutcome::Dropped;
        };

        if let Some(prev_fid) = self.cur_fid {
            if prev_fid != hdr.fid {
                let mut completed: Option<(u32, u64)> = None;
                if self.written > 0 && !self.corrupted && self.is_valid_frame(&dst[..self.written]) {
                    self.seq = self.seq.saturating_add(1);
                    completed = Some((self.written as u32, self.seq));
                } else if self.written > 0 || self.corrupted {
                    self.dropped_frames = self.dropped_frames.saturating_add(1);
                }
                self.cur_fid = Some(hdr.fid);
                self.written = 0;
                self.corrupted = false;
                if let Some((bytes, seq)) = completed {
                    return PacketOutcome::FrameReady { bytes, seq };
                }
            }
        } else {
            self.cur_fid = Some(hdr.fid);
        }

        if hdr.error {
            self.corrupted = true;
            self.written = 0;
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return PacketOutcome::Dropped;
        }

        if !self.corrupted && !payload.is_empty() {
            if let Some(end) = self.written.checked_add(payload.len())
                && end <= dst.len()
            {
                dst[self.written..end].copy_from_slice(payload);
                self.written = end;
            } else {
                self.corrupted = true;
                self.written = 0;
                self.dropped_frames = self.dropped_frames.saturating_add(1);
                return PacketOutcome::Dropped;
            }
        }

        if hdr.eof {
            let bytes = self.written;
            let ok = !self.corrupted && bytes > 0 && self.is_valid_frame(&dst[..bytes]);
            self.written = 0;
            self.corrupted = false;
            self.cur_fid = None;
            if ok {
                self.seq = self.seq.saturating_add(1);
                return PacketOutcome::FrameReady { bytes: bytes as u32, seq: self.seq };
            }
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return PacketOutcome::Dropped;
        }

        PacketOutcome::InProgress
    }

    fn is_valid_frame(&self, data: &[u8]) -> bool {
        match self.mode.format {
            PixelFormat::Mjpeg => data.len() >= 4 && data[0] == 0xFF && data[1] == 0xD8,
            PixelFormat::Yuy2 => {
                let expected = (self.mode.width as usize).saturating_mul(self.mode.height as usize).saturating_mul(2);
                data.len() == expected
            }
            PixelFormat::Nv12 => {
                let expected = ((self.mode.width as usize).saturating_mul(self.mode.height as usize).saturating_mul(3)) / 2;
                data.len() == expected
            }
            PixelFormat::Bgra => {
                let expected = (self.mode.width as usize).saturating_mul(self.mode.height as usize).saturating_mul(4);
                data.len() == expected
            }
            PixelFormat::Unknown(_) => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CameraDelegation {
    id: u32,
    revoked: bool,
}

#[derive(Clone, Debug)]
pub struct ActiveCameraStream {
    pub owner_badge: u64,
    pub delegation_id: u32,
    pub mode_index: u32,
    pub mode: UvcMode,
    pub slot_bytes: u32,
    pub slot_count: u32,
    pub running: bool,
    pub write_slot: u32,
    pub latest_ready: Option<(u32, FrameMeta)>,
    pub reassembler: FrameReassembler,
}

#[derive(Clone, Debug)]
pub struct CameraCore {
    pub name: String,
    pub vendor_id: u32,
    pub product_id: u32,
    pub desc: UvcDescriptor,
    pub stream: Option<ActiveCameraStream>,
    delegations: Vec<CameraDelegation>,
    next_delegation_id: u32,
}

impl CameraCore {
    pub fn new(name: String, vendor_id: u16, product_id: u16, desc: UvcDescriptor) -> Self {
        Self {
            name,
            vendor_id: u32::from(vendor_id),
            product_id: u32::from(product_id),
            desc,
            stream: None,
            delegations: Vec::new(),
            next_delegation_id: 1,
        }
    }

    pub fn is_caller_live(&self, caller_badge: u64) -> bool {
        match delegation_id_of(caller_badge) {
            None => true,
            Some(id) => self.delegations.iter().any(|d| d.id == id && !d.revoked),
        }
    }

    pub fn create_delegation(&mut self, caller_badge: u64) -> Result<u32, Error> {
        if delegation_id_of(caller_badge).is_some() {
            return Err(Error::Refused);
        }
        self.delegations.retain(|d| !d.revoked);
        if self.delegations.len() >= MAX_DELEGATIONS {
            return Err(Error::Busy);
        }
        let id = loop {
            let cand = self.next_delegation_id;
            self.next_delegation_id = self.next_delegation_id.wrapping_add(1);
            if self.next_delegation_id == 0 {
                self.next_delegation_id = 1;
            }
            if cand != 0 && !self.delegations.iter().any(|d| d.id == cand) {
                break cand;
            }
        };
        self.delegations.push(CameraDelegation { id, revoked: false });
        Ok(id)
    }

    pub fn revoke_delegation(&mut self, delegation_id: u32) -> bool {
        if let Some(d) = self.delegations.iter_mut().find(|d| d.id == delegation_id) {
            d.revoked = true;
        }
        if self.stream.as_ref().is_some_and(|s| s.delegation_id == delegation_id) {
            self.stream = None;
            return true;
        }
        false
    }

    pub fn open_stream(&mut self, caller_badge: u64, mode_index: u32, ring_bytes: usize) -> Result<(Mode, u32, u32), Error> {
        if !self.is_caller_live(caller_badge) {
            return Err(Error::Refused);
        }
        if self.stream.is_some() {
            return Err(Error::Busy);
        }
        let mode = *self.desc.modes.get(mode_index as usize).ok_or(Error::InvalidMode)?;
        let slot_bytes = mode.required_slot_bytes().max(4096);
        let max_slots = ring_bytes / (slot_bytes as usize);
        if max_slots < 2 {
            return Err(Error::BadMemory);
        }
        let slot_count = (max_slots as u32).min(DEFAULT_RING_SLOTS);
        let delegation_id = delegation_id_of(caller_badge).unwrap_or(0);
        self.stream = Some(ActiveCameraStream {
            owner_badge: caller_badge,
            delegation_id,
            mode_index,
            mode,
            slot_bytes,
            slot_count,
            running: false,
            write_slot: 0,
            latest_ready: None,
            reassembler: FrameReassembler::new(mode),
        });
        Ok((mode.to_proto(), slot_bytes, slot_count))
    }

    pub fn start(&mut self, caller_badge: u64) -> Result<UvcMode, Error> {
        if !self.is_caller_live(caller_badge) {
            return Err(Error::Refused);
        }
        let s = self.stream.as_mut().ok_or(Error::NotOpen)?;
        if s.owner_badge != caller_badge {
            return Err(Error::Busy);
        }
        s.running = true;
        s.reassembler.reset();
        Ok(s.mode)
    }

    pub fn stop(&mut self, caller_badge: u64) -> Result<bool, Error> {
        if !self.is_caller_live(caller_badge) {
            return Err(Error::Refused);
        }
        let s = self.stream.as_mut().ok_or(Error::NotOpen)?;
        if s.owner_badge != caller_badge {
            return Err(Error::Busy);
        }
        let was_running = s.running;
        s.running = false;
        s.latest_ready = None;
        s.reassembler.reset();
        Ok(was_running)
    }

    pub fn close_stream(&mut self, caller_badge: u64) -> Result<bool, Error> {
        if !self.is_caller_live(caller_badge) {
            return Err(Error::Refused);
        }
        let s = self.stream.as_ref().ok_or(Error::NotOpen)?;
        if s.owner_badge != caller_badge {
            return Err(Error::Busy);
        }
        let was_running = s.running;
        self.stream = None;
        Ok(was_running)
    }

    pub fn publish_frame(&mut self, bytes: u32, seq: u64, timestamp_ns: u64) -> Option<(u32, FrameMeta)> {
        let s = self.stream.as_mut()?;
        if !s.running {
            return None;
        }
        let slot = s.write_slot;
        s.write_slot = (s.write_slot + 1) % s.slot_count;
        let meta = FrameMeta {
            width: s.mode.width,
            height: s.mode.height,
            stride: s.mode.stride(),
            bytes,
            format: s.mode.format,
            seq,
            timestamp_ns,
        };
        s.latest_ready = Some((slot, meta.clone()));
        Some((slot, meta))
    }

    pub fn next_frame(&mut self, caller_badge: u64) -> Result<(u32, FrameMeta), Error> {
        if !self.is_caller_live(caller_badge) {
            return Err(Error::Refused);
        }
        let s = self.stream.as_mut().ok_or(Error::NotOpen)?;
        if s.owner_badge != caller_badge {
            return Err(Error::Busy);
        }
        s.latest_ready.take().ok_or(Error::NoFrame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_uvc_config() -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&[9, 0x02, 0, 0, 2, 1, 0, 0x80, 250]);
        d.extend_from_slice(&[9, DESC_INTERFACE, 0, 0, 0, CLASS_VIDEO, SUBCLASS_VIDEOCONTROL, 0, 0]);
        d.extend_from_slice(&[9, DESC_INTERFACE, 1, 0, 0, CLASS_VIDEO, SUBCLASS_VIDEOSTREAMING, 0, 0]);
        d.extend_from_slice(&[13, DESC_CS_INTERFACE, VS_INPUT_HEADER, 2, 0, 0, 0x81, 0, 1, 0, 0, 0, 0]);
        d.extend_from_slice(&[11, DESC_CS_INTERFACE, VS_FORMAT_MJPEG, 1, 1, 0, 1, 0, 0, 0, 0]);
        let mut f_mjpeg = [0u8; 30];
        f_mjpeg[0] = 30;
        f_mjpeg[1] = DESC_CS_INTERFACE;
        f_mjpeg[2] = VS_FRAME_MJPEG;
        f_mjpeg[3] = 1;
        f_mjpeg[5..7].copy_from_slice(&640u16.to_le_bytes());
        f_mjpeg[7..9].copy_from_slice(&480u16.to_le_bytes());
        f_mjpeg[17..21].copy_from_slice(&153_600u32.to_le_bytes());
        f_mjpeg[21..25].copy_from_slice(&333_333u32.to_le_bytes());
        d.extend_from_slice(&f_mjpeg);
        let mut fmt_yuy2 = [0u8; 27];
        fmt_yuy2[0] = 27;
        fmt_yuy2[1] = DESC_CS_INTERFACE;
        fmt_yuy2[2] = VS_FORMAT_UNCOMPRESSED;
        fmt_yuy2[3] = 2;
        fmt_yuy2[4] = 1;
        fmt_yuy2[5..21].copy_from_slice(&GUID_YUY2);
        fmt_yuy2[21] = 16;
        d.extend_from_slice(&fmt_yuy2);
        let mut f_yuy2 = [0u8; 30];
        f_yuy2[0] = 30;
        f_yuy2[1] = DESC_CS_INTERFACE;
        f_yuy2[2] = VS_FRAME_UNCOMPRESSED;
        f_yuy2[3] = 1;
        f_yuy2[5..7].copy_from_slice(&320u16.to_le_bytes());
        f_yuy2[7..9].copy_from_slice(&240u16.to_le_bytes());
        f_yuy2[17..21].copy_from_slice(&(320u32 * 240 * 2).to_le_bytes());
        f_yuy2[21..25].copy_from_slice(&333_333u32.to_le_bytes());
        d.extend_from_slice(&f_yuy2);
        d.extend_from_slice(&[9, DESC_INTERFACE, 1, 1, 1, CLASS_VIDEO, SUBCLASS_VIDEOSTREAMING, 0, 0]);
        d.extend_from_slice(&[7, DESC_ENDPOINT, 0x81, 0x05, 0x00, 0x04, 1]);
        d.extend_from_slice(&[9, DESC_INTERFACE, 1, 2, 1, CLASS_VIDEO, SUBCLASS_VIDEOSTREAMING, 0, 0]);
        d.extend_from_slice(&[7, DESC_ENDPOINT, 0x81, 0x05, 0x00, 0x14, 1]);
        let total = d.len() as u16;
        d[2..4].copy_from_slice(&total.to_le_bytes());
        d
    }

    #[test]
    fn uvc_descriptor_parses_modes_and_selects_optimal_bandwidth_alt() {
        let cfg = sample_uvc_config();
        let desc = UvcDescriptor::parse(&cfg).expect("valid UVC config");
        assert_eq!(desc.vc_iface, 0);
        assert_eq!(desc.vs_iface, 1);
        assert_eq!(desc.vs_ep_addr, 0x81);
        assert_eq!(desc.modes.len(), 2);
        assert_eq!(desc.modes[0].format, PixelFormat::Mjpeg);
        assert_eq!((desc.modes[0].width, desc.modes[0].height, desc.modes[0].fps_num), (640, 480, 30));
        assert_eq!(desc.modes[1].format, PixelFormat::Yuy2);
        assert_eq!((desc.modes[1].width, desc.modes[1].height, desc.modes[1].stride()), (320, 240, 640));

        assert_eq!(desc.alts.len(), 2);
        assert_eq!(desc.select_alt_for_bandwidth(800).unwrap().alt_setting, 1);
        assert_eq!(desc.select_alt_for_bandwidth(2048).unwrap().alt_setting, 2);
        assert_eq!(desc.select_alt_for_bandwidth(8192).unwrap().alt_setting, 2);
    }

    #[test]
    fn payload_reassembler_handles_mjpeg_err_and_overflow_safely() {
        let cfg = sample_uvc_config();
        let desc = UvcDescriptor::parse(&cfg).unwrap();
        let mut r = FrameReassembler::new(desc.modes[0]);
        let mut slot = vec![0u8; 4096];

        assert_eq!(r.push_packet(&[2, HDR_EOH, 0xFF, 0xD8, 0xAA, 0xBB], &mut slot), PacketOutcome::InProgress);
        assert_eq!(r.push_packet(&[2, HDR_EOH | HDR_EOF, 0xCC, 0xFF, 0xD9], &mut slot), PacketOutcome::FrameReady { bytes: 7, seq: 1 });
        assert_eq!(&slot[..7], &[0xFF, 0xD8, 0xAA, 0xBB, 0xCC, 0xFF, 0xD9]);

        assert_eq!(r.push_packet(&[2, HDR_FID | HDR_EOH, 0xFF, 0xD8], &mut slot), PacketOutcome::InProgress);
        assert_eq!(r.push_packet(&[2, HDR_FID | HDR_ERR | HDR_EOH, 0x11], &mut slot), PacketOutcome::Dropped);
        assert_eq!(r.push_packet(&[2, HDR_FID | HDR_EOF | HDR_EOH, 0xFF, 0xD9], &mut slot), PacketOutcome::Dropped);
        assert!(r.dropped_frames() >= 1);

        let mut tiny = [0u8; 4];
        assert_eq!(r.push_packet(&[2, HDR_EOH, 0xFF, 0xD8, 1, 2, 3, 4, 5], &mut tiny), PacketOutcome::Dropped);
    }

    #[test]
    fn attack_live_cap_revoke_stops_camera_stream_and_refuses_further_calls() {
        let cfg = sample_uvc_config();
        let desc = UvcDescriptor::parse(&cfg).unwrap();
        let mut cam = CameraCore::new(String::from("USB Webcam"), 0x046D, 0x0825, desc);

        let del_id = cam.create_delegation(0).unwrap();
        let app_badge = delegated_badge(1, del_id);

        assert_eq!(cam.create_delegation(app_badge), Err(Error::Refused));

        let (_mode, slot_bytes, slot_count) = cam.open_stream(app_badge, 0, 1024 * 1024).unwrap();
        assert!(slot_bytes >= 153_600 && slot_count >= 2);
        cam.start(app_badge).unwrap();
        cam.publish_frame(1024, 1, 999).unwrap();
        assert_eq!(cam.next_frame(app_badge).unwrap().1.seq, 1);

        assert!(cam.revoke_delegation(del_id));
        assert!(cam.stream.is_none());
        assert!(!cam.is_caller_live(app_badge));

        assert_eq!(cam.open_stream(app_badge, 0, 1024 * 1024), Err(Error::Refused));
        assert_eq!(cam.start(app_badge), Err(Error::Refused));
        assert_eq!(cam.next_frame(app_badge), Err(Error::Refused));
    }
}
