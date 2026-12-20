//! Intel High Definition Audio (HDA 1.0a) pure `#![no_std]` core.
//!
//! Covers register definitions, verb encoding, parameter decoders, a cycle-safe
//! dynamic codec widget graph walker (playback + full-duplex capture across
//! Realtek ALC256, Intel Display Audio HDMI/DP, and QEMU `hda-duplex`),
//! `DPLBASE` position resolution, `UNSOL` jack-sense decoding, 16/24-bit BDL
//! layouts, and the period DMA playback/capture state machines.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use silica_audio::protocol::Format;
use silica_audio::{available_frames, frame_spans, free_frames};

// ---------------------------------------------------------------------------
// Stream Geometry & Format Constants (48 kHz, stereo, 16-bit & 24-bit LE)
// ---------------------------------------------------------------------------

pub const SAMPLE_RATE_HZ: u32 = 48_000;
pub const CHANNELS: u32 = 2;
pub const FRAME_BYTES: usize = 4; // S16LE stereo: 2 ch * 2 bytes
pub const FRAME_BYTES_24: usize = 8; // S24LE in 32-bit HDA container: 2 ch * 4 bytes
pub const PERIOD_FRAMES: u32 = 480; // 10 ms @ 48 kHz
pub const PERIOD_BYTES: usize = PERIOD_FRAMES as usize * FRAME_BYTES; // 1920
pub const PERIOD_BYTES_24: usize = PERIOD_FRAMES as usize * FRAME_BYTES_24; // 3840
pub const MAX_PERIOD_BYTES: usize = PERIOD_BYTES_24;
pub const NUM_PERIODS: usize = 4;
pub const CYCLIC_BYTES: u32 = (NUM_PERIODS * PERIOD_BYTES) as u32; // 7680
pub const CYCLIC_BYTES_24: u32 = (NUM_PERIODS * PERIOD_BYTES_24) as u32; // 15360
pub const STREAM_TAG: u8 = 1; // Output Stream 0 tag (1..=15)
pub const CAPTURE_STREAM_TAG: u8 = 2; // Input Stream 0 tag (1..=15)

/// HDA stream format `BITS` fields (16-bit = `0x0010`, 24-bit in 32-bit container = `0x0030`).
pub const HDA_FMT_BITS_16: u16 = 0x0010;
pub const HDA_FMT_BITS_24: u16 = 0x0030;
pub const HDA_FMT_48KHZ_16BIT_STEREO: u16 = HDA_FMT_BITS_16 | 0x0001; // 0x0011
pub const HDA_FMT_48KHZ_24BIT_STEREO: u16 = HDA_FMT_BITS_24 | 0x0001; // 0x0031

const _: () = {
    assert!(FRAME_BYTES == 4 && FRAME_BYTES_24 == 8);
    assert!(PERIOD_BYTES == 1920 && PERIOD_BYTES.is_multiple_of(128));
    assert!(PERIOD_BYTES_24 == 3840 && PERIOD_BYTES_24.is_multiple_of(128));
    assert!(NUM_PERIODS >= 2);
    assert!(CYCLIC_BYTES == 7680 && CYCLIC_BYTES as usize <= (1 << 13));
    assert!(CYCLIC_BYTES_24 == 15360 && CYCLIC_BYTES_24 as usize <= (1 << 14));
};

/// Active hardware stream geometry derived from the negotiated PCM format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamGeometry {
    pub format: Format,
    pub hda_fmt: u16,
    pub frame_bytes: usize,
    pub period_bytes: usize,
    pub cyclic_bytes: u32,
    pub pcm_dma_bits: u8,
}

impl StreamGeometry {
    pub const fn s16le() -> Self {
        Self {
            format: Format::PcmS16le,
            hda_fmt: HDA_FMT_48KHZ_16BIT_STEREO,
            frame_bytes: FRAME_BYTES,
            period_bytes: PERIOD_BYTES,
            cyclic_bytes: CYCLIC_BYTES,
            pcm_dma_bits: 13,
        }
    }

    pub const fn s24le() -> Self {
        Self {
            format: Format::PcmS24le,
            hda_fmt: HDA_FMT_48KHZ_24BIT_STEREO,
            frame_bytes: FRAME_BYTES_24,
            period_bytes: PERIOD_BYTES_24,
            cyclic_bytes: CYCLIC_BYTES_24,
            pcm_dma_bits: 14,
        }
    }
}

/// Select 24-bit hardware-native geometry when `PARAM_PCM_SIZE_RATE` bit 19 (`PCM_CAP_B24`) is set.
pub const fn select_stream_geometry(pcm_size_rate: u32) -> StreamGeometry {
    if pcm_size_rate & PCM_CAP_B24 != 0 { StreamGeometry::s24le() } else { StreamGeometry::s16le() }
}

// ---------------------------------------------------------------------------
// HDA 1.0a MMIO Register Map, Bit Masks, Verbs & Parameters
// ---------------------------------------------------------------------------

pub const REG_GCAP: usize = 0x00;
pub const REG_VMIN: usize = 0x02;
pub const REG_VMAJ: usize = 0x03;
pub const REG_GCTL: usize = 0x08;
pub const REG_WAKEEN: usize = 0x0C;
pub const REG_STATESTS: usize = 0x0E;
pub const REG_GSTS: usize = 0x10;
pub const REG_INTCTL: usize = 0x20;
pub const REG_INTSTS: usize = 0x24;
pub const REG_WALCLK: usize = 0x30;
pub const REG_SSYNC: usize = 0x38;
pub const REG_CORBLBASE: usize = 0x40;
pub const REG_CORBUBASE: usize = 0x44;
pub const REG_CORBWP: usize = 0x48;
pub const REG_CORBRP: usize = 0x4A;
pub const REG_CORBCTL: usize = 0x4C;
pub const REG_CORBSTS: usize = 0x4D;
pub const REG_CORBSIZE: usize = 0x4E;
pub const REG_RIRBLBASE: usize = 0x50;
pub const REG_RIRBUBASE: usize = 0x54;
pub const REG_RIRBWP: usize = 0x58;
pub const REG_RINTCNT: usize = 0x5A;
pub const REG_RIRBCTL: usize = 0x5C;
pub const REG_RIRBSTS: usize = 0x5D;
pub const REG_RIRBSIZE: usize = 0x5E;
pub const REG_ICOI: usize = 0x60;
pub const REG_ICII: usize = 0x64;
pub const REG_ICIS: usize = 0x68;
pub const REG_DPLBASE: usize = 0x70;
pub const REG_DPUBASE: usize = 0x74;
pub const DPLBASE_ENABLE: u32 = 1 << 0;

pub const SD_BASE: usize = 0x80;
pub const SD_STRIDE: usize = 0x20;
pub const SD_CTL_LO: usize = 0x00;
pub const SD_CTL_HI: usize = 0x02;
pub const SD_STS: usize = 0x03;
pub const SD_LPIB: usize = 0x04;
pub const SD_CBL: usize = 0x08;
pub const SD_LVI: usize = 0x0C;
pub const SD_FIFOS: usize = 0x10;
pub const SD_FMT: usize = 0x12;
pub const SD_BDPL: usize = 0x18;
pub const SD_BDPU: usize = 0x1C;

pub const GCTL_CRST: u32 = 1 << 0;
pub const GCTL_UNSOL: u32 = 1 << 8;
pub const STATESTS_CODEC_MASK: u16 = 0x7FFF;
pub const INTCTL_GIE: u32 = 1 << 31;
pub const INTCTL_CIE: u32 = 1 << 30;
pub const INTSTS_GIS: u32 = 1 << 31;
pub const INTSTS_CIS: u32 = 1 << 30;
pub const CORBRP_RST: u16 = 1 << 15;
pub const CORBCTL_RUN: u8 = 1 << 1;
pub const CORBSTS_CMEI: u8 = 1 << 0;
pub const RIRBWP_RST: u16 = 1 << 15;
pub const RIRBCTL_RINTCTL: u8 = 1 << 0;
pub const RIRBCTL_DMAEN: u8 = 1 << 1;
pub const RIRBSTS_RINTFL: u8 = 1 << 0;
pub const RIRBSTS_RIRBOIS: u8 = 1 << 2;
pub const ICIS_ICB: u16 = 1 << 0;
pub const ICIS_IRV: u16 = 1 << 1;
pub const SD_CTL_SRST: u16 = 1 << 0;
pub const SD_CTL_RUN: u16 = 1 << 1;
pub const SD_CTL_IOCE: u16 = 1 << 2;
pub const SD_CTL_FEIE: u16 = 1 << 3;
pub const SD_CTL_DEIE: u16 = 1 << 4;
pub const SD_STS_BCIS: u8 = 1 << 2;
pub const SD_STS_FIFOE: u8 = 1 << 3;
pub const SD_STS_DESE: u8 = 1 << 4;
pub const SD_STS_FIFORDY: u8 = 1 << 5;
pub const SD_STS_RW1C_MASK: u8 = SD_STS_BCIS | SD_STS_FIFOE | SD_STS_DESE;
pub const RIRB_EX_UNSOL: u32 = 1 << 4;

pub const VERB_SET_STREAM_FORMAT: u16 = 0x2;
pub const VERB_SET_AMP_GAIN_MUTE: u16 = 0x3;
pub const VERB_SET_CONN_SELECT: u16 = 0x701;
pub const VERB_SET_POWER_STATE: u16 = 0x705;
pub const VERB_SET_CONVERTER_STREAM: u16 = 0x706;
pub const VERB_SET_PIN_CONTROL: u16 = 0x707;
pub const VERB_SET_UNSOL_ENABLE: u16 = 0x708;
pub const VERB_SET_EAPD_BTL: u16 = 0x70C;
pub const VERB_SET_DIGI_CONV_1: u16 = 0x70D;
pub const VERB_GET_PARAMETER: u16 = 0xF00;
pub const VERB_GET_CONN_LIST: u16 = 0xF02;
pub const VERB_GET_PIN_SENSE: u16 = 0xF09;
pub const VERB_GET_CONFIG_DEFAULT: u16 = 0xF1C;

pub const PARAM_VENDOR_ID: u16 = 0x00;
pub const PARAM_SUB_NODE_COUNT: u16 = 0x04;
pub const PARAM_FUNC_GROUP_TYPE: u16 = 0x05;
pub const PARAM_AUDIO_WIDGET_CAPS: u16 = 0x09;
pub const PARAM_PCM_SIZE_RATE: u16 = 0x0A;
pub const PARAM_PIN_CAPS: u16 = 0x0C;
pub const PARAM_IN_AMP_CAPS: u16 = 0x0D;
pub const PARAM_CONN_LIST_LEN: u16 = 0x0E;
pub const PARAM_OUT_AMP_CAPS: u16 = 0x12;

pub const FUNC_GROUP_AUDIO: u8 = 0x01;
pub const POWER_D0: u16 = 0x00;
pub const UNSOL_ENABLE: u16 = 1 << 7;
pub const PCM_CAP_48KHZ: u32 = 1 << 6;
pub const PCM_CAP_B16: u32 = 1 << 17;
pub const PCM_CAP_B24: u32 = 1 << 19;

pub const AWC_IN_AMP: u32 = 1 << 1;
pub const AWC_OUT_AMP: u32 = 1 << 2;
pub const AWC_AMP_OVERRIDE: u32 = 1 << 3;
pub const AWC_FMT_OVERRIDE: u32 = 1 << 4;
pub const AWC_CONN_LIST: u32 = 1 << 8;
pub const AWC_DIGITAL: u32 = 1 << 9;
pub const AWC_POWER_CNTRL: u32 = 1 << 10;

pub const PIN_CAP_PRESENCE: u32 = 1 << 2;
pub const PIN_CAP_HP_DRIVE: u32 = 1 << 3;
pub const PIN_CAP_OUT: u32 = 1 << 4;
pub const PIN_CAP_IN: u32 = 1 << 5;
pub const PIN_CAP_VREF_50: u32 = 1 << 9;
pub const PIN_CAP_VREF_80: u32 = 1 << 12;
pub const PIN_CAP_EAPD: u32 = 1 << 16;

pub const PIN_CTL_VREF_50: u16 = 0x01;
pub const PIN_CTL_VREF_80: u16 = 0x04;
pub const PIN_CTL_IN_EN: u16 = 1 << 5;
pub const PIN_CTL_OUT_EN: u16 = 1 << 6;
pub const PIN_CTL_HP_EN: u16 = 1 << 7;
pub const EAPD_ENABLE: u16 = 1 << 1;
pub const DIGI_CONV_EN: u16 = 1 << 0;
pub const PIN_SENSE_PRESENCE: u32 = 1 << 31;

pub const MAX_WIDGET_CONNS: usize = 32;
pub const MAX_PATH_LEN: usize = 16;

// ---------------------------------------------------------------------------
// Hardware Register Decoders, Stream Offsets & DPLBASE Position Resolution
// ---------------------------------------------------------------------------

pub const fn is_dead_hw32(v: u32) -> bool {
    v == u32::MAX
}

pub const fn is_dead_hw16(v: u16) -> bool {
    v == u16::MAX
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalCaps {
    pub oss: u8,
    pub iss: u8,
    pub bss: u8,
    pub nsdo: u8,
    pub ok64: bool,
}

pub const fn parse_gcap(raw: u16) -> Option<GlobalCaps> {
    if is_dead_hw16(raw) {
        return None;
    }
    let oss = ((raw >> 12) & 0xF) as u8;
    let iss = ((raw >> 8) & 0xF) as u8;
    let bss = ((raw >> 3) & 0x1F) as u8;
    let nsdo = match (raw >> 1) & 0x3 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => return None,
    };
    if oss == 0 { None } else { Some(GlobalCaps { oss, iss, bss, nsdo, ok64: (raw & 1) != 0 }) }
}

pub const fn input_stream_base(in_idx: u8) -> usize {
    SD_BASE + (in_idx as usize) * SD_STRIDE
}

pub const fn input_stream_index(in_idx: u8) -> u8 {
    in_idx
}

pub const fn output_stream_base(iss: u8, out_idx: u8) -> usize {
    SD_BASE + (iss as usize + out_idx as usize) * SD_STRIDE
}

pub const fn output_stream_index(iss: u8, out_idx: u8) -> u8 {
    iss + out_idx
}

/// Encode the 32-bit `SDnCTL` + `SDnSTS` dword (`+0x00..+0x03`).
///
/// Bits 31:24 (`SDnSTS`, RW1C) are always strictly zero so writing this value to
/// `sd_base + SD_CTL_LO` never accidentally clears pending `BCIS`/`FIFOE`/`DESE`
/// status bits while atomically updating `SDnCTL[23:0]` (including `STRM` tag).
pub const fn sd_ctl_dword(stream_tag: u8, ctl_lo: u16) -> u32 {
    (((stream_tag & 0x0F) as u32) << 20) | (ctl_lo as u32)
}

/// Byte offset of stream `sd_idx`'s 32-bit DMA position inside the 4 KiB `DPLBASE` page (8 bytes/entry).
pub const fn dpl_entry_offset(sd_idx: u8) -> usize {
    (sd_idx as usize) * 8
}

/// Resolve the active stream DMA byte position from `DPLBASE` RAM first (zero MMIO),
/// distinguishing real hardware wrapping legitimately to byte `0` (`*dpl_ever_nonzero == true`)
/// from emulators such as QEMU that never write `DPLBASE` (`*dpl_ever_nonzero == false`).
///
/// Once `DPLBASE` reports any valid non-zero offset `< cyclic_bytes`, `*dpl_ever_nonzero`
/// latches to `true` and subsequent `0` readings are trusted directly without falling back
/// to `SD_LPIB` MMIO. If neither source is valid, return `None` rather
/// than reporting a wrap and releasing descriptors still owned by DMA.
pub fn resolve_dma_pos(dpl_pos: u32, dpl_ever_nonzero: &mut bool, cyclic_bytes: u32, read_lpib: impl FnOnce() -> u32) -> Option<u32> {
    if cyclic_bytes == 0 {
        return None;
    }
    if dpl_pos > 0 && dpl_pos < cyclic_bytes {
        *dpl_ever_nonzero = true;
        return Some(dpl_pos);
    }
    if dpl_pos == 0 && *dpl_ever_nonzero {
        return Some(0);
    }
    let lpib = read_lpib();
    (lpib < cyclic_bytes).then_some(lpib)
}

pub const fn decode_ring_size(size_reg: u8) -> Option<(u8, u16)> {
    if size_reg == u8::MAX {
        return None;
    }
    let cap = size_reg >> 4;
    if cap & (1 << 2) != 0 {
        Some((0b10, 256))
    } else if cap & (1 << 1) != 0 {
        Some((0b01, 16))
    } else if cap & (1 << 0) != 0 {
        Some((0b00, 2))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Verb Builder, Parameter & UNSOL RIRB Decoders
// ---------------------------------------------------------------------------

pub const fn verb(cad: u8, nid: u8, verb_id: u16, payload: u16) -> u32 {
    let head = (((cad & 0x0F) as u32) << 28) | ((nid as u32) << 20);
    if verb_id <= 0x0F {
        head | (((verb_id & 0x0F) as u32) << 16) | (payload as u32)
    } else {
        head | (((verb_id & 0x0FFF) as u32) << 8) | ((payload & 0x00FF) as u32)
    }
}

pub const fn encode_stream_format(sample_rate_hz: u32, bits: u8, channels: u8) -> Option<u16> {
    if channels == 0 || channels > 16 {
        return None;
    }
    let rate_bits: u16 = match sample_rate_hz {
        48_000 => 0x0000,
        44_100 => 1 << 14,
        96_000 => 0b001 << 11,
        192_000 => 0b011 << 11,
        _ => return None,
    };
    let bits_field: u16 = match bits {
        8 => 0b000 << 4,
        16 => HDA_FMT_BITS_16,
        20 => 0b010 << 4,
        24 => HDA_FMT_BITS_24,
        32 => 0b100 << 4,
        _ => return None,
    };
    Some(rate_bits | bits_field | ((channels - 1) as u16))
}

pub const fn parse_vendor_device(raw: u32) -> (u16, u16) {
    ((raw >> 16) as u16, (raw & 0xFFFF) as u16)
}

pub const fn parse_sub_node_count(raw: u32) -> (u8, u8) {
    (((raw >> 16) & 0xFF) as u8, (raw & 0xFF) as u8)
}

pub const fn parse_func_group_type(raw: u32) -> u8 {
    (raw & 0xFF) as u8
}

/// Decoded HDA unsolicited response from an 8-byte RIRB entry (HDA 1.0a §7.3.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsolEvent {
    pub cad: u8,
    pub tag: u8,
    pub subtag: u8,
}

pub const fn parse_unsol_rirb(resp: u32, resp_ex: u32) -> Option<UnsolEvent> {
    if resp_ex & RIRB_EX_UNSOL == 0 {
        return None;
    }
    Some(UnsolEvent { cad: (resp_ex & 0x0F) as u8, tag: ((resp >> 26) & 0x3F) as u8, subtag: ((resp >> 21) & 0x1F) as u8 })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WidgetType {
    AudioOutput,
    AudioInput,
    AudioMixer,
    AudioSelector,
    PinComplex,
    Power,
    VolumeKnob,
    BeepGen,
    Vendor,
    Unknown(u8),
}

pub const fn parse_widget_type(awc: u32) -> WidgetType {
    match ((awc >> 20) & 0xF) as u8 {
        0x0 => WidgetType::AudioOutput,
        0x1 => WidgetType::AudioInput,
        0x2 => WidgetType::AudioMixer,
        0x3 => WidgetType::AudioSelector,
        0x4 => WidgetType::PinComplex,
        0x5 => WidgetType::Power,
        0x6 => WidgetType::VolumeKnob,
        0x7 => WidgetType::BeepGen,
        0xF => WidgetType::Vendor,
        other => WidgetType::Unknown(other),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinConfigDefault {
    pub connectivity: u8,
    pub default_device: u8,
    pub conn_type: u8,
    pub association: u8,
    pub sequence: u8,
}

pub const fn parse_pin_config(raw: u32) -> PinConfigDefault {
    PinConfigDefault {
        connectivity: ((raw >> 30) & 0x3) as u8,
        default_device: ((raw >> 20) & 0xF) as u8,
        conn_type: ((raw >> 16) & 0xF) as u8,
        association: ((raw >> 4) & 0xF) as u8,
        sequence: (raw & 0xF) as u8,
    }
}

pub const fn parse_conn_list_len(raw: u32) -> (u8, bool) {
    ((raw & 0x7F) as u8, (raw & 0x80) != 0)
}

pub fn parse_conn_list_word(raw: u32, long_form: bool, remaining: usize, out: &mut Vec<u8>) {
    let entries_in_word = if long_form { 2 } else { 4 };
    for i in 0..remaining.min(entries_in_word) {
        if out.len() >= MAX_WIDGET_CONNS {
            break;
        }
        let (is_range, nid_raw) = if long_form {
            let v = ((raw >> (i * 16)) & 0xFFFF) as u16;
            ((v & 0x8000) != 0, v & 0x7FFF)
        } else {
            let v = ((raw >> (i * 8)) & 0xFF) as u8;
            ((v & 0x80) != 0, (v & 0x7F) as u16)
        };
        if nid_raw == 0 || nid_raw > u8::MAX as u16 {
            continue;
        }
        let nid = nid_raw as u8;
        if is_range {
            if let Some(&prev) = out.last()
                && nid > prev
            {
                for expanded in (prev + 1)..=nid {
                    if out.len() >= MAX_WIDGET_CONNS {
                        break;
                    }
                    out.push(expanded);
                }
            }
        } else {
            out.push(nid);
        }
    }
}

pub const fn amp_unity_gain(amp_caps: u32) -> u8 {
    let offset = (amp_caps & 0x7F) as u8;
    let num_steps = ((amp_caps >> 8) & 0x7F) as u8;
    if num_steps == 0 {
        0
    } else if offset <= num_steps {
        offset
    } else {
        num_steps
    }
}

pub const fn amp_gain_payload(set_output: bool, set_input: bool, index: u8, mute: bool, gain: u8) -> u16 {
    let mut p: u16 = (1 << 13) | (1 << 12);
    if set_output {
        p |= 1 << 15;
    }
    if set_input {
        p |= 1 << 14;
    }
    p |= ((index & 0x0F) as u16) << 8;
    if mute {
        p |= 1 << 7;
    }
    p | ((gain & 0x7F) as u16)
}

// ---------------------------------------------------------------------------
// Dynamic Codec Graph Walker (Playback + Full-Duplex Capture + UNSOL)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WidgetInfo {
    pub nid: u8,
    pub caps: u32,
    pub pin_caps: u32,
    pub config_default: u32,
    pub pin_sense: u32,
    pub out_amp_caps: u32,
    pub in_amp_caps: u32,
    pub pcm_caps: u32,
    pub connections: Vec<u8>,
}

impl WidgetInfo {
    pub const fn widget_type(&self) -> WidgetType {
        parse_widget_type(self.caps)
    }
    pub const fn effective_out_amp_caps(&self, afg: u32) -> u32 {
        if self.caps & AWC_AMP_OVERRIDE != 0 { self.out_amp_caps } else { afg }
    }
    pub const fn effective_in_amp_caps(&self, afg: u32) -> u32 {
        if self.caps & AWC_AMP_OVERRIDE != 0 { self.in_amp_caps } else { afg }
    }
    pub const fn effective_pcm_caps(&self, afg: u32) -> u32 {
        if self.caps & AWC_FMT_OVERRIDE != 0 { self.pcm_caps } else { afg }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecGraph {
    pub cad: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub afg_nid: u8,
    pub afg_out_amp_caps: u32,
    pub afg_in_amp_caps: u32,
    pub afg_pcm_caps: u32,
    pub widgets: Vec<WidgetInfo>,
}

impl CodecGraph {
    pub fn widget(&self, nid: u8) -> Option<&WidgetInfo> {
        self.widgets.iter().find(|w| w.nid == nid)
    }
    pub fn widget_mut(&mut self, nid: u8) -> Option<&mut WidgetInfo> {
        self.widgets.iter_mut().find(|w| w.nid == nid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    Headphone,
    LineOut,
    Speaker,
    Digital,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    MicIn,
    LineIn,
    Digital,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathStep {
    pub nid: u8,
    pub conn_index: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputRoute {
    pub cad: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub afg_nid: u8,
    pub kind: RouteKind,
    pub score: u32,
    pub steps: Vec<PathStep>,
}

impl OutputRoute {
    pub fn dac_nid(&self) -> u8 {
        self.steps[0].nid
    }
    pub fn pin_nid(&self) -> u8 {
        self.steps[self.steps.len() - 1].nid
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputRoute {
    pub cad: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub afg_nid: u8,
    pub kind: InputKind,
    pub score: u32,
    pub steps: Vec<PathStep>,
}

impl InputRoute {
    pub fn adc_nid(&self) -> u8 {
        self.steps[0].nid
    }
    pub fn pin_nid(&self) -> u8 {
        self.steps[self.steps.len() - 1].nid
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JackPin {
    pub cad: u8,
    pub nid: u8,
    pub tag: u8,
    pub is_input: bool,
}

const fn pin_presence_bonus(w: &WidgetInfo) -> u32 {
    if w.pin_caps & PIN_CAP_PRESENCE != 0 { if w.pin_sense & PIN_SENSE_PRESENCE != 0 { 300 } else { 0 } } else { 150 }
}

fn score_output_pin(w: &WidgetInfo) -> Option<(RouteKind, u32)> {
    if w.widget_type() != WidgetType::PinComplex || w.pin_caps & PIN_CAP_OUT == 0 {
        return None;
    }
    let cfg = parse_pin_config(w.config_default);
    if cfg.connectivity == 0b01 {
        return None;
    }
    let (kind, base) = match cfg.default_device {
        0x2 => (RouteKind::Headphone, 410u32),
        0x0 => (RouteKind::LineOut, 400u32),
        0x1 => (RouteKind::Speaker, 300u32),
        0x5 | 0x4 => (RouteKind::Digital, 200u32),
        0x3 | 0xF => (RouteKind::Other, 100u32),
        _ => return None,
    };
    Some((kind, base + pin_presence_bonus(w) + if w.pin_caps & PIN_CAP_EAPD != 0 { 5 } else { 0 }))
}

fn score_input_pin(w: &WidgetInfo) -> Option<(InputKind, u32)> {
    if w.widget_type() != WidgetType::PinComplex || w.pin_caps & PIN_CAP_IN == 0 {
        return None;
    }
    let cfg = parse_pin_config(w.config_default);
    if cfg.connectivity == 0b01 {
        return None;
    }
    let (kind, base) = match cfg.default_device {
        0xA => (InputKind::MicIn, 410u32),
        0x8 => (InputKind::LineIn, 400u32),
        0x9 | 0xB => (InputKind::Other, 250u32),
        0xC | 0xD => (InputKind::Digital, 200u32),
        _ => return None,
    };
    Some((kind, base + pin_presence_bonus(w)))
}

/// Cycle-safe BFS from `pin_nid` upstream to the nearest Audio Output (DAC).
fn find_dac_path(codec: &CodecGraph, pin_nid: u8) -> Option<Vec<PathStep>> {
    let (mut visited, mut downstream, mut queue) = ([false; 256], [None; 256], [(0u8, 0usize); 256]);
    let (mut head, mut tail, mut found_dac) = (0usize, 1usize, None);
    visited[pin_nid as usize] = true;
    queue[0] = (pin_nid, 0);

    while head < tail && found_dac.is_none() {
        let (curr_nid, depth) = queue[head];
        head += 1;
        if depth >= MAX_PATH_LEN {
            continue;
        }
        let Some(curr) = codec.widget(curr_nid) else { continue };
        for (idx, &up_nid) in curr.connections.iter().enumerate() {
            if up_nid == 0 || idx > u8::MAX as usize || visited[up_nid as usize] {
                continue;
            }
            let Some(up) = codec.widget(up_nid) else { continue };
            match up.widget_type() {
                WidgetType::AudioOutput => {
                    visited[up_nid as usize] = true;
                    downstream[up_nid as usize] = Some((curr_nid, idx as u8));
                    found_dac = Some(up_nid);
                    break;
                }
                WidgetType::AudioMixer | WidgetType::AudioSelector if tail < queue.len() && depth + 1 < MAX_PATH_LEN => {
                    visited[up_nid as usize] = true;
                    downstream[up_nid as usize] = Some((curr_nid, idx as u8));
                    queue[tail] = (up_nid, depth + 1);
                    tail += 1;
                }
                _ => {}
            }
        }
    }

    let dac = found_dac?;
    let mut steps = alloc::vec![PathStep { nid: dac, conn_index: 0 }];
    let mut cur = dac;
    while cur != pin_nid {
        let (next, conn_idx) = downstream[cur as usize]?;
        steps.push(PathStep { nid: next, conn_index: conn_idx });
        cur = next;
        if steps.len() > MAX_PATH_LEN + 1 {
            return None;
        }
    }
    Some(steps)
}

/// Cycle-safe BFS from `adc_nid` upstream to the highest-scoring input `PinComplex`.
fn find_input_pin_path(codec: &CodecGraph, adc_nid: u8) -> Option<(InputKind, u32, Vec<PathStep>)> {
    let (mut visited, mut parent, mut queue) = ([false; 256], [None; 256], [(0u8, 0usize); 256]);
    let (mut head, mut tail, mut best_pin) = (0usize, 1usize, None);
    visited[adc_nid as usize] = true;
    queue[0] = (adc_nid, 0);

    while head < tail {
        let (curr_nid, depth) = queue[head];
        head += 1;
        if depth >= MAX_PATH_LEN {
            continue;
        }
        let Some(curr) = codec.widget(curr_nid) else { continue };
        for (idx, &up_nid) in curr.connections.iter().enumerate() {
            if up_nid == 0 || idx > u8::MAX as usize || visited[up_nid as usize] {
                continue;
            }
            let Some(up) = codec.widget(up_nid) else { continue };
            match up.widget_type() {
                WidgetType::PinComplex => {
                    visited[up_nid as usize] = true;
                    parent[up_nid as usize] = Some((curr_nid, idx as u8));
                    if let Some((kind, score)) = score_input_pin(up)
                        && best_pin.is_none_or(|(_, _, bs)| score > bs)
                    {
                        best_pin = Some((up_nid, kind, score));
                    }
                }
                WidgetType::AudioMixer | WidgetType::AudioSelector if tail < queue.len() && depth + 1 < MAX_PATH_LEN => {
                    visited[up_nid as usize] = true;
                    parent[up_nid as usize] = Some((curr_nid, idx as u8));
                    queue[tail] = (up_nid, depth + 1);
                    tail += 1;
                }
                _ => {}
            }
        }
    }

    let (pin_nid, kind, score) = best_pin?;
    let mut rev = alloc::vec![PathStep { nid: pin_nid, conn_index: 0 }];
    let mut cur = pin_nid;
    while cur != adc_nid {
        let (down, conn_idx) = parent[cur as usize]?;
        rev.push(PathStep { nid: down, conn_index: conn_idx });
        cur = down;
        if rev.len() > MAX_PATH_LEN + 1 {
            return None;
        }
    }
    rev.reverse();
    Some((kind, score, rev))
}

pub fn find_best_route(codec: &CodecGraph) -> Option<OutputRoute> {
    if codec.afg_nid == 0 {
        return None;
    }
    let mut best: Option<OutputRoute> = None;
    for w in &codec.widgets {
        let Some((kind, score)) = score_output_pin(w) else { continue };
        if best.as_ref().is_some_and(|b| b.score >= score) {
            continue;
        }
        if let Some(steps) = find_dac_path(codec, w.nid) {
            best = Some(OutputRoute {
                cad: codec.cad,
                vendor_id: codec.vendor_id,
                device_id: codec.device_id,
                afg_nid: codec.afg_nid,
                kind,
                score,
                steps,
            });
        }
    }
    best
}

pub fn select_best_codec_route(codecs: &[CodecGraph]) -> Option<(usize, OutputRoute)> {
    let mut best: Option<(usize, OutputRoute)> = None;
    for (idx, codec) in codecs.iter().enumerate() {
        if let Some(route) = find_best_route(codec)
            && best.as_ref().is_none_or(|(_, b)| route.score > b.score)
        {
            best = Some((idx, route));
        }
    }
    best
}

pub fn find_best_input_route(codec: &CodecGraph) -> Option<InputRoute> {
    if codec.afg_nid == 0 {
        return None;
    }
    let mut best: Option<InputRoute> = None;
    for w in &codec.widgets {
        if w.widget_type() != WidgetType::AudioInput {
            continue;
        }
        if let Some((kind, score, steps)) = find_input_pin_path(codec, w.nid)
            && best.as_ref().is_none_or(|b| score > b.score)
        {
            best = Some(InputRoute {
                cad: codec.cad,
                vendor_id: codec.vendor_id,
                device_id: codec.device_id,
                afg_nid: codec.afg_nid,
                kind,
                score,
                steps,
            });
        }
    }
    best
}

pub fn select_best_input_route(codecs: &[CodecGraph]) -> Option<(usize, InputRoute)> {
    let mut best: Option<(usize, InputRoute)> = None;
    for (idx, codec) in codecs.iter().enumerate() {
        if let Some(route) = find_best_input_route(codec)
            && best.as_ref().is_none_or(|(_, b)| route.score > b.score)
        {
            best = Some((idx, route));
        }
    }
    best
}

/// Negotiate common 16/24-bit `StreamGeometry` across all reachable output/capture
/// converters (including hotpluggable pins on the same or alternate codecs).
pub fn select_bus_geometry(
    codecs: &[CodecGraph],
    out_route: &(usize, OutputRoute),
    in_route: Option<&(usize, InputRoute)>,
) -> StreamGeometry {
    let conv_caps = |idx: usize, nid: u8| {
        let c = &codecs[idx];
        c.widget(nid).map_or(c.afg_pcm_caps, |w| w.effective_pcm_caps(c.afg_pcm_caps))
    };
    let mut common = conv_caps(out_route.0, out_route.1.dac_nid());
    if let Some((in_idx, ir)) = in_route {
        common &= conv_caps(*in_idx, ir.adc_nid());
    }
    for (idx, codec) in codecs.iter().enumerate() {
        if codec.afg_nid == 0 {
            continue;
        }
        for w in &codec.widgets {
            if score_output_pin(w).is_some()
                && let Some(steps) = find_dac_path(codec, w.nid)
            {
                common &= conv_caps(idx, steps[0].nid);
            }
            if in_route.is_some() && w.widget_type() == WidgetType::AudioInput && find_input_pin_path(codec, w.nid).is_some() {
                common &= conv_caps(idx, w.nid);
            }
        }
    }
    select_stream_geometry(common)
}

pub fn collect_jack_pins(codecs: &[CodecGraph]) -> Vec<JackPin> {
    let mut pins = Vec::new();
    for codec in codecs {
        let mut next_tag = 1u8;
        for w in &codec.widgets {
            if next_tag > 63 {
                break;
            }
            if w.widget_type() != WidgetType::PinComplex || w.pin_caps & PIN_CAP_PRESENCE == 0 {
                continue;
            }
            let (is_out, is_in) = (score_output_pin(w).is_some(), score_input_pin(w).is_some());
            if is_out || is_in {
                pins.push(JackPin { cad: codec.cad, nid: w.nid, tag: next_tag, is_input: !is_out && is_in });
                next_tag += 1;
            }
        }
    }
    pins
}

pub fn build_unsol_enable_verbs(pins: &[JackPin]) -> Vec<(u8, u32)> {
    pins.iter().map(|p| (p.cad, verb(p.cad, p.nid, VERB_SET_UNSOL_ENABLE, UNSOL_ENABLE | (p.tag & 0x3F) as u16))).collect()
}

pub fn apply_pin_sense_update(codecs: &mut [CodecGraph], cad: u8, nid: u8, pin_sense: u32) -> bool {
    for codec in codecs {
        if codec.cad == cad
            && let Some(w) = codec.widget_mut(nid)
        {
            let changed = (w.pin_sense & PIN_SENSE_PRESENCE) != (pin_sense & PIN_SENSE_PRESENCE);
            w.pin_sense = pin_sense;
            return changed;
        }
    }
    false
}

fn push_power_d0(verbs: &mut Vec<u32>, cad: u8, afg_nid: u8, steps: &[PathStep], codec: &CodecGraph) {
    verbs.push(verb(cad, afg_nid, VERB_SET_POWER_STATE, POWER_D0));
    for step in steps {
        if let Some(w) = codec.widget(step.nid)
            && w.caps & AWC_POWER_CNTRL != 0
        {
            verbs.push(verb(cad, step.nid, VERB_SET_POWER_STATE, POWER_D0));
        }
    }
}

fn push_amp_unmute(verbs: &mut Vec<u32>, cad: u8, nid: u8, out: bool, inp: bool, idx: u8, caps: u32) {
    verbs.push(verb(cad, nid, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(out, inp, idx, false, amp_unity_gain(caps))));
}

fn push_mute_unused_mixer_inputs(verbs: &mut Vec<u32>, cad: u8, w: &WidgetInfo, active_idx: u8) {
    if w.widget_type() == WidgetType::AudioMixer && w.caps & AWC_IN_AMP != 0 && w.connections.len() > 1 {
        for other_idx in 0..w.connections.len().min(16) {
            if other_idx as u8 != active_idx {
                verbs.push(verb(cad, w.nid, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(false, true, other_idx as u8, true, 0)));
            }
        }
    }
}

pub fn build_route_verbs(route: &OutputRoute, codec: &CodecGraph, stream_tag: u8, format: u16) -> Vec<u32> {
    let mut verbs = Vec::new();
    let cad = route.cad;
    push_power_d0(&mut verbs, cad, route.afg_nid, &route.steps, codec);

    for (pos, step) in route.steps.iter().enumerate() {
        let Some(w) = codec.widget(step.nid) else { continue };
        if pos == 0 {
            // Program converter format BEFORE attaching stream tag so live cross-codec
            // switches never transiently latch an active HDA stream with a stale format.
            verbs.push(verb(cad, w.nid, VERB_SET_STREAM_FORMAT, format));
            verbs.push(verb(cad, w.nid, VERB_SET_CONVERTER_STREAM, ((stream_tag & 0x0F) as u16) << 4));
            if w.caps & AWC_DIGITAL != 0 {
                verbs.push(verb(cad, w.nid, VERB_SET_DIGI_CONV_1, DIGI_CONV_EN));
            }
            if w.caps & AWC_OUT_AMP != 0 {
                push_amp_unmute(&mut verbs, cad, w.nid, true, false, 0, w.effective_out_amp_caps(codec.afg_out_amp_caps));
            }
            continue;
        }
        if matches!(w.widget_type(), WidgetType::AudioSelector | WidgetType::PinComplex) && w.connections.len() > 1 {
            verbs.push(verb(cad, w.nid, VERB_SET_CONN_SELECT, step.conn_index as u16));
        }
        // On a PinComplex, AWC_IN_AMP is the capture (mic/line-in) amp, not playback.
        if w.widget_type() != WidgetType::PinComplex && w.caps & AWC_IN_AMP != 0 && step.conn_index < 16 {
            push_amp_unmute(&mut verbs, cad, w.nid, false, true, step.conn_index, w.effective_in_amp_caps(codec.afg_in_amp_caps));
            push_mute_unused_mixer_inputs(&mut verbs, cad, w, step.conn_index);
        }
        if w.caps & AWC_OUT_AMP != 0 {
            push_amp_unmute(&mut verbs, cad, w.nid, true, false, 0, w.effective_out_amp_caps(codec.afg_out_amp_caps));
        }
        if pos + 1 == route.steps.len() {
            let pin_ctl = PIN_CTL_OUT_EN | if w.pin_caps & PIN_CAP_HP_DRIVE != 0 { PIN_CTL_HP_EN } else { 0 };
            verbs.push(verb(cad, w.nid, VERB_SET_PIN_CONTROL, pin_ctl));
            if w.pin_caps & PIN_CAP_EAPD != 0 {
                verbs.push(verb(cad, w.nid, VERB_SET_EAPD_BTL, EAPD_ENABLE));
            }
        }
    }
    verbs
}

pub fn build_deactivate_route_verbs(route: &OutputRoute, codec: &CodecGraph) -> Vec<u32> {
    let mut verbs = Vec::new();
    if let Some(pin) = codec.widget(route.pin_nid()) {
        if pin.caps & AWC_OUT_AMP != 0 {
            verbs.push(verb(route.cad, pin.nid, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(true, false, 0, true, 0)));
        }
        if pin.pin_caps & PIN_CAP_EAPD != 0 {
            verbs.push(verb(route.cad, pin.nid, VERB_SET_EAPD_BTL, 0));
        }
        verbs.push(verb(route.cad, pin.nid, VERB_SET_PIN_CONTROL, 0));
    }
    if let Some(dac) = codec.widget(route.dac_nid())
        && dac.caps & AWC_DIGITAL != 0
    {
        verbs.push(verb(route.cad, dac.nid, VERB_SET_DIGI_CONV_1, 0));
    }
    verbs.push(verb(route.cad, route.dac_nid(), VERB_SET_CONVERTER_STREAM, 0));
    verbs
}

pub fn build_input_route_verbs(route: &InputRoute, codec: &CodecGraph, stream_tag: u8, format: u16) -> Vec<u32> {
    let mut verbs = Vec::new();
    let cad = route.cad;
    push_power_d0(&mut verbs, cad, route.afg_nid, &route.steps, codec);

    for (pos, step) in route.steps.iter().enumerate() {
        let Some(w) = codec.widget(step.nid) else { continue };
        if pos == 0 {
            verbs.push(verb(cad, w.nid, VERB_SET_STREAM_FORMAT, format));
            verbs.push(verb(cad, w.nid, VERB_SET_CONVERTER_STREAM, ((stream_tag & 0x0F) as u16) << 4));
            if w.caps & AWC_DIGITAL != 0 {
                verbs.push(verb(cad, w.nid, VERB_SET_DIGI_CONV_1, DIGI_CONV_EN));
            }
            if w.connections.len() > 1 {
                verbs.push(verb(cad, w.nid, VERB_SET_CONN_SELECT, step.conn_index as u16));
            }
            if w.caps & AWC_IN_AMP != 0 && step.conn_index < 16 {
                push_amp_unmute(&mut verbs, cad, w.nid, false, true, step.conn_index, w.effective_in_amp_caps(codec.afg_in_amp_caps));
            }
        } else if pos + 1 == route.steps.len() {
            if w.caps & AWC_IN_AMP != 0 {
                push_amp_unmute(&mut verbs, cad, w.nid, false, true, 0, w.effective_in_amp_caps(codec.afg_in_amp_caps));
            }
            let vref = if route.kind != InputKind::MicIn {
                0
            } else if w.pin_caps & PIN_CAP_VREF_80 != 0 {
                PIN_CTL_VREF_80
            } else if w.pin_caps & PIN_CAP_VREF_50 != 0 {
                PIN_CTL_VREF_50
            } else {
                0
            };
            verbs.push(verb(cad, w.nid, VERB_SET_PIN_CONTROL, PIN_CTL_IN_EN | vref));
        } else {
            if w.widget_type() == WidgetType::AudioSelector && w.connections.len() > 1 {
                verbs.push(verb(cad, w.nid, VERB_SET_CONN_SELECT, step.conn_index as u16));
            }
            if w.caps & AWC_IN_AMP != 0 && step.conn_index < 16 {
                push_amp_unmute(&mut verbs, cad, w.nid, false, true, step.conn_index, w.effective_in_amp_caps(codec.afg_in_amp_caps));
                push_mute_unused_mixer_inputs(&mut verbs, cad, w, step.conn_index);
            }
            if w.caps & AWC_OUT_AMP != 0 {
                push_amp_unmute(&mut verbs, cad, w.nid, true, false, 0, w.effective_out_amp_caps(codec.afg_out_amp_caps));
            }
        }
    }
    verbs
}

pub fn build_deactivate_input_verbs(route: &InputRoute) -> Vec<u32> {
    alloc::vec![verb(route.cad, route.pin_nid(), VERB_SET_PIN_CONTROL, 0), verb(route.cad, route.adc_nid(), VERB_SET_CONVERTER_STREAM, 0)]
}

pub const fn codec_display_name(vendor_id: u16, device_id: u16, kind: RouteKind) -> &'static str {
    match (vendor_id, device_id) {
        (0x10EC, 0x0256) => "Intel HDA Realtek ALC256",
        (0x10EC, _) => "Intel HDA Realtek",
        (0x8086, _) => "Intel HDA Display Audio",
        (0x1AF4, _) => "Intel HDA QEMU",
        _ => match kind {
            RouteKind::Headphone => "Intel HDA Headphone",
            RouteKind::LineOut => "Intel HDA Line-Out",
            RouteKind::Speaker => "Intel HDA Speaker",
            RouteKind::Digital => "Intel HDA Digital",
            RouteKind::Other => "Intel HDA",
        },
    }
}

// ---------------------------------------------------------------------------
// BDL Layout & Period DMA Playback / Capture State Machines
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BdlEntry {
    pub addr: u64,
    pub length: u32,
    pub ioc: u32,
}

pub const fn build_bdl_with_period(dma_base: u64, period_bytes: usize) -> Option<[BdlEntry; NUM_PERIODS]> {
    if dma_base == 0 || (dma_base & 0x7F) != 0 || period_bytes == 0 || period_bytes > MAX_PERIOD_BYTES {
        return None;
    }
    let period_u64 = period_bytes as u64;
    let Some(total) = period_u64.checked_mul(NUM_PERIODS as u64) else { return None };
    if dma_base.checked_add(total).is_none() {
        return None;
    }
    let len = period_bytes as u32;
    Some([
        BdlEntry { addr: dma_base, length: len, ioc: 1 },
        BdlEntry { addr: dma_base + period_u64, length: len, ioc: 1 },
        BdlEntry { addr: dma_base + period_u64 * 2, length: len, ioc: 1 },
        BdlEntry { addr: dma_base + period_u64 * 3, length: len, ioc: 1 },
    ])
}

pub const fn build_bdl(dma_base: u64) -> Option<[BdlEntry; NUM_PERIODS]> {
    build_bdl_with_period(dma_base, PERIOD_BYTES)
}

#[derive(Clone, Debug)]
struct RingCore {
    geom: StreamGeometry,
    capacity_frames: u32,
    cursor: u32,
    next_period: usize,
    last_hw_period: usize,
    frames_transferred: u64,
    xruns: u64,
    running: bool,
    advanced: bool,
}

impl RingCore {
    const fn new(capacity_frames: u32, geom: StreamGeometry) -> Self {
        Self {
            geom,
            capacity_frames,
            cursor: 0,
            next_period: 0,
            last_hw_period: 0,
            frames_transferred: 0,
            xruns: 0,
            running: false,
            advanced: false,
        }
    }

    fn step_periods(&mut self, dma_pos: u32) -> usize {
        // An IRQ alone does not prove that DMA released a period.
        if dma_pos >= self.geom.cyclic_bytes {
            return 0;
        }
        let hw_period = dma_pos as usize / self.geom.period_bytes;
        let count = (hw_period + NUM_PERIODS - self.last_hw_period) % NUM_PERIODS;
        self.last_hw_period = hw_period;
        self.advanced |= count != 0;
        count
    }

    fn take_period(&mut self) -> usize {
        let p = self.next_period;
        self.next_period = (self.next_period + 1) % NUM_PERIODS;
        p
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefillResult {
    pub periods_filled: usize,
    pub read_pos: u32,
    pub frames_copied: u32,
    pub underruns_added: u64,
}

#[derive(Clone, Debug)]
pub struct PlaybackState(RingCore);

impl PlaybackState {
    pub const fn new(capacity_frames: u32) -> Self {
        Self::with_geometry(capacity_frames, StreamGeometry::s16le())
    }
    pub const fn with_geometry(capacity_frames: u32, geom: StreamGeometry) -> Self {
        Self(RingCore::new(capacity_frames, geom))
    }
    pub const fn capacity_frames(&self) -> u32 {
        self.0.capacity_frames
    }
    pub const fn read_pos(&self) -> u32 {
        self.0.cursor
    }
    pub const fn frames_transferred(&self) -> u64 {
        self.0.frames_transferred
    }
    pub const fn underruns(&self) -> u64 {
        self.0.xruns
    }
    pub const fn running(&self) -> bool {
        self.0.running
    }
    pub const fn has_advanced(&self) -> bool {
        self.0.advanced
    }
    pub fn mark_stopped(&mut self) {
        self.0.running = false;
    }

    fn fill_one_period(
        &mut self,
        period_idx: usize,
        write_pos: u32,
        read_ring: &mut impl FnMut(usize, &mut [u8]),
        write_dma: &mut impl FnMut(usize, &[u8]),
    ) -> (u32, bool) {
        let pb = self.0.geom.period_bytes;
        let mut scratch = [0u8; MAX_PERIOD_BYTES];
        let buf = &mut scratch[..pb];
        let to_copy = available_frames(write_pos, self.0.cursor, self.0.capacity_frames).min(PERIOD_FRAMES);
        let mut copied = 0u32;

        if to_copy > 0
            && let Some((o1, l1, o2, l2)) = frame_spans(self.0.cursor, to_copy, self.0.capacity_frames, self.0.geom.frame_bytes)
            && l1 + l2 <= pb
        {
            if l1 > 0 {
                read_ring(o1, &mut buf[..l1]);
            }
            if l2 > 0 {
                read_ring(o2, &mut buf[l1..l1 + l2]);
            }
            self.0.cursor = self.0.cursor.wrapping_add(to_copy);
            self.0.frames_transferred += to_copy as u64;
            copied = to_copy;
        }
        let underrun = copied < PERIOD_FRAMES;
        if underrun {
            self.0.xruns += 1;
        }
        write_dma(period_idx * pb, buf);
        (copied, underrun)
    }

    pub fn start_prefill(
        &mut self,
        write_pos: u32,
        mut read_ring: impl FnMut(usize, &mut [u8]),
        mut write_dma: impl FnMut(usize, &[u8]),
    ) -> u32 {
        // DMA may traverse the entire BDL before the next service call.
        // Every descriptor must be ready before RUN is asserted.
        for p in 0..NUM_PERIODS {
            let _ = self.fill_one_period(p, write_pos, &mut read_ring, &mut write_dma);
        }
        self.0.last_hw_period = 0;
        self.0.next_period = 0;
        self.0.running = true;
        self.0.advanced = false;
        self.0.cursor
    }

    pub fn on_period_irq(
        &mut self,
        dma_pos: u32,
        write_pos: u32,
        mut read_ring: impl FnMut(usize, &mut [u8]),
        mut write_dma: impl FnMut(usize, &[u8]),
    ) -> RefillResult {
        if !self.0.running {
            return RefillResult { periods_filled: 0, read_pos: self.0.cursor, frames_copied: 0, underruns_added: 0 };
        }
        let n = self.0.step_periods(dma_pos);
        let (mut copied_total, mut ur_total) = (0u32, 0u64);
        for _ in 0..n {
            let p = self.0.take_period();
            let (c, ur) = self.fill_one_period(p, write_pos, &mut read_ring, &mut write_dma);
            copied_total += c;
            ur_total += u64::from(ur);
        }
        RefillResult { periods_filled: n, read_pos: self.0.cursor, frames_copied: copied_total, underruns_added: ur_total }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrainResult {
    pub periods_drained: usize,
    pub write_pos: u32,
    pub frames_written: u32,
    pub overruns_added: u64,
}

#[derive(Clone, Debug)]
pub struct CaptureState(RingCore);

impl CaptureState {
    pub const fn new(capacity_frames: u32, geom: StreamGeometry) -> Self {
        Self(RingCore::new(capacity_frames, geom))
    }
    pub const fn write_pos(&self) -> u32 {
        self.0.cursor
    }
    pub const fn frames_transferred(&self) -> u64 {
        self.0.frames_transferred
    }
    pub const fn overruns(&self) -> u64 {
        self.0.xruns
    }
    pub const fn running(&self) -> bool {
        self.0.running
    }
    pub const fn has_advanced(&self) -> bool {
        self.0.advanced
    }
    pub fn mark_stopped(&mut self) {
        self.0.running = false;
    }

    pub fn start(&mut self) {
        self.0.last_hw_period = 0;
        self.0.next_period = 0;
        self.0.running = true;
        self.0.advanced = false;
    }

    fn drain_one_period(
        &mut self,
        period_idx: usize,
        read_pos: u32,
        read_dma: &mut impl FnMut(usize, &mut [u8]),
        write_ring: &mut impl FnMut(usize, &[u8]),
    ) -> (u32, bool) {
        let pb = self.0.geom.period_bytes;
        let mut scratch = [0u8; MAX_PERIOD_BYTES];
        let buf = &mut scratch[..pb];
        read_dma(period_idx * pb, buf);

        let to_write = PERIOD_FRAMES.min(free_frames(self.0.cursor, read_pos, self.0.capacity_frames));
        let mut written = 0u32;
        if to_write > 0
            && let Some((o1, l1, o2, l2)) = frame_spans(self.0.cursor, to_write, self.0.capacity_frames, self.0.geom.frame_bytes)
            && l1 + l2 <= pb
        {
            if l1 > 0 {
                write_ring(o1, &buf[..l1]);
            }
            if l2 > 0 {
                write_ring(o2, &buf[l1..l1 + l2]);
            }
            self.0.cursor = self.0.cursor.wrapping_add(to_write);
            self.0.frames_transferred += to_write as u64;
            written = to_write;
        }
        let overrun = written < PERIOD_FRAMES;
        if overrun {
            self.0.xruns += 1;
        }
        (written, overrun)
    }

    pub fn on_period_irq(
        &mut self,
        dma_pos: u32,
        read_pos: u32,
        mut read_dma: impl FnMut(usize, &mut [u8]),
        mut write_ring: impl FnMut(usize, &[u8]),
    ) -> DrainResult {
        if !self.0.running {
            return DrainResult { periods_drained: 0, write_pos: self.0.cursor, frames_written: 0, overruns_added: 0 };
        }
        let n = self.0.step_periods(dma_pos);
        let (mut written_total, mut ov_total) = (0u32, 0u64);
        for _ in 0..n {
            let p = self.0.take_period();
            let (w, ov) = self.drain_one_period(p, read_pos, &mut read_dma, &mut write_ring);
            written_total += w;
            ov_total += u64::from(ov);
        }
        DrainResult { periods_drained: n, write_pos: self.0.cursor, frames_written: written_total, overruns_added: ov_total }
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Host Unit & DST Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use silica_audio::{HEADER_BYTES, MIN_RING_BYTES, ring_capacity_frames};

    fn rd(buf: &[u8]) -> impl FnMut(usize, &mut [u8]) + '_ {
        move |o, d| d.copy_from_slice(&buf[o..o + d.len()])
    }
    fn wr(buf: &mut [u8]) -> impl FnMut(usize, &[u8]) + '_ {
        move |o, s| buf[o..o + s.len()].copy_from_slice(s)
    }
    const fn awc_out(flags: u32) -> u32 {
        flags
    }
    fn widget(nid: u8, caps: u32, connections: Vec<u8>) -> WidgetInfo {
        WidgetInfo { nid, caps, pin_caps: 0, config_default: 0, pin_sense: 0, out_amp_caps: 0, in_amp_caps: 0, pcm_caps: 0, connections }
    }
    fn pin(nid: u8, caps: u32, pin_caps: u32, config_default: u32, pin_sense: u32, connections: Vec<u8>) -> WidgetInfo {
        WidgetInfo { nid, caps, pin_caps, config_default, pin_sense, out_amp_caps: 0, in_amp_caps: 0, pcm_caps: 0, connections }
    }

    fn alc256_codec(cad: u8, hp_plugged: bool) -> CodecGraph {
        let mut hp = pin(
            0x21,
            (0x4 << 20) | AWC_OUT_AMP | AWC_AMP_OVERRIDE | AWC_CONN_LIST | AWC_POWER_CNTRL | 1,
            PIN_CAP_OUT | PIN_CAP_HP_DRIVE | PIN_CAP_EAPD | PIN_CAP_PRESENCE,
            0x0221_1020,
            if hp_plugged { PIN_SENSE_PRESENCE } else { 0 },
            vec![0x0C, 0x0D],
        );
        hp.out_amp_caps = 0x8000_0000;
        CodecGraph {
            cad,
            vendor_id: 0x10EC,
            device_id: 0x0256,
            afg_nid: 0x01,
            afg_out_amp_caps: 0x8002_5757,
            afg_in_amp_caps: 0x8000_0000,
            afg_pcm_caps: PCM_CAP_B16 | PCM_CAP_B24 | PCM_CAP_48KHZ,
            widgets: vec![
                widget(0x02, awc_out(AWC_OUT_AMP | AWC_POWER_CNTRL | 1), vec![]),
                widget(0x03, awc_out(AWC_OUT_AMP | AWC_POWER_CNTRL | 1), vec![]),
                widget(0x08, (0x1 << 20) | AWC_IN_AMP | AWC_CONN_LIST | AWC_POWER_CNTRL | 1, vec![0x23]),
                widget(0x0C, (0x2 << 20) | AWC_IN_AMP | AWC_CONN_LIST | 1, vec![0x02, 0x0B]),
                widget(0x0D, (0x2 << 20) | AWC_IN_AMP | AWC_CONN_LIST | 1, vec![0x03, 0x0B]),
                widget(0x23, (0x3 << 20) | AWC_IN_AMP | AWC_CONN_LIST | 1, vec![0x12, 0x19]),
                pin(
                    0x14,
                    (0x4 << 20) | AWC_OUT_AMP | AWC_CONN_LIST | AWC_POWER_CNTRL | 1,
                    PIN_CAP_OUT | PIN_CAP_EAPD,
                    0x4111_11F0,
                    0,
                    vec![0x0C, 0x0D],
                ),
                pin(
                    0x19,
                    (0x4 << 20) | AWC_IN_AMP | 1,
                    PIN_CAP_IN | PIN_CAP_VREF_80 | PIN_CAP_PRESENCE,
                    0x02A1_1030,
                    PIN_SENSE_PRESENCE,
                    vec![],
                ),
                hp,
            ],
        }
    }

    fn intel_hdmi_codec(cad: u8) -> CodecGraph {
        let mut p = pin(
            0x04,
            (0x4 << 20) | AWC_DIGITAL | AWC_CONN_LIST | AWC_OUT_AMP | AWC_POWER_CNTRL | 1,
            PIN_CAP_OUT | PIN_CAP_PRESENCE,
            0x1856_0010,
            PIN_SENSE_PRESENCE,
            vec![0x02],
        );
        p.out_amp_caps = 0x8000_0000;
        CodecGraph {
            cad,
            vendor_id: 0x8086,
            device_id: 0x2812,
            afg_nid: 0x01,
            afg_out_amp_caps: 0,
            afg_in_amp_caps: 0,
            afg_pcm_caps: PCM_CAP_B16 | PCM_CAP_B24 | PCM_CAP_48KHZ,
            widgets: vec![widget(0x02, awc_out(AWC_DIGITAL | AWC_POWER_CNTRL | 1), vec![]), p],
        }
    }

    fn qemu_duplex_codec(cad: u8) -> CodecGraph {
        CodecGraph {
            cad,
            vendor_id: 0x1AF4,
            device_id: 0x0022,
            afg_nid: 0x01,
            afg_out_amp_caps: 0x8003_4A4A,
            afg_in_amp_caps: 0x8003_4A4A,
            afg_pcm_caps: PCM_CAP_B16 | PCM_CAP_48KHZ,
            widgets: vec![
                widget(0x02, awc_out(AWC_OUT_AMP | 1), vec![]),
                pin(0x03, (0x4 << 20) | AWC_CONN_LIST | 1, PIN_CAP_OUT, 0x0101_4010, 0, vec![0x02]),
                widget(0x04, (0x1 << 20) | AWC_IN_AMP | AWC_CONN_LIST | 1, vec![0x05]),
                pin(0x05, (0x4 << 20) | 1, PIN_CAP_IN, 0x0181_3020, 0, vec![]),
            ],
        }
    }

    #[test]
    fn verb_encoding_12bit_and_4bit_and_24bit_format() {
        assert_eq!(verb(0, 0, VERB_GET_PARAMETER, PARAM_VENDOR_ID), 0x000F_0000);
        assert_eq!(verb(2, 1, VERB_GET_PARAMETER, PARAM_SUB_NODE_COUNT), 0x201F_0004);
        assert_eq!(verb(0, 0x21, VERB_SET_PIN_CONTROL, PIN_CTL_OUT_EN | PIN_CTL_HP_EN), 0x0217_07C0);
        assert_eq!(verb(0, 0x21, VERB_SET_EAPD_BTL, EAPD_ENABLE), 0x0217_0C02);
        assert_eq!(verb(0, 0x21, VERB_SET_UNSOL_ENABLE, UNSOL_ENABLE | 1), 0x0217_0881);
        assert_eq!(verb(0, 0x02, VERB_SET_STREAM_FORMAT, HDA_FMT_48KHZ_16BIT_STEREO), 0x0022_0011);
        assert_eq!(verb(0, 0x02, VERB_SET_STREAM_FORMAT, HDA_FMT_48KHZ_24BIT_STEREO), 0x0022_0031);
        assert_eq!(amp_gain_payload(true, false, 0, false, 0x57), 0xB057);
        assert_eq!(encode_stream_format(48_000, 16, 2), Some(HDA_FMT_48KHZ_16BIT_STEREO));
        assert_eq!(encode_stream_format(48_000, 24, 2), Some(HDA_FMT_48KHZ_24BIT_STEREO));
        assert_eq!(encode_stream_format(44_100, 16, 2), Some(0x4011));
        assert_eq!(encode_stream_format(48_000, 16, 0), None);
        assert_eq!(select_stream_geometry(PCM_CAP_B16 | PCM_CAP_48KHZ), StreamGeometry::s16le());
        assert_eq!(select_stream_geometry(PCM_CAP_B16 | PCM_CAP_B24 | PCM_CAP_48KHZ), StreamGeometry::s24le());
        assert_eq!(select_stream_geometry(0), StreamGeometry::s16le());

        let c24 = vec![alc256_codec(0, true), intel_hdmi_codec(2)];
        assert_eq!(
            select_bus_geometry(&c24, &select_best_codec_route(&c24).unwrap(), select_best_input_route(&c24).as_ref()),
            StreamGeometry::s24le()
        );
        let c16 = vec![qemu_duplex_codec(0)];
        assert_eq!(
            select_bus_geometry(&c16, &select_best_codec_route(&c16).unwrap(), select_best_input_route(&c16).as_ref()),
            StreamGeometry::s16le()
        );
    }

    #[test]
    fn gcap_dead_hardware_dplbase_and_ring_size_decoders() {
        assert!(is_dead_hw32(0xFFFF_FFFF) && !is_dead_hw32(1) && is_dead_hw16(0xFFFF));
        assert_eq!(parse_gcap(0xFFFF), None);
        assert_eq!(parse_gcap(0x0401), None);
        let g = parse_gcap(0x9701).unwrap();
        assert_eq!(g, GlobalCaps { oss: 9, iss: 7, bss: 0, nsdo: 1, ok64: true });
        assert_eq!((input_stream_base(0), input_stream_index(0), dpl_entry_offset(0)), (0x80, 0, 0));
        assert_eq!((output_stream_base(g.iss, 0), output_stream_index(g.iss, 0), dpl_entry_offset(7)), (0x80 + 7 * 0x20, 7, 56));

        // Real silicon DPLBASE: non-zero latches `dpl_ever_nonzero`, then wrap-to-0 trusts DPLBASE with zero MMIO.
        let mut dpl_seen = false;
        let mut mmio_called = false;
        assert_eq!(
            resolve_dma_pos(1920, &mut dpl_seen, CYCLIC_BYTES, || {
                mmio_called = true;
                999
            }),
            Some(1920)
        );
        assert!(dpl_seen && !mmio_called);
        assert_eq!(
            resolve_dma_pos(0, &mut dpl_seen, CYCLIC_BYTES, || {
                mmio_called = true;
                CYCLIC_BYTES - 64 // simulated lagging SD_LPIB must NOT be consulted
            }),
            Some(0)
        );
        assert!(dpl_seen && !mmio_called);

        // QEMU fallback: DPLBASE always 0 -> dpl_ever_nonzero stays false -> consults SD_LPIB.
        let mut qemu_dpl_seen = false;
        assert_eq!(
            resolve_dma_pos(0, &mut qemu_dpl_seen, CYCLIC_BYTES, || {
                mmio_called = true;
                3840
            }),
            Some(3840)
        );
        assert!(!qemu_dpl_seen && mmio_called);

        // Out-of-range DPLBASE must NOT latch dpl_ever_nonzero and falls back safely.
        let mut bad_dpl_seen = false;
        assert_eq!(resolve_dma_pos(CYCLIC_BYTES + 4, &mut bad_dpl_seen, CYCLIC_BYTES, || u32::MAX), None);
        assert!(!bad_dpl_seen);
        assert_eq!(resolve_dma_pos(CYCLIC_BYTES, &mut bad_dpl_seen, CYCLIC_BYTES, || 1920), Some(1920));
        assert!(!bad_dpl_seen);

        assert_eq!(decode_ring_size(0x42), Some((0b10, 256)));
        assert_eq!(decode_ring_size(0x21), Some((0b01, 16)));
        assert_eq!(decode_ring_size(0x10), Some((0b00, 2)));
        assert_eq!(decode_ring_size(0x00), None);
        assert_eq!(decode_ring_size(0xFF), None);
    }

    #[test]
    fn sd_ctl_dword_preserves_rw1c_sd_sts_zero() {
        let start = sd_ctl_dword(STREAM_TAG, SD_CTL_RUN | SD_CTL_IOCE | SD_CTL_FEIE | SD_CTL_DEIE);
        assert_eq!(start >> 24, 0, "bits 31:24 (RW1C SD_STS) must be zero");
        assert_eq!((start >> 20) & 0x0F, STREAM_TAG as u32);
        assert_eq!(start & 0xFFFF, (SD_CTL_RUN | SD_CTL_IOCE | SD_CTL_FEIE | SD_CTL_DEIE) as u32);

        let cap = sd_ctl_dword(CAPTURE_STREAM_TAG, SD_CTL_RUN | SD_CTL_IOCE | SD_CTL_FEIE | SD_CTL_DEIE);
        assert_eq!(cap >> 24, 0);
        assert_eq!((cap >> 20) & 0x0F, CAPTURE_STREAM_TAG as u32);

        // Tag > 15 must be masked to 4 bits and never spill into bits 31:24 (SD_STS).
        let masked = sd_ctl_dword(0xFF, SD_CTL_SRST);
        assert_eq!(masked >> 24, 0);
        assert_eq!((masked >> 20) & 0x0F, 0x0F);
        assert_eq!(masked & 0xFFFF, SD_CTL_SRST as u32);
    }

    #[test]
    fn conn_list_short_long_range_and_dos_cap() {
        let mut out = Vec::new();
        parse_conn_list_word(0x0010_8E0C, false, 3, &mut out);
        assert_eq!(out, vec![0x0C, 0x0D, 0x0E, 0x10]);
        out.clear();
        parse_conn_list_word(0x8005_0002, true, 2, &mut out);
        assert_eq!(out, vec![2, 3, 4, 5]);
        out.clear();
        parse_conn_list_word(0x0000_FF01, false, 2, &mut out);
        assert_eq!((out.len(), out[MAX_WIDGET_CONNS - 1]), (MAX_WIDGET_CONNS, MAX_WIDGET_CONNS as u8));
    }

    #[test]
    fn nuc11_alc256_beats_hdmi_and_switches_dynamically_on_unsol_hotplug() {
        let mut codecs = vec![alc256_codec(0, true), intel_hdmi_codec(2)];
        let (idx, route) = select_best_codec_route(&codecs).expect("route");
        assert_eq!((idx, route.cad, route.kind, route.dac_nid(), route.pin_nid()), (0, 0, RouteKind::Headphone, 0x02, 0x21));
        assert_eq!(codec_display_name(route.vendor_id, route.device_id, route.kind), "Intel HDA Realtek ALC256");

        let verbs = build_route_verbs(&route, &codecs[idx], STREAM_TAG, HDA_FMT_48KHZ_24BIT_STEREO);
        let fmt_pos =
            verbs.iter().position(|&v| v == verb(0, 0x02, VERB_SET_STREAM_FORMAT, HDA_FMT_48KHZ_24BIT_STEREO)).expect("SET_STREAM_FORMAT");
        let strm_pos = verbs.iter().position(|&v| v == verb(0, 0x02, VERB_SET_CONVERTER_STREAM, 0x10)).expect("SET_CONVERTER_STREAM");
        assert!(fmt_pos < strm_pos, "SET_STREAM_FORMAT must precede SET_CONVERTER_STREAM during live switches");
        assert!(verbs.contains(&verb(0, 0x01, VERB_SET_POWER_STATE, POWER_D0)));
        assert!(verbs.contains(&verb(0, 0x02, VERB_SET_POWER_STATE, POWER_D0)));
        assert!(verbs.contains(&verb(0, 0x21, VERB_SET_POWER_STATE, POWER_D0)));
        assert!(verbs.contains(&verb(0, 0x02, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(true, false, 0, false, 0x57))));
        // Unused mixer input index 1 (0x0B loopback) is explicitly muted.
        assert!(verbs.contains(&verb(0, 0x0C, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(false, true, 1, true, 0))));
        assert!(verbs.contains(&verb(0, 0x21, VERB_SET_PIN_CONTROL, PIN_CTL_OUT_EN | PIN_CTL_HP_EN)));
        assert!(verbs.contains(&verb(0, 0x21, VERB_SET_EAPD_BTL, EAPD_ENABLE)));

        let jacks = collect_jack_pins(&codecs);
        let hp_jack = jacks.iter().find(|j| j.cad == 0 && j.nid == 0x21).expect("HP jack");
        let hdmi_jack = jacks.iter().find(|j| j.cad == 2 && j.nid == 0x04).expect("HDMI jack");
        assert!(build_unsol_enable_verbs(&jacks).contains(&(0, verb(0, 0x21, VERB_SET_UNSOL_ENABLE, UNSOL_ENABLE | hp_jack.tag as u16))));
        assert!(build_unsol_enable_verbs(&jacks).contains(&(2, verb(2, 0x04, VERB_SET_UNSOL_ENABLE, UNSOL_ENABLE | hdmi_jack.tag as u16))));
        assert_eq!(parse_unsol_rirb(0x1234_5678, 0), None);
        let ev = parse_unsol_rirb((hp_jack.tag as u32) << 26, RIRB_EX_UNSOL).expect("unsol");
        assert_eq!(ev, UnsolEvent { cad: 0, tag: hp_jack.tag, subtag: 0 });

        // Unplug headphones -> deactivate ALC256 (mute + EAPD=0 + PIN_CTL=0 + STREAM=0)
        // and dynamically switch to Intel HDMI Display Audio (Codec 2) with DIGEN=1.
        assert!(apply_pin_sense_update(&mut codecs, ev.cad, hp_jack.nid, 0));
        let (new_idx, new_route) = select_best_codec_route(&codecs).expect("hdmi fallback");
        assert_eq!((new_idx, new_route.cad, new_route.kind, new_route.pin_nid()), (1, 2, RouteKind::Digital, 0x04));
        let deact_hp = build_deactivate_route_verbs(&route, &codecs[0]);
        assert!(deact_hp.contains(&verb(0, 0x21, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(true, false, 0, true, 0))));
        assert!(deact_hp.contains(&verb(0, 0x21, VERB_SET_EAPD_BTL, 0)));
        assert!(deact_hp.contains(&verb(0, 0x21, VERB_SET_PIN_CONTROL, 0)));
        assert!(deact_hp.contains(&verb(0, 0x02, VERB_SET_CONVERTER_STREAM, 0)));

        let hdmi_verbs = build_route_verbs(&new_route, &codecs[new_idx], STREAM_TAG, HDA_FMT_48KHZ_24BIT_STEREO);
        let h_fmt = hdmi_verbs
            .iter()
            .position(|&v| v == verb(2, 0x02, VERB_SET_STREAM_FORMAT, HDA_FMT_48KHZ_24BIT_STEREO))
            .expect("HDMI SET_STREAM_FORMAT");
        let h_strm = hdmi_verbs.iter().position(|&v| v == verb(2, 0x02, VERB_SET_CONVERTER_STREAM, 0x10)).expect("HDMI STREAM");
        assert!(h_fmt < h_strm);
        assert!(hdmi_verbs.contains(&verb(2, 0x01, VERB_SET_POWER_STATE, POWER_D0)));
        assert!(hdmi_verbs.contains(&verb(2, 0x02, VERB_SET_DIGI_CONV_1, DIGI_CONV_EN)));
        assert!(hdmi_verbs.contains(&verb(2, 0x04, VERB_SET_PIN_CONTROL, PIN_CTL_OUT_EN)));

        // Replug headphones -> deactivate HDMI (PIN_CTL=0 + DIGI_CONV_1=0 + STREAM=0) -> back to HP.
        let deact_hdmi = build_deactivate_route_verbs(&new_route, &codecs[1]);
        assert!(deact_hdmi.contains(&verb(2, 0x04, VERB_SET_PIN_CONTROL, 0)));
        assert!(deact_hdmi.contains(&verb(2, 0x02, VERB_SET_DIGI_CONV_1, 0)));
        assert!(deact_hdmi.contains(&verb(2, 0x02, VERB_SET_CONVERTER_STREAM, 0)));

        assert!(apply_pin_sense_update(&mut codecs, 0, 0x21, PIN_SENSE_PRESENCE));
        let (back_idx, back_route) = select_best_codec_route(&codecs).expect("hp back");
        assert_eq!((back_idx, back_route.kind, back_route.pin_nid()), (0, RouteKind::Headphone, 0x21));
    }

    #[test]
    fn capture_graph_discovery_alc256_and_qemu_duplex() {
        let codecs = vec![alc256_codec(0, true), intel_hdmi_codec(2)];
        let (idx, in_route) = select_best_input_route(&codecs).expect("alc256 capture");
        assert_eq!((idx, in_route.cad, in_route.kind, in_route.adc_nid(), in_route.pin_nid()), (0, 0, InputKind::MicIn, 0x08, 0x19));
        assert_eq!(
            in_route.steps,
            vec![PathStep { nid: 0x08, conn_index: 0 }, PathStep { nid: 0x23, conn_index: 1 }, PathStep { nid: 0x19, conn_index: 0 }]
        );
        let verbs = build_input_route_verbs(&in_route, &codecs[idx], CAPTURE_STREAM_TAG, HDA_FMT_48KHZ_24BIT_STEREO);
        assert!(verbs.contains(&verb(0, 0x08, VERB_SET_CONVERTER_STREAM, 0x20)));
        assert!(verbs.contains(&verb(0, 0x08, VERB_SET_STREAM_FORMAT, HDA_FMT_48KHZ_24BIT_STEREO)));
        assert!(verbs.contains(&verb(0, 0x23, VERB_SET_CONN_SELECT, 1)));
        assert!(verbs.contains(&verb(0, 0x19, VERB_SET_PIN_CONTROL, PIN_CTL_IN_EN | PIN_CTL_VREF_80)));

        let qemu = vec![qemu_duplex_codec(0)];
        let (_, q_in) = select_best_input_route(&qemu).expect("qemu capture");
        assert_eq!((q_in.kind, q_in.adc_nid(), q_in.pin_nid()), (InputKind::LineIn, 0x04, 0x05));
        let qv = build_input_route_verbs(&q_in, &qemu[0], CAPTURE_STREAM_TAG, HDA_FMT_48KHZ_16BIT_STEREO);
        assert!(qv.contains(&verb(0, 0x04, VERB_SET_CONVERTER_STREAM, 0x20)));
        assert!(qv.contains(&verb(0, 0x05, VERB_SET_PIN_CONTROL, PIN_CTL_IN_EN)));
        assert_eq!(select_best_input_route(&[intel_hdmi_codec(2)]), None);
    }

    #[test]
    fn hdmi_only_fallback_and_qemu_duplex_routes() {
        let hdmi = vec![intel_hdmi_codec(2)];
        let (_, route) = select_best_codec_route(&hdmi).expect("hdmi route");
        assert_eq!((route.kind, route.dac_nid(), route.pin_nid()), (RouteKind::Digital, 0x02, 0x04));
        let verbs = build_route_verbs(&route, &hdmi[0], STREAM_TAG, HDA_FMT_48KHZ_16BIT_STEREO);
        assert!(verbs.contains(&verb(2, 0x02, VERB_SET_DIGI_CONV_1, DIGI_CONV_EN)));
        assert!(verbs.contains(&verb(2, 0x04, VERB_SET_PIN_CONTROL, PIN_CTL_OUT_EN)));

        let qemu = vec![qemu_duplex_codec(0)];
        let (_, qroute) = select_best_codec_route(&qemu).expect("qemu route");
        assert_eq!((qroute.kind, qroute.dac_nid(), qroute.pin_nid()), (RouteKind::LineOut, 0x02, 0x03));
        assert!(collect_jack_pins(&qemu).is_empty());
    }

    #[test]
    fn cyclic_and_malformed_widget_graphs_fail_closed() {
        let cyclic = CodecGraph {
            cad: 0,
            vendor_id: 0xDEAD,
            device_id: 0xBEEF,
            afg_nid: 1,
            afg_out_amp_caps: 0,
            afg_in_amp_caps: 0,
            afg_pcm_caps: 0,
            widgets: vec![
                widget(5, (0x2 << 20) | AWC_CONN_LIST, vec![6, 5, 0x99]),
                widget(6, (0x3 << 20) | AWC_CONN_LIST, vec![5, 0]),
                widget(7, (0x1 << 20) | AWC_CONN_LIST, vec![5]),
                pin(0x10, (0x4 << 20) | AWC_CONN_LIST, PIN_CAP_OUT, 0x0101_4010, 0, vec![5]),
            ],
        };
        assert_eq!((find_best_route(&cyclic), find_best_input_route(&cyclic)), (None, None));

        let mut zero_afg = qemu_duplex_codec(0);
        zero_afg.afg_nid = 0;
        assert_eq!((find_best_route(&zero_afg), find_best_input_route(&zero_afg)), (None, None));

        let mut deep_w = vec![widget(2, 0, vec![])];
        for n in 3..=(3 + MAX_PATH_LEN as u8 + 2) {
            deep_w.push(widget(n, (0x2 << 20) | AWC_CONN_LIST, vec![n - 1]));
        }
        let pn = 3 + MAX_PATH_LEN as u8 + 3;
        deep_w.push(pin(pn, (0x4 << 20) | AWC_CONN_LIST, PIN_CAP_OUT, 0x0101_4010, 0, vec![pn - 1]));
        let deep = CodecGraph {
            cad: 0,
            vendor_id: 1,
            device_id: 1,
            afg_nid: 1,
            afg_out_amp_caps: 0,
            afg_in_amp_caps: 0,
            afg_pcm_caps: 0,
            widgets: deep_w,
        };
        assert_eq!(find_best_route(&deep), None);
    }

    #[test]
    fn bdl_layout_16bit_and_24bit_alignment_checks() {
        assert_eq!((build_bdl(0), build_bdl(0x1004), build_bdl(u64::MAX - 127)), (None, None, None));
        assert_eq!((build_bdl_with_period(0x1000, 0), build_bdl_with_period(0x1000, MAX_PERIOD_BYTES + 1)), (None, None));
        let (b16, b24) = (build_bdl(0x10_0000_0000).unwrap(), build_bdl_with_period(0x20_0000_0000, PERIOD_BYTES_24).unwrap());
        for i in 0..NUM_PERIODS {
            assert_eq!(b16[i], BdlEntry { addr: 0x10_0000_0000 + (i * PERIOD_BYTES) as u64, length: PERIOD_BYTES as u32, ioc: 1 });
            assert_eq!(b24[i], BdlEntry { addr: 0x20_0000_0000 + (i * PERIOD_BYTES_24) as u64, length: PERIOD_BYTES_24 as u32, ioc: 1 });
        }
    }

    #[test]
    fn stalled_or_invalid_positions_release_no_dma_slots() {
        let geom = StreamGeometry::s16le();
        let mut playback = PlaybackState::new(4 * PERIOD_FRAMES);
        let mut capture = CaptureState::new(4 * PERIOD_FRAMES, geom);
        capture.start();
        playback.start_prefill(0, |_, _| panic!(), |_, bytes| assert!(bytes.iter().all(|&b| b == 0)));
        assert_eq!(playback.underruns(), NUM_PERIODS as u64);
        for position in [0, PERIOD_BYTES as u32 - 1, CYCLIC_BYTES, u32::MAX] {
            let pb = playback.on_period_irq(position, PERIOD_FRAMES, |_, _| panic!(), |_, _| panic!());
            let cap = capture.on_period_irq(position, 0, |_, _| panic!(), |_, _| panic!());
            assert_eq!((pb.periods_filled, cap.periods_drained), (0, 0));
            assert!(!playback.has_advanced() && !capture.has_advanced());
        }
    }

    #[test]
    fn playback_coalesced_irqs_only_recycle_completed_descriptors() {
        for geom in [StreamGeometry::s16le(), StreamGeometry::s24le()] {
            let cap = ring_capacity_frames(1 << 15, CHANNELS, geom.format).unwrap();
            for advance in 1..NUM_PERIODS {
                let mut state = PlaybackState::with_geometry(cap, geom);
                let mut dma = vec![0; geom.cyclic_bytes as usize];
                let mut ring = vec![0; 1 << 15];
                for (i, period) in ring[HEADER_BYTES..].chunks_mut(geom.period_bytes).take(2 * NUM_PERIODS).enumerate() {
                    period.fill(i as u8 + 1);
                }
                let mut wp = PERIOD_FRAMES * NUM_PERIODS as u32;
                state.start_prefill(wp, rd(&ring), wr(&mut dma));
                for i in 0..NUM_PERIODS {
                    assert_eq!(dma[i * geom.period_bytes], i as u8 + 1, "unprimed descriptor {i}");
                }
                wp += PERIOD_FRAMES * NUM_PERIODS as u32;
                let mut written = Vec::new();
                let result = state.on_period_irq((advance * geom.period_bytes) as u32, wp, rd(&ring), |off, data| {
                    written.push(off / geom.period_bytes);
                    wr(&mut dma)(off, data);
                });
                assert_eq!(written, (0..advance).collect::<Vec<_>>());
                assert_eq!(result.underruns_added, 0);
                for i in 0..NUM_PERIODS {
                    let expected = if i < advance { i + NUM_PERIODS } else { i };
                    assert!(dma[i * geom.period_bytes..(i + 1) * geom.period_bytes].iter().all(|&v| v == expected as u8 + 1));
                }
            }
        }
    }

    #[test]
    fn ring_refill_wrap_around_fifo_lag_and_underruns() {
        let cap = ring_capacity_frames(MIN_RING_BYTES, CHANNELS, Format::PcmS16le).unwrap();
        let (mut ring, mut dma, mut state) = (vec![0u8; MIN_RING_BYTES], vec![0xAAu8; CYCLIC_BYTES as usize], PlaybackState::new(cap));
        let push = |ring: &mut [u8], wp: &mut u32, n: u32| {
            for _ in 0..n {
                let s = (*wp & 0xFFFF) as u16;
                let off = HEADER_BYTES + (*wp % cap) as usize * FRAME_BYTES;
                ring[off..off + 2].copy_from_slice(&s.to_le_bytes());
                ring[off + 2..off + 4].copy_from_slice(&(!s).to_le_bytes());
                *wp = wp.wrapping_add(1);
            }
        };

        let mut wp = 0u32;
        push(&mut ring, &mut wp, PERIOD_FRAMES * NUM_PERIODS as u32);
        assert_eq!(state.start_prefill(wp, rd(&ring), wr(&mut dma)), wp);
        assert_eq!(state.underruns(), 0);

        for step in 0..20u32 {
            push(&mut ring, &mut wp, PERIOD_FRAMES);
            let hw = ((step as usize) + 1) % NUM_PERIODS;
            let lpib = if step % 2 == 1 {
                (((hw + NUM_PERIODS - 1) % NUM_PERIODS) * PERIOD_BYTES + PERIOD_BYTES - 64) as u32
            } else {
                (hw * PERIOD_BYTES) as u32
            };
            let res = state.on_period_irq(lpib, wp, rd(&ring), wr(&mut dma));
            let completed = if step == 0 {
                1
            } else if step % 2 == 1 {
                0
            } else {
                2
            };
            assert_eq!((res.periods_filled, res.frames_copied, res.underruns_added), (completed, completed as u32 * PERIOD_FRAMES, 0));
        }
        assert_eq!(state.on_period_irq(0, wp, rd(&ring), wr(&mut dma)).frames_copied, PERIOD_FRAMES);
        assert_eq!(state.frames_transferred(), (20 + NUM_PERIODS as u64) * PERIOD_FRAMES as u64);
        assert_eq!(state.underruns(), 0);

        let filled_p = state.0.next_period;
        let ur = state.on_period_irq(PERIOD_BYTES as u32, wp, rd(&ring), wr(&mut dma));
        assert_eq!((ur.frames_copied, ur.underruns_added), (0, 1));
        assert!(dma[filled_p * PERIOD_BYTES..(filled_p + 1) * PERIOD_BYTES].iter().all(|&b| b == 0));

        let hostile = state.on_period_irq((2 * PERIOD_BYTES) as u32, state.read_pos().wrapping_add(cap + 500), rd(&ring), wr(&mut dma));
        assert_eq!((hostile.frames_copied, hostile.underruns_added), (0, 1));
        state.mark_stopped();
        assert_eq!(state.on_period_irq((3 * PERIOD_BYTES) as u32, wp, rd(&ring), wr(&mut dma)).periods_filled, 0);
    }

    #[test]
    fn capture_24bit_drain_wrap_overrun_and_hostile_read_pos() {
        let geom = StreamGeometry::s24le();
        let cap = ring_capacity_frames(MIN_RING_BYTES, CHANNELS, geom.format).unwrap();
        let (mut ring, mut dma, mut state) =
            (vec![0u8; MIN_RING_BYTES], vec![0u8; geom.cyclic_bytes as usize], CaptureState::new(cap, geom));
        state.start();
        for f in 0..PERIOD_FRAMES {
            let off = f as usize * FRAME_BYTES_24;
            dma[off..off + 4].copy_from_slice(&f.to_le_bytes());
            dma[off + 4..off + 8].copy_from_slice(&(!f).to_le_bytes());
        }
        let r0 = state.on_period_irq(geom.period_bytes as u32, 0, rd(&dma), wr(&mut ring));
        assert_eq!((r0.periods_drained, r0.frames_written, r0.overruns_added), (1, PERIOD_FRAMES, 0));
        for f in 0..PERIOD_FRAMES {
            let off = HEADER_BYTES + f as usize * FRAME_BYTES_24;
            assert_eq!(u32::from_le_bytes(ring[off..off + 4].try_into().unwrap()), f);
            assert_eq!(u32::from_le_bytes(ring[off + 4..off + 8].try_into().unwrap()), !f);
        }
        for step in 1..10u32 {
            let rp = state.write_pos();
            let hw = (((step as usize + 1) % NUM_PERIODS) * geom.period_bytes) as u32;
            let res = state.on_period_irq(hw, rp, rd(&dma), wr(&mut ring));
            assert_eq!((res.frames_written, res.overruns_added), (PERIOD_FRAMES, 0));
        }
        let ov = state.on_period_irq((3 * geom.period_bytes) as u32, state.write_pos().wrapping_sub(cap + 100), rd(&dma), wr(&mut ring));
        assert_eq!((ov.frames_written, ov.overruns_added, state.overruns()), (0, 1, 1));
    }

    #[test]
    fn selector_nonzero_index_and_amp_unity_gain_clamping() {
        // 0 dB unity gain: mute-only -> 0, ALC256 0..0x57 (-65.25..0 dB) -> 0x57,
        // boost amp (offset 0x17 < num_steps 0x3F -> +30 dB max) -> 0x17 (0 dB, never clips!),
        // mic boost (offset 0, 3 steps) -> 0 (0 dB), malformed offset > num_steps -> clamped to num_steps.
        assert_eq!(amp_unity_gain(0x8000_0000), 0);
        assert_eq!(amp_unity_gain(0x8002_5757), 0x57);
        assert_eq!(amp_unity_gain(0x8005_3F17), 0x17);
        assert_eq!(amp_unity_gain(0x0027_0300), 0);
        assert_eq!(amp_unity_gain(0x8002_207F), 0x20);

        let codec = CodecGraph {
            cad: 1,
            vendor_id: 0x10EC,
            device_id: 0x0897,
            afg_nid: 1,
            afg_out_amp_caps: 0x8002_4040,
            afg_in_amp_caps: 0x8002_2010,
            afg_pcm_caps: 0,
            widgets: vec![
                widget(4, awc_out(AWC_OUT_AMP), vec![]),
                widget(9, (0x3 << 20) | AWC_CONN_LIST | AWC_IN_AMP | AWC_OUT_AMP, vec![0x70, 0x71, 4]),
                // Bidirectional combo pin with AWC_IN_AMP: playback route must NOT touch its capture input amp.
                pin(0x1B, (0x4 << 20) | AWC_CONN_LIST | AWC_IN_AMP | AWC_OUT_AMP, PIN_CAP_OUT, 0x0101_4010, 0, vec![9]),
            ],
        };
        let route = find_best_route(&codec).expect("selector route");
        assert_eq!(route.steps[1], PathStep { nid: 9, conn_index: 2 });
        let verbs = build_route_verbs(&route, &codec, STREAM_TAG, HDA_FMT_48KHZ_16BIT_STEREO);
        assert!(verbs.contains(&verb(1, 9, VERB_SET_CONN_SELECT, 2)));
        assert!(verbs.contains(&verb(1, 9, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(false, true, 2, false, 0x10))));
        assert!(verbs.contains(&verb(1, 9, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(true, false, 0, false, 0x40))));
        assert!(!verbs.contains(&verb(1, 0x1B, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(false, true, 0, false, 0x10))));
        assert!(verbs.contains(&verb(1, 0x1B, VERB_SET_AMP_GAIN_MUTE, amp_gain_payload(true, false, 0, false, 0x40))));
    }

    #[test]
    fn bus_geometry_intersects_same_codec_hotplug_dacs() {
        let mut c = alc256_codec(0, true);
        // Make Speaker pin 0x14 physically connected (fixed internal speaker) and routed to 16-bit-only DAC 0x03.
        c.widget_mut(0x14).unwrap().config_default = 0x9017_0110;
        c.widget_mut(0x14).unwrap().connections = vec![0x0D];
        let dac3 = c.widget_mut(0x03).unwrap();
        dac3.caps |= AWC_FMT_OVERRIDE;
        dac3.pcm_caps = PCM_CAP_B16 | PCM_CAP_48KHZ;

        let codecs = vec![c];
        let out_sel = select_best_codec_route(&codecs).expect("hp");
        assert_eq!(out_sel.1.dac_nid(), 0x02);
        // Must downgrade to 16-bit because unplugging headphones switches to Speaker -> 16-bit-only DAC 0x03.
        assert_eq!(select_bus_geometry(&codecs, &out_sel, None), StreamGeometry::s16le());
    }
}
