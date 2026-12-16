//! Pure `#![no_std]` audio mixer engine for `audiod` (`silica.audio.Mixer`).
//!
//! Owns the saturating PCM mixer (`mix_s16le`), multi-format PCM codecs
//! (`S16LE`/`S24LE`/`F32LE`), channel remixer (`1..=8` channels), phase-continuous
//! cubic/low-pass resampler (`StreamResampler`), playback & capture stream/device
//! tables, delegation-scoped `CapRevoke` teardown, and the explicit idle state
//! machine that keeps hardware DMA stopped whenever all streams are empty or
//! closed (`0` idle wakeups when silent).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use silica_audio::protocol::Format;
use silica_protocols::audio::mixer::{Error, MixerStats, SampleFormat, StreamClock};

/// Maximum concurrent client streams (playback + capture combined).
pub const MAX_STREAMS: usize = 16;
/// Maximum tracked hardware audio outputs or capture inputs.
pub const MAX_OUTPUTS: usize = 8;
/// Maximum concurrent delegated mixer endpoints.
pub const MAX_DELEGATIONS: usize = 64;
/// Default hardware sample rate in Hz.
pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
/// Default interleaved channel count (stereo).
pub const DEFAULT_CHANNELS: u32 = 2;
/// Default hardware DMA period in audio frames (10 ms @ 48 kHz).
pub const DEFAULT_PERIOD_FRAMES: u32 = 480;
/// Minimum accepted client sample rate in Hz.
pub const MIN_SAMPLE_RATE: u32 = 8_000;
/// Maximum accepted client sample rate in Hz.
pub const MAX_SAMPLE_RATE: u32 = 192_000;
/// Maximum accepted client channel count (7.1 surround).
pub const MAX_CHANNELS: usize = 8;
/// Number of consecutive empty periods before stopping playback hardware DMA.
pub const IDLE_STOP_PERIODS: u32 = 2;
/// Maximum accepted byte length of a client stream label.
pub const MAX_LABEL_LEN: usize = 64;
/// Maximum accepted client-lent ring size (`2^20` = 1 MiB).
pub const MAX_RING_BITS: u8 = 20;
/// Hardware playback/capture ring size (`2^15` = 32 KiB: >= 4096 stereo S24LE frames).
pub const HW_RING_BITS: u8 = 15;
/// Badge bit indicating a `Mixer::delegate`-minted capability whose low 32 bits
/// carry the `delegation_id`.
pub const DELEGATED_BADGE_BIT: u64 = 1 << 63;

/// Extract the delegation ID from a caller badge, if delegated.
pub const fn delegation_id_of(badge: u64) -> Option<u32> {
    if badge & DELEGATED_BADGE_BIT != 0 {
        let id = (badge & 0xFFFF_FFFF) as u32;
        if id != 0 { Some(id) } else { None }
    } else {
        None
    }
}

/// Construct the kernel badge for a delegated mixer endpoint.
pub const fn delegated_badge(delegation_id: u32, scopes: u64) -> u64 {
    DELEGATED_BADGE_BIT | (delegation_id as u64) | (scopes << silica_protocols::scope::SHIFT)
}

/// One discovered hardware audio output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputSlot {
    pub id: u32,
    pub name: String,
    pub sample_rate_hz: u32,
    pub channels: u32,
    pub period_frames: u32,
    pub active: bool,
}

/// One discovered hardware audio capture input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputSlot {
    pub id: u32,
    pub name: String,
    pub sample_rate_hz: u32,
    pub channels: u32,
    pub period_frames: u32,
    pub active: bool,
}

/// One client playback or capture stream tracked by [`MixerCore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSlot {
    pub id: u32,
    pub owner_badge: u64,
    pub delegation_id: u32,
    pub is_capture: bool,
    pub label: String,
    pub sample_rate_hz: u32,
    pub channels: u32,
    pub format: SampleFormat,
    pub volume_pct: u32,
    pub muted: bool,
    pub active: bool,
    pub frames_processed: u64,
}

/// Active delegated mixer grant tracked for live O(1) `CapRevoke`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationSlot {
    pub id: u32,
    pub scopes: u64,
    pub revoked: bool,
}

/// Bytes per single interleaved client PCM frame (`channels * sample_bytes`),
/// rejecting zero or `> MAX_CHANNELS` channels and unknown formats.
pub fn client_frame_bytes(channels: u32, format: SampleFormat) -> Option<usize> {
    let ch = usize::try_from(channels).ok()?;
    if ch == 0 || ch > MAX_CHANNELS {
        return None;
    }
    let sample_bytes = match format {
        SampleFormat::S16le => 2usize,
        SampleFormat::S24le | SampleFormat::F32le => 4usize,
        SampleFormat::Unknown(_) => return None,
    };
    ch.checked_mul(sample_bytes)
}

/// Convert `SampleFormat` to `silica_audio::protocol::Format`.
pub fn sample_format_to_hw(format: SampleFormat) -> Option<Format> {
    match format {
        SampleFormat::S16le => Some(Format::PcmS16le),
        SampleFormat::S24le => Some(Format::PcmS24le),
        SampleFormat::F32le => Some(Format::PcmF32le),
        SampleFormat::Unknown(_) => None,
    }
}

/// Mix signed 16-bit PCM input streams into `dst` with integer per-stream and
/// master volume scaling (`0..=100`) and saturating clipping into
/// `[i16::MIN, i16::MAX]`.
///
/// Each element of `inputs` is `(samples, stream_vol_pct, stream_muted)`.
/// Writes silence (zeros) into `dst` if `master_muted` is set, `master_vol_pct`
/// is `0`, or no active unmuted input contributes samples.
pub fn mix_s16le(dst: &mut [i16], inputs: &[(&[i16], u32, bool)], master_vol_pct: u32, master_muted: bool) {
    if dst.is_empty() {
        return;
    }
    let master_vol = master_vol_pct.min(100);
    if master_muted || master_vol == 0 || !inputs.iter().any(|&(s, vol, muted)| !muted && vol > 0 && !s.is_empty()) {
        dst.fill(0);
        return;
    }

    const CHUNK: usize = 128;
    let mut acc = [0i32; CHUNK];
    let mut offset = 0usize;

    while offset < dst.len() {
        let n = (dst.len() - offset).min(CHUNK);
        acc[..n].fill(0);

        for &(samples, vol_pct, muted) in inputs {
            if muted || vol_pct == 0 || offset >= samples.len() {
                continue;
            }
            let vol = vol_pct.min(100) as i32;
            let avail = (samples.len() - offset).min(n);
            let src = &samples[offset..offset + avail];
            if vol == 100 {
                for (a, &s) in acc[..avail].iter_mut().zip(src.iter()) {
                    *a = a.saturating_add(i32::from(s));
                }
            } else {
                for (a, &s) in acc[..avail].iter_mut().zip(src.iter()) {
                    *a = a.saturating_add((i32::from(s) * vol) / 100);
                }
            }
        }

        if master_vol == 100 {
            for (out, &sum) in dst[offset..offset + n].iter_mut().zip(acc[..n].iter()) {
                *out = sum.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            }
        } else {
            let mv = i64::from(master_vol);
            for (out, &sum) in dst[offset..offset + n].iter_mut().zip(acc[..n].iter()) {
                let scaled = (i64::from(sum) * mv) / 100;
                *out = scaled.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
            }
        }

        offset += n;
    }
}

/// Decode little-endian signed 16-bit PCM bytes from `src` into `dst`.
/// Returns the number of `i16` samples decoded.
pub fn decode_s16le(src: &[u8], dst: &mut [i16]) -> usize {
    let (chunks, _) = src.as_chunks::<2>();
    let count = chunks.len().min(dst.len());
    for (out, &chunk) in dst[..count].iter_mut().zip(chunks[..count].iter()) {
        *out = i16::from_le_bytes(chunk);
    }
    count
}

/// Decode client PCM bytes in `format` (`S16le`, `S24le`, `F32le`) into `i16`
/// samples. Returns the number of `i16` samples written to `dst`.
pub fn decode_client_pcm(src: &[u8], format: SampleFormat, dst: &mut [i16]) -> usize {
    match format {
        SampleFormat::S16le => decode_s16le(src, dst),
        SampleFormat::S24le => {
            let (chunks, _) = src.as_chunks::<4>();
            let count = chunks.len().min(dst.len());
            for (out, &chunk) in dst[..count].iter_mut().zip(chunks[..count].iter()) {
                let s24 = i32::from_le_bytes(chunk);
                *out = (s24 >> 8).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            }
            count
        }
        SampleFormat::F32le => {
            let (chunks, _) = src.as_chunks::<4>();
            let count = chunks.len().min(dst.len());
            for (out, &chunk) in dst[..count].iter_mut().zip(chunks[..count].iter()) {
                let f = f32::from_le_bytes(chunk);
                let clamped = if f.is_nan() { 0.0 } else { f.clamp(-1.0, 1.0) };
                let scaled = (clamped * 32767.0) as i32;
                *out = scaled.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            }
            count
        }
        SampleFormat::Unknown(_) => 0,
    }
}

/// Decode hardware PCM bytes in `format` into `i16` samples (for capture rings).
pub fn decode_hw_to_s16le(src: &[u8], format: Format, dst: &mut [i16]) -> usize {
    match format {
        Format::PcmS16le => decode_client_pcm(src, SampleFormat::S16le, dst),
        Format::PcmS24le => decode_client_pcm(src, SampleFormat::S24le, dst),
        Format::PcmF32le => decode_client_pcm(src, SampleFormat::F32le, dst),
        _ => 0,
    }
}

/// Encode signed 16-bit PCM samples into a client's requested `SampleFormat`.
/// Returns the number of bytes written to `dst`.
pub fn encode_client_pcm(src: &[i16], format: SampleFormat, dst: &mut [u8]) -> usize {
    match sample_format_to_hw(format) {
        Some(hw_fmt) => encode_samples_to_hw(src, hw_fmt, dst),
        None => 0,
    }
}

/// Encode signed 16-bit mixed samples into the hardware device's native PCM
/// byte representation (`PcmS16le`, `PcmS24le` in 32-bit LE container, or
/// `PcmF32le`). Returns the number of bytes written to `dst`.
pub fn encode_samples_to_hw(src: &[i16], format: Format, dst: &mut [u8]) -> usize {
    match format {
        Format::PcmS16le => {
            let (chunks, _) = dst.as_chunks_mut::<2>();
            let count = src.len().min(chunks.len());
            for (&s, chunk) in src[..count].iter().zip(chunks[..count].iter_mut()) {
                *chunk = s.to_le_bytes();
            }
            count * 2
        }
        Format::PcmS24le => {
            let (chunks, _) = dst.as_chunks_mut::<4>();
            let count = src.len().min(chunks.len());
            for (&s, chunk) in src[..count].iter().zip(chunks[..count].iter_mut()) {
                // Sign-extended 24-bit PCM sample in a 32-bit LE container.
                let s24 = i32::from(s) << 8;
                *chunk = s24.to_le_bytes();
            }
            count * 4
        }
        Format::PcmF32le => {
            let (chunks, _) = dst.as_chunks_mut::<4>();
            let count = src.len().min(chunks.len());
            for (&s, chunk) in src[..count].iter().zip(chunks[..count].iter_mut()) {
                let f = f32::from(s) / 32768.0;
                *chunk = f.to_le_bytes();
            }
            count * 4
        }
        _ => 0,
    }
}

/// Remix interleaved `i16` PCM frames from `src_ch` (`1..=8`) to `dst_ch` (`1..=8`)
/// with normalized downmix weights so multi-channel (5.1/7.1) sources never clip.
/// Returns the number of frames written into `dst`.
pub fn remix_channels(src: &[i16], src_ch: usize, dst: &mut [i16], dst_ch: usize) -> usize {
    if src_ch == 0 || dst_ch == 0 || src_ch > MAX_CHANNELS || dst_ch > MAX_CHANNELS {
        return 0;
    }
    let frames = (src.len() / src_ch).min(dst.len() / dst_ch);
    if frames == 0 {
        return 0;
    }
    if src_ch == dst_ch {
        let samples = frames * src_ch;
        dst[..samples].copy_from_slice(&src[..samples]);
        return frames;
    }

    for f in 0..frames {
        let s = &src[f * src_ch..(f + 1) * src_ch];
        let d = &mut dst[f * dst_ch..(f + 1) * dst_ch];
        // First normalize into stereo (L, R) using standard ITU-R BS.775 coefficients.
        let (l, r) = match src_ch {
            1 => (i32::from(s[0]), i32::from(s[0])),
            2 => (i32::from(s[0]), i32::from(s[1])),
            3 => {
                // L, R, C -> normalized by (1 + 0.707) ~= 1.707 (Q10: 600, 424)
                let c = i32::from(s[2]);
                ((i32::from(s[0]) * 600 + c * 424) >> 10, (i32::from(s[1]) * 600 + c * 424) >> 10)
            }
            4 => {
                // Quad L, R, Ls, Rs -> normalized by 1.707
                ((i32::from(s[0]) * 600 + i32::from(s[2]) * 424) >> 10, (i32::from(s[1]) * 600 + i32::from(s[3]) * 424) >> 10)
            }
            6 => {
                // 5.1: L, R, C, LFE, Ls, Rs -> weights sum to ~2.414, normalized to 1024:
                // L: 424, C: 300, Ls: 300 (424 + 300 + 300 = 1024 -> guaranteed no clip!)
                let c = i32::from(s[2]);
                (
                    (i32::from(s[0]) * 424 + c * 300 + i32::from(s[4]) * 300) >> 10,
                    (i32::from(s[1]) * 424 + c * 300 + i32::from(s[5]) * 300) >> 10,
                )
            }
            8 => {
                // 7.1: L, R, C, LFE, BL, BR, SL, SR -> normalized sum = 1024:
                // L: 328, C: 232, BL: 232, SL: 232 (328 + 232*3 = 1024 -> guaranteed no clip!)
                let c = i32::from(s[2]);
                (
                    (i32::from(s[0]) * 328 + c * 232 + i32::from(s[4]) * 232 + i32::from(s[6]) * 232) >> 10,
                    (i32::from(s[1]) * 328 + c * 232 + i32::from(s[5]) * 232 + i32::from(s[7]) * 232) >> 10,
                )
            }
            _ => {
                // Generic even/odd average normalized across channels.
                let mut ls = 0i32;
                let mut rs = 0i32;
                let mut lc = 0i32;
                let mut rc = 0i32;
                for (i, &v) in s.iter().enumerate() {
                    if i % 2 == 0 {
                        ls += i32::from(v);
                        lc += 1;
                    } else {
                        rs += i32::from(v);
                        rc += 1;
                    }
                }
                (if lc > 0 { ls / lc } else { 0 }, if rc > 0 { rs / rc } else { 0 })
            }
        };
        let l = l.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let r = r.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        match dst_ch {
            1 => {
                d[0] = ((i32::from(l) + i32::from(r)) / 2) as i16;
            }
            2 => {
                d[0] = l;
                d[1] = r;
            }
            _ => {
                d.fill(0);
                d[0] = l;
                d[1] = r;
            }
        }
    }
    frames
}

/// Phase-continuous 4-tap Catmull-Rom / anti-aliased resampler for one stream.
///
/// Retains exact 32.32 fixed-point phase and 4-frame history across hardware
/// periods so arbitrary client sample rates (`8000..=192000` Hz) stream
/// seamlessly without period-boundary clicks or drift.
#[derive(Clone, Debug)]
pub struct StreamResampler {
    src_rate: u32,
    dst_rate: u32,
    channels: usize,
    /// Fractional position in `[0, 1 << 32)` between `hist[1]` and `hist[2]`.
    phase_fp: u64,
    /// Step per output frame in 32.32 fixed-point: `(src_rate << 32) / dst_rate`.
    step_fp: u64,
    /// Sliding 4-frame window `(x[n-1], x[n], x[n+1], x[n+2])`.
    hist: [[i16; MAX_CHANNELS]; 4],
    /// Anti-aliasing one-pole low-pass state when downsampling (`src_rate > dst_rate`).
    lp_state: [i32; MAX_CHANNELS],
    /// Q15 low-pass coefficient (`32768` = bypass, `< 32768` = downsample anti-alias).
    lp_alpha_q15: i32,
    seeded: bool,
}

impl StreamResampler {
    /// Construct a resampler converting `src_rate` Hz to `dst_rate` Hz across `channels`.
    pub fn new(src_rate: u32, dst_rate: u32, channels: usize) -> Self {
        let src_r = src_rate.clamp(MIN_SAMPLE_RATE, MAX_SAMPLE_RATE);
        let dst_r = dst_rate.clamp(MIN_SAMPLE_RATE, MAX_SAMPLE_RATE);
        let ch = channels.clamp(1, MAX_CHANNELS);
        let step_fp = ((u64::from(src_r)) << 32) / u64::from(dst_r);
        let lp_alpha_q15 = if src_r > dst_r {
            // Cut off near Nyquist of destination rate.
            ((u64::from(dst_r) * 28_000) / u64::from(src_r)).clamp(2048, 30_000) as i32
        } else {
            32_768
        };
        Self {
            src_rate: src_r,
            dst_rate: dst_r,
            channels: ch,
            phase_fp: 0,
            step_fp,
            hist: [[0i16; MAX_CHANNELS]; 4],
            lp_state: [0i32; MAX_CHANNELS],
            lp_alpha_q15,
            seeded: false,
        }
    }

    /// True when no resampling is needed (`src_rate == dst_rate`).
    pub const fn is_passthrough(&self) -> bool {
        self.src_rate == self.dst_rate
    }

    /// Update destination rate (e.g. when switching hardware outputs) while preserving history.
    pub fn set_dst_rate(&mut self, dst_rate: u32) {
        let dst_r = dst_rate.clamp(MIN_SAMPLE_RATE, MAX_SAMPLE_RATE);
        if self.dst_rate != dst_r {
            self.dst_rate = dst_r;
            self.step_fp = ((u64::from(self.src_rate)) << 32) / u64::from(dst_r);
            self.lp_alpha_q15 = if self.src_rate > dst_r {
                ((u64::from(dst_r) * 28_000) / u64::from(self.src_rate)).clamp(2048, 30_000) as i32
            } else {
                32_768
            };
        }
    }

    /// Estimate how many input frames are needed to produce `out_frames` output frames.
    pub fn input_frames_for(&self, out_frames: usize) -> usize {
        if out_frames == 0 {
            return 0;
        }
        if self.src_rate == self.dst_rate {
            return out_frames;
        }
        let total_fp = self.phase_fp.saturating_add(self.step_fp.saturating_mul(out_frames as u64));
        let need = (total_fp >> 32) as usize;
        // Include lookahead frames on first call so `hist` seeds cleanly.
        need.saturating_add(if self.seeded { 1 } else { 3 })
    }

    /// Estimate how many output frames `in_frames` input frames can produce.
    pub fn output_frames_for(&self, in_frames: usize) -> usize {
        if in_frames == 0 {
            return 0;
        }
        if self.src_rate == self.dst_rate {
            return in_frames;
        }
        let avail_fp = ((in_frames as u64) << 32).saturating_sub(self.phase_fp);
        (avail_fp / self.step_fp.max(1)) as usize
    }

    fn push_frame(&mut self, frame: &[i16]) {
        let ch = self.channels;
        if !self.seeded {
            for c in 0..ch {
                let s = frame[c];
                self.hist[0][c] = s;
                self.hist[1][c] = s;
                self.hist[2][c] = s;
                self.hist[3][c] = s;
                self.lp_state[c] = i32::from(s) << 15;
            }
            self.seeded = true;
            return;
        }
        self.hist[0] = self.hist[1];
        self.hist[1] = self.hist[2];
        self.hist[2] = self.hist[3];
        if self.lp_alpha_q15 >= 32_768 {
            self.hist[3][..ch].copy_from_slice(&frame[..ch]);
        } else {
            let a = self.lp_alpha_q15;
            for c in 0..ch {
                let x = i32::from(frame[c]) << 15;
                let prev = self.lp_state[c];
                let next = prev + (((i64::from(x - prev) * i64::from(a)) >> 15) as i32);
                self.lp_state[c] = next;
                self.hist[3][c] = (next >> 15).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            }
        }
    }

    /// Resample interleaved frames from `src` into `dst`.
    /// Returns `(src_frames_consumed, dst_frames_written)`.
    pub fn process(&mut self, src: &[i16], dst: &mut [i16]) -> (usize, usize) {
        let ch = self.channels;
        let in_frames = src.len() / ch;
        let out_cap = dst.len() / ch;
        if in_frames == 0 || out_cap == 0 {
            return (0, 0);
        }
        if self.src_rate == self.dst_rate {
            let n = in_frames.min(out_cap);
            let samples = n * ch;
            dst[..samples].copy_from_slice(&src[..samples]);
            return (n, n);
        }

        let mut in_idx = 0usize;
        if !self.seeded {
            self.push_frame(&src[0..ch]);
            in_idx = 1;
            if in_idx < in_frames {
                self.push_frame(&src[in_idx * ch..(in_idx + 1) * ch]);
                in_idx += 1;
            }
        }

        let mut out_idx = 0usize;
        const ONE: u64 = 1u64 << 32;

        while out_idx < out_cap {
            while self.phase_fp >= ONE {
                if in_idx >= in_frames {
                    return (in_idx, out_idx);
                }
                self.push_frame(&src[in_idx * ch..(in_idx + 1) * ch]);
                in_idx += 1;
                self.phase_fp -= ONE;
            }

            // 4-point Catmull-Rom cubic interpolation at fractional t in [0, 1) (Q15).
            let t = (self.phase_fp >> 17) as i64; // 0..32768
            let t2 = (t * t) >> 15;
            let t3 = (t2 * t) >> 15;

            let out_frame = &mut dst[out_idx * ch..(out_idx + 1) * ch];
            for (c, out_slot) in out_frame.iter_mut().enumerate().take(ch) {
                let y0 = i64::from(self.hist[0][c]);
                let y1 = i64::from(self.hist[1][c]);
                let y2 = i64::from(self.hist[2][c]);
                let y3 = i64::from(self.hist[3][c]);

                // 2*f(t) = 2*y1 + (-y0 + y2)*t + (2*y0 - 5*y1 + 4*y2 - y3)*t^2 + (-y0 + 3*y1 - 3*y2 + y3)*t^3
                let c0 = 2 * y1;
                let c1 = -y0 + y2;
                let c2 = 2 * y0 - 5 * y1 + 4 * y2 - y3;
                let c3 = -y0 + 3 * y1 - 3 * y2 + y3;

                let val = ((c0 << 15) + c1 * t + c2 * t2 + c3 * t3) >> 16;
                *out_slot = val.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
            }

            out_idx += 1;
            self.phase_fp = self.phase_fp.saturating_add(self.step_fp);
        }

        (in_idx, out_idx)
    }
}

/// Truncate a UTF-8 label safely to at most `MAX_LABEL_LEN` bytes.
fn bounded_label(label: &str) -> String {
    if label.len() <= MAX_LABEL_LEN {
        return String::from(label);
    }
    let mut end = MAX_LABEL_LEN;
    while end > 0 && !label.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&label[..end])
}

/// Pure mixer state machine: output & capture input lists, active selection,
/// master/input mute, per-stream isolation, delegation revocation, telemetry
/// counters, and idle DMA gating.
#[derive(Clone, Debug)]
pub struct MixerCore {
    outputs: Vec<OutputSlot>,
    active_output: Option<u32>,
    inputs: Vec<InputSlot>,
    active_input: Option<u32>,
    master_volume_pct: u32,
    master_muted: bool,
    input_muted: bool,
    streams: Vec<StreamSlot>,
    delegations: Vec<DelegationSlot>,
    next_stream_id: u32,
    next_delegation_id: u32,
    hw_open: bool,
    hw_running: bool,
    hw_cap_open: bool,
    hw_cap_running: bool,
    silent_periods: u32,
    frames_mixed: u64,
    underruns: u64,
    device_restarts: u64,
    idle_wakeups: u64,
}

impl Default for MixerCore {
    fn default() -> Self {
        Self::new()
    }
}

impl MixerCore {
    /// Create a fresh mixer core at 100% master volume, unmuted, with no open
    /// hardware device or streams (`should_run_hw() == false`).
    pub fn new() -> Self {
        Self {
            outputs: Vec::new(),
            active_output: None,
            inputs: Vec::new(),
            active_input: None,
            master_volume_pct: 100,
            master_muted: false,
            input_muted: false,
            streams: Vec::new(),
            delegations: Vec::new(),
            next_stream_id: 1,
            next_delegation_id: 1,
            hw_open: false,
            hw_running: false,
            hw_cap_open: false,
            hw_cap_running: false,
            silent_periods: 0,
            frames_mixed: 0,
            underruns: 0,
            device_restarts: 0,
            idle_wakeups: 0,
        }
    }

    /// Replace the discovered hardware output table (capped at [`MAX_OUTPUTS`]).
    /// Preserves the previously selected `active_output` if it is still present;
    /// otherwise selects the first discovered output (if any).
    pub fn set_outputs(&mut self, mut outputs: Vec<OutputSlot>) {
        outputs.truncate(MAX_OUTPUTS);
        let kept = self.active_output.filter(|id| outputs.iter().any(|o| o.id == *id));
        self.active_output = kept.or_else(|| outputs.first().map(|o| o.id));
        for o in &mut outputs {
            o.active = Some(o.id) == self.active_output;
        }
        self.outputs = outputs;
    }

    /// Insert or update a single hardware output entry.
    pub fn upsert_output(&mut self, mut output: OutputSlot) {
        if let Some(existing) = self.outputs.iter_mut().find(|o| o.id == output.id) {
            output.active = existing.active;
            *existing = output;
        } else if self.outputs.len() < MAX_OUTPUTS {
            if self.active_output.is_none() {
                self.active_output = Some(output.id);
            }
            output.active = Some(output.id) == self.active_output;
            self.outputs.push(output);
        }
    }

    /// Currently discovered hardware outputs.
    pub fn outputs(&self) -> &[OutputSlot] {
        &self.outputs
    }

    /// Identity of the currently selected output, if any.
    pub fn active_output_id(&self) -> Option<u32> {
        self.active_output
    }

    /// Metadata of the currently selected output, if any.
    pub fn active_output(&self) -> Option<&OutputSlot> {
        let id = self.active_output?;
        self.outputs.iter().find(|o| o.id == id)
    }

    /// `(sample_rate_hz, channels, period_frames)` of the active output, or
    /// default 48 kHz stereo 480-frame geometry if no output is active.
    pub fn active_geometry(&self) -> (u32, u32, u32) {
        match self.active_output() {
            Some(o) => (o.sample_rate_hz, o.channels, o.period_frames),
            None => (DEFAULT_SAMPLE_RATE, DEFAULT_CHANNELS, DEFAULT_PERIOD_FRAMES),
        }
    }

    /// Switch the active hardware output to `output_id`.
    /// Returns `Ok(true)` if the selection changed, `Ok(false)` if already
    /// selected, or `Err(Error::UnknownOutput)` if not present.
    pub fn select_output(&mut self, output_id: u32) -> Result<bool, Error> {
        if !self.outputs.iter().any(|o| o.id == output_id) {
            return Err(Error::UnknownOutput);
        }
        let changed = self.active_output != Some(output_id);
        self.active_output = Some(output_id);
        for o in &mut self.outputs {
            o.active = o.id == output_id;
        }
        Ok(changed)
    }

    /// Replace the discovered hardware capture input table (capped at [`MAX_OUTPUTS`]).
    pub fn set_inputs(&mut self, mut inputs: Vec<InputSlot>) {
        inputs.truncate(MAX_OUTPUTS);
        let kept = self.active_input.filter(|id| inputs.iter().any(|i| i.id == *id));
        self.active_input = kept.or_else(|| inputs.first().map(|i| i.id));
        for inp in &mut inputs {
            inp.active = Some(inp.id) == self.active_input;
        }
        self.inputs = inputs;
    }

    /// Insert or update a single hardware capture input entry.
    pub fn upsert_input(&mut self, mut input: InputSlot) {
        if let Some(existing) = self.inputs.iter_mut().find(|i| i.id == input.id) {
            input.active = existing.active;
            *existing = input;
        } else if self.inputs.len() < MAX_OUTPUTS {
            if self.active_input.is_none() {
                self.active_input = Some(input.id);
            }
            input.active = Some(input.id) == self.active_input;
            self.inputs.push(input);
        }
    }

    /// Currently discovered hardware capture inputs.
    pub fn inputs(&self) -> &[InputSlot] {
        &self.inputs
    }

    /// Identity of the currently selected capture input, if any.
    pub fn active_input_id(&self) -> Option<u32> {
        self.active_input
    }

    /// Metadata of the currently selected capture input, if any.
    pub fn active_input(&self) -> Option<&InputSlot> {
        let id = self.active_input?;
        self.inputs.iter().find(|i| i.id == id)
    }

    /// `(sample_rate_hz, channels, period_frames)` of the active capture input.
    pub fn active_capture_geometry(&self) -> (u32, u32, u32) {
        match self.active_input() {
            Some(i) => (i.sample_rate_hz, i.channels, i.period_frames),
            None => (DEFAULT_SAMPLE_RATE, DEFAULT_CHANNELS, DEFAULT_PERIOD_FRAMES),
        }
    }

    /// Switch the active hardware capture input to `input_id`.
    pub fn select_input(&mut self, input_id: u32) -> Result<bool, Error> {
        if !self.inputs.iter().any(|i| i.id == input_id) {
            return Err(Error::UnknownOutput);
        }
        let changed = self.active_input != Some(input_id);
        self.active_input = Some(input_id);
        for inp in &mut self.inputs {
            inp.active = inp.id == input_id;
        }
        Ok(changed)
    }

    /// Set global microphone capture mute state.
    pub fn set_input_mute(&mut self, muted: bool) {
        self.input_muted = muted;
    }

    /// Whether global microphone capture is muted.
    pub fn input_muted(&self) -> bool {
        self.input_muted
    }

    /// Set master volume (`0..=100`, clamped) and mute state.
    pub fn set_master_volume(&mut self, volume_pct: u32, muted: bool) {
        self.master_volume_pct = volume_pct.min(100);
        self.master_muted = muted;
    }

    /// Current master volume percentage (`0..=100`).
    pub fn master_volume_pct(&self) -> u32 {
        self.master_volume_pct
    }

    /// Whether master output is muted.
    pub fn master_muted(&self) -> bool {
        self.master_muted
    }

    /// Register a new delegated mixer grant with `scopes`.
    pub fn create_delegation(&mut self, scopes: u64) -> Result<u32, Error> {
        self.delegations.retain(|d| !d.revoked);
        if self.delegations.len() >= MAX_DELEGATIONS {
            return Err(Error::TooManyStreams);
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
        self.delegations.push(DelegationSlot { id, scopes, revoked: false });
        Ok(id)
    }

    /// Check whether a caller badge is live (non-delegated root badges are always live;
    /// delegated badges are live only until revoked).
    pub fn is_caller_live(&self, badge: u64) -> bool {
        match delegation_id_of(badge) {
            None => true,
            Some(id) => self.delegations.iter().any(|d| d.id == id && !d.revoked),
        }
    }

    /// Revoke delegation `delegation_id` in O(1), closing every playback and
    /// capture stream owned by that delegation and returning their IDs so the
    /// runtime can immediately unmap rings and halt DMA.
    pub fn revoke_delegation(&mut self, delegation_id: u32) -> Vec<u32> {
        if let Some(d) = self.delegations.iter_mut().find(|d| d.id == delegation_id) {
            d.revoked = true;
        }
        let mut closed = Vec::new();
        let mut i = 0;
        while i < self.streams.len() {
            if self.streams[i].delegation_id == delegation_id {
                let removed = self.streams.remove(i);
                closed.push(removed.id);
            } else {
                i += 1;
            }
        }
        if !self.has_playback_streams() {
            self.silent_periods = 0;
        }
        closed
    }

    /// Allocate a new v1 playback stream matching active hardware geometry.
    pub fn open_stream(&mut self, owner_badge: u64, label: &str) -> Result<u32, Error> {
        let (rate, ch, _) = self.active_geometry();
        self.open_stream_v2(owner_badge, false, label, rate, ch, SampleFormat::S16le)
    }

    /// Allocate a new playback or capture stream with explicit client rate,
    /// channel count (`1..=8`), and sample format (`S16le`/`S24le`/`F32le`).
    pub fn open_stream_v2(
        &mut self,
        owner_badge: u64,
        is_capture: bool,
        label: &str,
        sample_rate_hz: u32,
        channels: u32,
        format: SampleFormat,
    ) -> Result<u32, Error> {
        if !self.is_caller_live(owner_badge) {
            return Err(Error::Refused);
        }
        if !(MIN_SAMPLE_RATE..=MAX_SAMPLE_RATE).contains(&sample_rate_hz) || client_frame_bytes(channels, format).is_none() {
            return Err(Error::UnsupportedFormat);
        }
        if self.streams.len() >= MAX_STREAMS {
            return Err(Error::TooManyStreams);
        }
        let id = self.allocate_stream_id();
        let delegation_id = delegation_id_of(owner_badge).unwrap_or(0);
        self.streams.push(StreamSlot {
            id,
            owner_badge,
            delegation_id,
            is_capture,
            label: bounded_label(label),
            sample_rate_hz,
            channels,
            format,
            volume_pct: 100,
            muted: false,
            active: true,
            frames_processed: 0,
        });
        if !is_capture {
            self.silent_periods = 0;
        }
        Ok(id)
    }

    fn allocate_stream_id(&mut self) -> u32 {
        loop {
            let id = self.next_stream_id;
            self.next_stream_id = self.next_stream_id.wrapping_add(1);
            if self.next_stream_id == 0 {
                self.next_stream_id = 1;
            }
            if id != 0 && !self.streams.iter().any(|s| s.id == id) {
                return id;
            }
        }
    }

    /// Close `stream_id` if it belongs to `caller_badge` (or caller holds
    /// `control` scope). Rejects unauthorized callers with `Error::UnknownStream`.
    pub fn close_stream(&mut self, stream_id: u32, caller_badge: u64, has_control: bool) -> Result<(), Error> {
        let idx = self
            .streams
            .iter()
            .position(|s| s.id == stream_id && (s.owner_badge == caller_badge || has_control))
            .ok_or(Error::UnknownStream)?;
        self.streams.remove(idx);
        if !self.has_playback_streams() {
            self.silent_periods = 0;
        }
        Ok(())
    }

    /// Force-close a stream (e.g. when the client revoked its lent ring frame).
    pub fn force_close_stream(&mut self, stream_id: u32) -> bool {
        if let Some(idx) = self.streams.iter().position(|s| s.id == stream_id) {
            self.streams.remove(idx);
            if !self.has_playback_streams() {
                self.silent_periods = 0;
            }
            true
        } else {
            false
        }
    }

    /// Set per-stream volume (`0..=100`, clamped) and mute state with strict
    /// owner-badge enforcement (overridable only with `control` scope).
    pub fn set_stream_volume(
        &mut self,
        stream_id: u32,
        caller_badge: u64,
        has_control: bool,
        volume_pct: u32,
        muted: bool,
    ) -> Result<(), Error> {
        let stream = self
            .streams
            .iter_mut()
            .find(|s| s.id == stream_id && (s.owner_badge == caller_badge || has_control))
            .ok_or(Error::UnknownStream)?;
        stream.volume_pct = volume_pct.min(100);
        stream.muted = muted;
        Ok(())
    }

    /// Mark whether `stream_id` currently has queued audio / active playback.
    pub fn set_stream_active(&mut self, stream_id: u32, active: bool) -> bool {
        if let Some(s) = self.streams.iter_mut().find(|s| s.id == stream_id) {
            s.active = active;
            if active && !s.is_capture {
                self.silent_periods = 0;
            }
            true
        } else {
            false
        }
    }

    /// Record client-rate frames consumed (playback) or written (capture) for `stream_id`.
    pub fn record_stream_frames(&mut self, stream_id: u32, client_frames: u64) {
        if let Some(s) = self.streams.iter_mut().find(|s| s.id == stream_id) {
            s.frames_processed = s.frames_processed.saturating_add(client_frames);
        }
    }

    /// Query live frame clock and DMA pipeline latency for `stream_id`.
    pub fn stream_clock(
        &self,
        stream_id: u32,
        caller_badge: u64,
        has_control: bool,
        hw_latency_frames: u32,
        hw_sample_rate_hz: u32,
    ) -> Result<StreamClock, Error> {
        let s = self
            .streams
            .iter()
            .find(|s| s.id == stream_id && (s.owner_badge == caller_badge || has_control))
            .ok_or(Error::UnknownStream)?;
        let latency_frames = if hw_sample_rate_hz > 0 {
            ((u64::from(hw_latency_frames) * u64::from(s.sample_rate_hz)) / u64::from(hw_sample_rate_hz)).min(u64::from(u32::MAX)) as u32
        } else {
            hw_latency_frames
        };
        let running = if s.is_capture { self.hw_cap_running } else { self.hw_running };
        Ok(StreamClock { frames_processed: s.frames_processed, latency_frames, sample_rate_hz: s.sample_rate_hz, running })
    }

    /// All currently open streams.
    pub fn streams(&self) -> &[StreamSlot] {
        &self.streams
    }

    /// Look up one open stream by ID.
    pub fn stream(&self, stream_id: u32) -> Option<&StreamSlot> {
        self.streams.iter().find(|s| s.id == stream_id)
    }

    /// Whether any playback stream is open.
    pub fn has_playback_streams(&self) -> bool {
        self.streams.iter().any(|s| !s.is_capture)
    }

    /// Whether any capture stream is open.
    pub fn has_capture_streams(&self) -> bool {
        self.streams.iter().any(|s| s.is_capture)
    }

    /// Record whether the active hardware playback stream is open.
    pub fn set_hw_open(&mut self, open: bool) {
        self.hw_open = open;
        if !open {
            self.hw_running = false;
        }
    }

    /// Whether a hardware playback stream is currently open.
    pub fn is_hw_open(&self) -> bool {
        self.hw_open
    }

    /// Record whether playback hardware DMA is currently started.
    pub fn set_hw_running(&mut self, running: bool) {
        self.hw_running = running;
        if running {
            self.silent_periods = 0;
        }
    }

    /// Whether playback hardware DMA is currently started.
    pub fn is_hw_running(&self) -> bool {
        self.hw_running
    }

    /// Record whether the active hardware capture stream is open.
    pub fn set_hw_capture_open(&mut self, open: bool) {
        self.hw_cap_open = open;
        if !open {
            self.hw_cap_running = false;
        }
    }

    /// Whether a hardware capture stream is currently open.
    pub fn is_hw_capture_open(&self) -> bool {
        self.hw_cap_open
    }

    /// Record whether capture hardware DMA is currently started.
    pub fn set_hw_capture_running(&mut self, running: bool) {
        self.hw_cap_running = running;
    }

    /// Whether capture hardware DMA is currently started.
    pub fn is_hw_capture_running(&self) -> bool {
        self.hw_cap_running
    }

    /// Explicit playback idle state machine: returns `true` ONLY when a
    /// hardware output is open AND at least one playback stream is active AND
    /// fewer than [`IDLE_STOP_PERIODS`] consecutive silent periods have elapsed.
    pub fn should_run_hw(&self) -> bool {
        self.hw_open && self.streams.iter().any(|s| !s.is_capture && s.active) && self.silent_periods < IDLE_STOP_PERIODS
    }

    /// Explicit capture idle state machine: returns `true` ONLY when a hardware
    /// capture input is open AND at least one capture stream is open.
    pub fn should_run_hw_capture(&self) -> bool {
        self.hw_cap_open && self.streams.iter().any(|s| s.is_capture)
    }

    /// Record one completed mixed playback period.
    pub fn record_mix_period(&mut self, frames: u64, had_audio: bool, hw_underruns_delta: u64) -> bool {
        self.frames_mixed = self.frames_mixed.saturating_add(frames);
        self.underruns = self.underruns.saturating_add(hw_underruns_delta);
        if had_audio {
            self.silent_periods = 0;
        } else {
            self.silent_periods = self.silent_periods.saturating_add(1);
            if self.silent_periods >= IDLE_STOP_PERIODS {
                for s in &mut self.streams {
                    if !s.is_capture {
                        s.active = false;
                    }
                }
            }
        }
        self.should_run_hw()
    }

    /// Add hardware-reported underruns to the mixer's counter.
    pub fn record_underruns(&mut self, delta: u64) {
        self.underruns = self.underruns.saturating_add(delta);
    }

    /// Handle hardware playback driver death (`gone` notification).
    pub fn on_device_gone(&mut self) {
        self.hw_open = false;
        self.hw_running = false;
    }

    /// Handle hardware capture driver death (`gone` notification).
    pub fn on_capture_device_gone(&mut self) {
        self.hw_cap_open = false;
        self.hw_cap_running = false;
    }

    /// Handle successful playback driver restart & hardware stream reopen.
    pub fn on_device_restarted(&mut self) {
        self.device_restarts = self.device_restarts.saturating_add(1);
        self.hw_open = true;
        self.hw_running = false;
        self.silent_periods = 0;
    }

    /// Record an unexpected wakeup while idle (must stay `0` when silent).
    pub fn note_idle_wakeup(&mut self) {
        self.idle_wakeups = self.idle_wakeups.saturating_add(1);
    }

    /// Snapshot live telemetry counters for `silica.audio.Mixer::stats`.
    pub fn stats(&self) -> MixerStats {
        MixerStats {
            frames_mixed: self.frames_mixed,
            underruns: self.underruns,
            active_streams: self.streams.iter().filter(|s| s.active).count() as u32,
            master_volume_pct: self.master_volume_pct,
            muted: self.master_muted,
            device_restarts: self.device_restarts,
            idle_wakeups: self.idle_wakeups,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_output(id: u32, name: &str) -> OutputSlot {
        OutputSlot {
            id,
            name: String::from(name),
            sample_rate_hz: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            period_frames: DEFAULT_PERIOD_FRAMES,
            active: false,
        }
    }

    fn sample_input(id: u32, name: &str) -> InputSlot {
        InputSlot {
            id,
            name: String::from(name),
            sample_rate_hz: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            period_frames: DEFAULT_PERIOD_FRAMES,
            active: false,
        }
    }

    #[test]
    fn single_stream_mixing_and_volume_scaling() {
        let src = [0i16, 1000, -1000, 32767, -32768];
        let mut dst = [0i16; 5];

        mix_s16le(&mut dst, &[(&src, 100, false)], 100, false);
        assert_eq!(dst, src);

        mix_s16le(&mut dst, &[(&src, 50, false)], 100, false);
        assert_eq!(dst, [0, 500, -500, 16383, -16384]);

        mix_s16le(&mut dst, &[(&src, 100, false)], 50, false);
        assert_eq!(dst, [0, 500, -500, 16383, -16384]);

        mix_s16le(&mut dst, &[(&src, 50, false)], 50, false);
        assert_eq!(dst, [0, 250, -250, 8191, -8192]);

        mix_s16le(&mut dst, &[(&src, 250, false)], 999, false);
        assert_eq!(dst, src);
    }

    #[test]
    fn multi_stream_mixing_saturates_without_wraparound() {
        let a = [25_000i16, -25_000, 32_767, -32_768, 12_000];
        let b = [25_000i16, -25_000, 32_767, -32_768, -4_000];
        let c = [10_000i16, -10_000, 100, -100, 2_000];
        let mut dst = [0i16; 5];

        mix_s16le(&mut dst, &[(&a, 100, false), (&b, 100, false), (&c, 100, false)], 100, false);
        assert_eq!(dst, [i16::MAX, i16::MIN, i16::MAX, i16::MIN, 10_000]);

        mix_s16le(&mut dst, &[(&a, 100, false), (&b, 100, false)], 50, false);
        assert_eq!(dst, [25_000, -25_000, 32_767, -32_768, 4_000]);
    }

    #[test]
    fn per_stream_and_master_mute_produce_clean_silence() {
        let a = [10_000i16; 64];
        let b = [5_000i16; 64];
        let mut dst = [1234i16; 64];

        mix_s16le(&mut dst, &[(&a, 100, false), (&b, 100, false)], 100, true);
        assert!(dst.iter().all(|&s| s == 0));

        dst.fill(999);
        mix_s16le(&mut dst, &[(&a, 100, false)], 0, false);
        assert!(dst.iter().all(|&s| s == 0));

        mix_s16le(&mut dst, &[(&a, 100, true), (&b, 80, false)], 100, false);
        assert!(dst.iter().all(|&s| s == 4_000));

        mix_s16le(&mut dst, &[(&a, 100, true), (&b, 100, true)], 100, false);
        assert!(dst.iter().all(|&s| s == 0));

        dst.fill(-777);
        mix_s16le(&mut dst, &[], 100, false);
        assert!(dst.iter().all(|&s| s == 0));
    }

    #[test]
    fn mix_handles_large_buffers_and_short_inputs() {
        let long = vec![1000i16; 300];
        let short = vec![500i16; 50];
        let mut dst = vec![0i16; 300];

        mix_s16le(&mut dst, &[(&long, 100, false), (&short, 100, false)], 100, false);
        assert!(dst[..50].iter().all(|&s| s == 1500));
        assert!(dst[50..].iter().all(|&s| s == 1000));
    }

    #[test]
    fn pcm_decode_and_hw_format_encoding() {
        let samples = [0i16, 16_384, -32_768, 32_767];
        let mut raw_s16 = [0u8; 8];
        assert_eq!(encode_samples_to_hw(&samples, Format::PcmS16le, &mut raw_s16), 8);
        let mut decoded = [0i16; 4];
        assert_eq!(decode_s16le(&raw_s16, &mut decoded), 4);
        assert_eq!(decoded, samples);

        let mut raw_s24 = [0u8; 16];
        assert_eq!(encode_samples_to_hw(&samples, Format::PcmS24le, &mut raw_s24), 16);
        let mut dec24 = [0i16; 4];
        assert_eq!(decode_client_pcm(&raw_s24, SampleFormat::S24le, &mut dec24), 4);
        assert_eq!(dec24, samples);

        let mut raw_f32 = [0u8; 16];
        assert_eq!(encode_samples_to_hw(&samples, Format::PcmF32le, &mut raw_f32), 16);
        let mut decf = [0i16; 4];
        assert_eq!(decode_client_pcm(&raw_f32, SampleFormat::F32le, &mut decf), 4);
        assert_eq!(decf[0], 0);
        assert!((decf[1] - 16_383).abs() <= 1);
        assert!(decf[2] <= -32_767);
        assert!(decf[3] >= 32_766);
    }

    #[test]
    fn channel_remix_normalizes_mono_stereo_and_surround_without_clipping() {
        // Mono -> stereo duplicates cleanly.
        let mono = [1000i16, -2000];
        let mut stereo = [0i16; 4];
        assert_eq!(remix_channels(&mono, 1, &mut stereo, 2), 2);
        assert_eq!(stereo, [1000, 1000, -2000, -2000]);

        // Stereo -> mono averages cleanly.
        let mut back_mono = [0i16; 2];
        assert_eq!(remix_channels(&[1000, 3000, -4000, 0], 2, &mut back_mono, 1), 2);
        assert_eq!(back_mono, [2000, -2000]);

        // 5.1 full-scale -> stereo never wraps or clips.
        let full_51 = [i16::MAX, i16::MAX, i16::MAX, i16::MAX, i16::MAX, i16::MAX];
        let mut st_51 = [0i16; 2];
        assert_eq!(remix_channels(&full_51, 6, &mut st_51, 2), 1);
        assert!(st_51[0] > 30_000 && st_51[1] > 30_000);

        // 7.1 full-scale negative -> stereo stays negative without wraparound.
        let full_71 = [i16::MIN; 8];
        let mut st_71 = [0i16; 2];
        assert_eq!(remix_channels(&full_71, 8, &mut st_71, 2), 1);
        assert!(st_71[0] < -30_000 && st_71[1] < -30_000);
    }

    #[test]
    fn resampler_preserves_dc_and_continuous_phase_across_periods() {
        // 1. Exact passthrough at 48 kHz -> 48 kHz.
        let mut pass = StreamResampler::new(48_000, 48_000, 2);
        assert!(pass.is_passthrough());
        let src = [100i16, -100, 200, -200, 300, -300];
        let mut dst = [0i16; 6];
        assert_eq!(pass.process(&src, &mut dst), (3, 3));
        assert_eq!(dst, src);

        // 2. 44.1 kHz -> 48 kHz DC preservation across two chunk boundaries.
        let mut up = StreamResampler::new(44_100, 48_000, 2);
        let dc_in = vec![12_345i16; 441 * 2];
        let mut dc_out = vec![0i16; 480 * 2];
        let (c1, w1) = up.process(&dc_in, &mut dc_out);
        assert!(c1 > 400 && w1 >= 470);
        assert!(dc_out[..w1 * 2].iter().all(|&s| (s - 12_345).abs() <= 1));

        // 3. 96 kHz -> 48 kHz downsampling with anti-alias filter stays smooth and monotonic on ramp.
        let mut down = StreamResampler::new(96_000, 48_000, 1);
        let ramp_in: Vec<i16> = (0..1920).map(|i| (i * 10) as i16).collect();
        let mut ramp_out = vec![0i16; 960];
        let (c2, w2) = down.process(&ramp_in, &mut ramp_out);
        assert!(c2 > 1800 && w2 > 900);
        for w in ramp_out[8..w2].windows(2) {
            assert!(w[1] >= w[0], "downsample ramp must remain monotonic: {} -> {}", w[0], w[1]);
        }
    }

    #[test]
    fn owner_badge_isolation_enforced() {
        let mut mixer = MixerCore::new();
        let badge_a = 0x0001_0000_0001;
        let badge_b = 0x0001_0000_0002;
        let badge_ctrl = 0x0004_0000_0099;

        let s_a = mixer.open_stream(badge_a, "music").unwrap();
        let s_b = mixer.open_stream(badge_b, "browser").unwrap();

        assert_eq!(mixer.set_stream_volume(s_b, badge_a, false, 10, true), Err(Error::UnknownStream));
        assert_eq!(mixer.close_stream(s_b, badge_a, false), Err(Error::UnknownStream));
        assert_eq!(mixer.stream(s_b).unwrap().volume_pct, 100);
        assert!(!mixer.stream(s_b).unwrap().muted);

        assert_eq!(mixer.set_stream_volume(s_a, badge_a, false, 75, true), Ok(()));
        assert_eq!(mixer.stream(s_a).unwrap().volume_pct, 75);
        assert!(mixer.stream(s_a).unwrap().muted);
        assert_eq!(mixer.close_stream(s_a, badge_a, false), Ok(()));
        assert_eq!(mixer.close_stream(s_a, badge_a, false), Err(Error::UnknownStream));

        assert_eq!(mixer.set_stream_volume(s_b, badge_ctrl, true, 40, false), Ok(()));
        assert_eq!(mixer.stream(s_b).unwrap().volume_pct, 40);
        assert_eq!(mixer.close_stream(s_b, badge_ctrl, true), Ok(()));
    }

    #[test]
    fn max_streams_enforcement() {
        let mut mixer = MixerCore::new();
        let mut ids = Vec::new();
        for i in 0..MAX_STREAMS {
            let id = mixer.open_stream(100 + i as u64, "app").unwrap();
            assert_ne!(id, 0);
            ids.push(id);
        }
        assert_eq!(mixer.open_stream(999, "overflow"), Err(Error::TooManyStreams));

        assert_eq!(mixer.close_stream(ids[3], 103, false), Ok(()));
        let fresh = mixer.open_stream(999, "fresh").unwrap();
        assert!(!ids.contains(&fresh));
        assert_eq!(mixer.streams().len(), MAX_STREAMS);
    }

    #[test]
    fn idle_state_machine_and_pause_resume_wakeup() {
        let mut mixer = MixerCore::new();
        mixer.set_outputs(vec![sample_output(1, "Intel HDA")]);

        assert!(!mixer.should_run_hw());
        assert_eq!(mixer.stats().idle_wakeups, 0);

        mixer.set_hw_open(true);
        assert!(!mixer.should_run_hw());

        let s1 = mixer.open_stream(1, "tone").unwrap();
        assert!(mixer.should_run_hw());
        mixer.set_hw_running(true);

        assert!(mixer.record_mix_period(480, true, 0));
        assert!(mixer.should_run_hw());
        assert_eq!(mixer.stats().frames_mixed, 480);

        // >20 ms pause (2 consecutive empty periods) stops HW DMA with 0 idle wakeups.
        assert!(mixer.record_mix_period(480, false, 0));
        assert!(mixer.should_run_hw());
        assert!(!mixer.record_mix_period(480, false, 0));
        assert!(!mixer.should_run_hw());
        mixer.set_hw_running(false);
        assert_eq!(mixer.stats().active_streams, 0);
        assert_eq!(mixer.stats().idle_wakeups, 0);

        // Client writes new frames and signals `wake` -> stream reactivates immediately!
        assert!(mixer.set_stream_active(s1, true));
        assert!(mixer.should_run_hw());

        assert_eq!(mixer.close_stream(s1, 1, false), Ok(()));
        assert!(!mixer.should_run_hw());
        assert_eq!(mixer.stats().idle_wakeups, 0);
    }

    #[test]
    fn attack_live_cap_revoke_tears_down_delegated_playback_and_capture() {
        let mut mixer = MixerCore::new();
        mixer.set_outputs(vec![sample_output(1, "HDA Out")]);
        mixer.set_inputs(vec![sample_input(1, "HDA Mic")]);
        mixer.set_hw_open(true);
        mixer.set_hw_capture_open(true);

        let del_a = mixer.create_delegation(silica_protocols::scope::MIXER_PLAY | silica_protocols::scope::MIXER_CAPTURE).unwrap();
        let del_b = mixer.create_delegation(silica_protocols::scope::MIXER_PLAY).unwrap();
        let badge_a = delegated_badge(del_a, silica_protocols::scope::MIXER_PLAY | silica_protocols::scope::MIXER_CAPTURE);
        let badge_b = delegated_badge(del_b, silica_protocols::scope::MIXER_PLAY);

        let play_a = mixer.open_stream_v2(badge_a, false, "app-a-play", 44_100, 2, SampleFormat::F32le).unwrap();
        let cap_a = mixer.open_stream_v2(badge_a, true, "app-a-mic", 16_000, 1, SampleFormat::S16le).unwrap();
        let play_b = mixer.open_stream_v2(badge_b, false, "app-b-play", 48_000, 2, SampleFormat::S16le).unwrap();
        assert!(mixer.should_run_hw());
        assert!(mixer.should_run_hw_capture());

        // Revoking delegation A immediately closes BOTH playback & capture for A,
        // stops capture hardware, leaves B completely untouched, and refuses future opens from A.
        let closed = mixer.revoke_delegation(del_a);
        assert_eq!(closed.len(), 2);
        assert!(closed.contains(&play_a));
        assert!(closed.contains(&cap_a));
        assert!(!mixer.is_caller_live(badge_a));
        assert!(mixer.is_caller_live(badge_b));
        assert!(!mixer.should_run_hw_capture());
        assert!(mixer.should_run_hw());
        assert!(mixer.stream(play_b).is_some());
        assert_eq!(mixer.open_stream_v2(badge_a, false, "retry", 48_000, 2, SampleFormat::S16le), Err(Error::Refused));
    }

    #[test]
    fn stream_clock_scales_hw_latency_to_client_rate() {
        let mut mixer = MixerCore::new();
        mixer.set_hw_open(true);
        mixer.set_hw_running(true);
        let s = mixer.open_stream_v2(7, false, "music", 24_000, 2, SampleFormat::S16le).unwrap();
        mixer.record_stream_frames(s, 1200);
        // 960 frames of 48 kHz HW DMA latency == 480 frames at 24 kHz client rate.
        let clk = mixer.stream_clock(s, 7, false, 960, 48_000).unwrap();
        assert_eq!(clk.frames_processed, 1200);
        assert_eq!(clk.latency_frames, 480);
        assert_eq!(clk.sample_rate_hz, 24_000);
        assert!(clk.running);
        // Another caller cannot spy on stream clock.
        assert_eq!(mixer.stream_clock(s, 8, false, 960, 48_000), Err(Error::UnknownStream));
    }

    #[test]
    fn output_switching_and_driver_restart_preserve_streams() {
        let mut mixer = MixerCore::new();
        mixer.set_outputs(vec![sample_output(10, "Intel HDA"), sample_output(20, "virtio-sound")]);
        assert_eq!(mixer.active_output_id(), Some(10));
        assert!(mixer.outputs()[0].active);
        assert!(!mixer.outputs()[1].active);

        assert_eq!(mixer.select_output(99), Err(Error::UnknownOutput));
        assert_eq!(mixer.select_output(10), Ok(false));
        assert_eq!(mixer.select_output(20), Ok(true));
        assert_eq!(mixer.active_output_id(), Some(20));
        assert!(!mixer.outputs()[0].active);
        assert!(mixer.outputs()[1].active);

        mixer.set_hw_open(true);
        mixer.set_master_volume(80, false);
        let s1 = mixer.open_stream(11, "game").unwrap();
        let s2 = mixer.open_stream(22, "voice").unwrap();
        mixer.set_stream_volume(s1, 11, false, 60, false).unwrap();
        mixer.set_stream_volume(s2, 22, false, 90, true).unwrap();
        mixer.set_hw_running(true);
        assert!(mixer.should_run_hw());

        mixer.on_device_gone();
        assert!(!mixer.is_hw_open());
        assert!(!mixer.is_hw_running());
        assert!(!mixer.should_run_hw());
        assert_eq!(mixer.streams().len(), 2);

        mixer.on_device_restarted();
        assert!(mixer.is_hw_open());
        assert!(mixer.should_run_hw());
        let st = mixer.stats();
        assert_eq!(st.device_restarts, 1);
        assert_eq!(st.active_streams, 2);
        assert_eq!(st.master_volume_pct, 80);
        assert_eq!(mixer.stream(s1).unwrap().volume_pct, 60);
        assert_eq!(mixer.stream(s1).unwrap().label, "game");
        assert!(mixer.stream(s2).unwrap().muted);
        assert_eq!(mixer.stream(s2).unwrap().owner_badge, 22);
    }
}
