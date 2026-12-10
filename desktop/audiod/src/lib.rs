//! Pure `#![no_std]` audio mixer engine for `audiod` (`silica.audio.Mixer`).
//!
//! Owns the saturating PCM mixer (`mix_s16le`), stream & output tables,
//! capability-badge isolation, and the explicit idle state machine that keeps
//! hardware DMA stopped whenever all playback streams are empty or closed
//! (`0` idle wakeups when silent).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use silica_audio::protocol::Format;
use silica_protocols::audio::mixer::{Error, MixerStats};

/// Maximum concurrent client playback streams.
pub const MAX_STREAMS: usize = 8;
/// Maximum tracked hardware audio outputs.
pub const MAX_OUTPUTS: usize = 8;
/// Default hardware sample rate in Hz.
pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
/// Default interleaved channel count (stereo).
pub const DEFAULT_CHANNELS: u32 = 2;
/// Default hardware DMA period in audio frames (10 ms @ 48 kHz).
pub const DEFAULT_PERIOD_FRAMES: u32 = 480;
/// Number of consecutive empty periods before stopping hardware DMA.
pub const IDLE_STOP_PERIODS: u32 = 2;
/// Maximum accepted byte length of a client stream label.
pub const MAX_LABEL_LEN: usize = 64;
/// Maximum accepted client-lent ring size (`2^20` = 1 MiB).
pub const MAX_RING_BITS: u8 = 20;
/// Hardware playback ring size (`2^15` = 32 KiB: >= 4096 stereo S24LE frames).
pub const HW_RING_BITS: u8 = 15;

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

/// One client playback stream tracked by [`MixerCore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSlot {
    pub id: u32,
    pub owner_badge: u64,
    pub label: String,
    pub volume_pct: u32,
    pub muted: bool,
    pub active: bool,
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

/// Pure mixer state machine: output list, active output selection, master
/// volume/mute, per-stream isolation, telemetry counters, and idle DMA gating.
#[derive(Clone, Debug)]
pub struct MixerCore {
    outputs: Vec<OutputSlot>,
    active_output: Option<u32>,
    master_volume_pct: u32,
    master_muted: bool,
    streams: Vec<StreamSlot>,
    next_stream_id: u32,
    hw_open: bool,
    hw_running: bool,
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
            master_volume_pct: 100,
            master_muted: false,
            streams: Vec::new(),
            next_stream_id: 1,
            hw_open: false,
            hw_running: false,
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

    /// Allocate a new playback stream owned by `owner_badge`.
    pub fn open_stream(&mut self, owner_badge: u64, label: &str) -> Result<u32, Error> {
        if self.streams.len() >= MAX_STREAMS {
            return Err(Error::TooManyStreams);
        }
        let id = self.allocate_stream_id();
        self.streams.push(StreamSlot { id, owner_badge, label: bounded_label(label), volume_pct: 100, muted: false, active: true });
        self.silent_periods = 0;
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
        if self.streams.is_empty() {
            self.silent_periods = 0;
        }
        Ok(())
    }

    /// Force-close a stream (e.g. when the client revoked its lent ring frame).
    pub fn force_close_stream(&mut self, stream_id: u32) -> bool {
        if let Some(idx) = self.streams.iter().position(|s| s.id == stream_id) {
            self.streams.remove(idx);
            if self.streams.is_empty() {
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
            if active {
                self.silent_periods = 0;
            }
            true
        } else {
            false
        }
    }

    /// All currently open streams.
    pub fn streams(&self) -> &[StreamSlot] {
        &self.streams
    }

    /// Look up one open stream by ID.
    pub fn stream(&self, stream_id: u32) -> Option<&StreamSlot> {
        self.streams.iter().find(|s| s.id == stream_id)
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

    /// Record whether hardware DMA is currently started.
    pub fn set_hw_running(&mut self, running: bool) {
        self.hw_running = running;
        if running {
            self.silent_periods = 0;
        }
    }

    /// Whether hardware DMA is currently started.
    pub fn is_hw_running(&self) -> bool {
        self.hw_running
    }

    /// Explicit idle state machine: returns `true` ONLY when a hardware output
    /// is open AND at least one stream is active (has queued audio or active
    /// playback) AND fewer than [`IDLE_STOP_PERIODS`] consecutive silent periods
    /// have elapsed.
    ///
    /// When `false`, `audiod` stops hardware DMA and arms zero timers (`0` idle
    /// wakeups).
    pub fn should_run_hw(&self) -> bool {
        self.hw_open && self.streams.iter().any(|s| s.active) && self.silent_periods < IDLE_STOP_PERIODS
    }

    /// Record one completed mixed period.
    ///
    /// If `had_audio` is `true`, resets the consecutive-silent counter.
    /// If `had_audio` is `false`, increments the counter; after
    /// [`IDLE_STOP_PERIODS`] consecutive empty periods, transitions active
    /// streams to idle so [`Self::should_run_hw`] becomes `false`.
    /// Returns the updated [`Self::should_run_hw`] state.
    pub fn record_mix_period(&mut self, frames: u64, had_audio: bool, hw_underruns_delta: u64) -> bool {
        self.frames_mixed = self.frames_mixed.saturating_add(frames);
        self.underruns = self.underruns.saturating_add(hw_underruns_delta);
        if had_audio {
            self.silent_periods = 0;
        } else {
            self.silent_periods = self.silent_periods.saturating_add(1);
            if self.silent_periods >= IDLE_STOP_PERIODS {
                for s in &mut self.streams {
                    s.active = false;
                }
            }
        }
        self.should_run_hw()
    }

    /// Add hardware-reported underruns to the mixer's counter.
    pub fn record_underruns(&mut self, delta: u64) {
        self.underruns = self.underruns.saturating_add(delta);
    }

    /// Handle hardware driver death (`gone` notification).
    /// Drops hardware open/running state while preserving all active client
    /// streams unchanged for seamless recovery.
    pub fn on_device_gone(&mut self) {
        self.hw_open = false;
        self.hw_running = false;
    }

    /// Handle successful driver restart & hardware stream reopen.
    /// Increments `device_restarts` while keeping all client streams intact.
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

    #[test]
    fn single_stream_mixing_and_volume_scaling() {
        let src = [0i16, 1000, -1000, 32767, -32768];
        let mut dst = [0i16; 5];

        // 100% stream, 100% master -> bit-exact copy.
        mix_s16le(&mut dst, &[(&src, 100, false)], 100, false);
        assert_eq!(dst, src);

        // 50% stream, 100% master -> halved.
        mix_s16le(&mut dst, &[(&src, 50, false)], 100, false);
        assert_eq!(dst, [0, 500, -500, 16383, -16384]);

        // 100% stream, 50% master -> halved.
        mix_s16le(&mut dst, &[(&src, 100, false)], 50, false);
        assert_eq!(dst, [0, 500, -500, 16383, -16384]);

        // 50% stream, 50% master -> quartered.
        mix_s16le(&mut dst, &[(&src, 50, false)], 50, false);
        assert_eq!(dst, [0, 250, -250, 8191, -8192]);

        // Out-of-range volumes > 100 clamp safely to 100 without overflow.
        mix_s16le(&mut dst, &[(&src, 250, false)], 999, false);
        assert_eq!(dst, src);
    }

    #[test]
    fn multi_stream_mixing_saturates_without_wraparound() {
        let a = [25_000i16, -25_000, 32_767, -32_768, 12_000];
        let b = [25_000i16, -25_000, 32_767, -32_768, -4_000];
        let c = [10_000i16, -10_000, 100, -100, 2_000];
        let mut dst = [0i16; 5];

        // At 100% master, positive and negative sums saturate cleanly at i16::MAX / i16::MIN.
        mix_s16le(&mut dst, &[(&a, 100, false), (&b, 100, false), (&c, 100, false)], 100, false);
        assert_eq!(dst, [i16::MAX, i16::MIN, i16::MAX, i16::MIN, 10_000]);

        // At 50% master, the i32 sum (50_000 / -50_000) scales down BEFORE clamping to i16.
        mix_s16le(&mut dst, &[(&a, 100, false), (&b, 100, false)], 50, false);
        assert_eq!(dst, [25_000, -25_000, 32_767, -32_768, 4_000]);
    }

    #[test]
    fn per_stream_and_master_mute_produce_clean_silence() {
        let a = [10_000i16; 64];
        let b = [5_000i16; 64];
        let mut dst = [1234i16; 64];

        // Master mute overwrites dst with zeros.
        mix_s16le(&mut dst, &[(&a, 100, false), (&b, 100, false)], 100, true);
        assert!(dst.iter().all(|&s| s == 0));

        // Master volume 0 overwrites dst with zeros.
        dst.fill(999);
        mix_s16le(&mut dst, &[(&a, 100, false)], 0, false);
        assert!(dst.iter().all(|&s| s == 0));

        // Stream A muted -> only Stream B contributes.
        mix_s16le(&mut dst, &[(&a, 100, true), (&b, 80, false)], 100, false);
        assert!(dst.iter().all(|&s| s == 4_000));

        // All streams muted -> silence.
        mix_s16le(&mut dst, &[(&a, 100, true), (&b, 100, true)], 100, false);
        assert!(dst.iter().all(|&s| s == 0));

        // Empty input list -> silence.
        dst.fill(-777);
        mix_s16le(&mut dst, &[], 100, false);
        assert!(dst.iter().all(|&s| s == 0));
    }

    #[test]
    fn mix_handles_large_buffers_and_short_inputs() {
        // Larger than CHUNK (128) to exercise multi-chunk loop and shorter input tails.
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
        assert_eq!(i32::from_le_bytes(raw_s24[0..4].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(raw_s24[4..8].try_into().unwrap()), 16_384 << 8);
        assert_eq!(i32::from_le_bytes(raw_s24[8..12].try_into().unwrap()), -32_768 << 8);
        assert_eq!(i32::from_le_bytes(raw_s24[12..16].try_into().unwrap()), 32_767 << 8);

        let mut raw_f32 = [0u8; 16];
        assert_eq!(encode_samples_to_hw(&samples, Format::PcmF32le, &mut raw_f32), 16);
        assert_eq!(f32::from_le_bytes(raw_f32[4..8].try_into().unwrap()), 0.5);
        assert_eq!(f32::from_le_bytes(raw_f32[8..12].try_into().unwrap()), -1.0);
    }

    #[test]
    fn owner_badge_isolation_enforced() {
        let mut mixer = MixerCore::new();
        let badge_a = 0x0001_0000_0001;
        let badge_b = 0x0001_0000_0002;
        let badge_ctrl = 0x0004_0000_0099;

        let s_a = mixer.open_stream(badge_a, "music").unwrap();
        let s_b = mixer.open_stream(badge_b, "browser").unwrap();

        // Caller A cannot adjust or close Caller B's stream without control scope.
        assert_eq!(mixer.set_stream_volume(s_b, badge_a, false, 10, true), Err(Error::UnknownStream));
        assert_eq!(mixer.close_stream(s_b, badge_a, false), Err(Error::UnknownStream));
        assert_eq!(mixer.stream(s_b).unwrap().volume_pct, 100);
        assert!(!mixer.stream(s_b).unwrap().muted);

        // Caller A can adjust and close its own stream.
        assert_eq!(mixer.set_stream_volume(s_a, badge_a, false, 75, true), Ok(()));
        assert_eq!(mixer.stream(s_a).unwrap().volume_pct, 75);
        assert!(mixer.stream(s_a).unwrap().muted);
        assert_eq!(mixer.close_stream(s_a, badge_a, false), Ok(()));
        assert_eq!(mixer.close_stream(s_a, badge_a, false), Err(Error::UnknownStream));

        // Caller with `control` scope can adjust and close Caller B's stream.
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
        // 9th stream is refused.
        assert_eq!(mixer.open_stream(999, "overflow"), Err(Error::TooManyStreams));

        // Closing one frees a slot for a new stream.
        assert_eq!(mixer.close_stream(ids[3], 103, false), Ok(()));
        let fresh = mixer.open_stream(999, "fresh").unwrap();
        assert!(!ids.contains(&fresh));
        assert_eq!(mixer.streams().len(), MAX_STREAMS);
    }

    #[test]
    fn idle_state_machine_transitions_and_zero_idle_wakeups() {
        let mut mixer = MixerCore::new();
        mixer.set_outputs(vec![sample_output(1, "Intel HDA")]);

        // No hw open, no streams -> must not run.
        assert!(!mixer.should_run_hw());
        assert_eq!(mixer.stats().idle_wakeups, 0);

        // Hw open, still no streams -> must not run.
        mixer.set_hw_open(true);
        assert!(!mixer.should_run_hw());

        // Stream opens -> transitions to should_run_hw == true.
        let s1 = mixer.open_stream(1, "tone").unwrap();
        assert!(mixer.should_run_hw());
        mixer.set_hw_running(true);

        // Active period with audio keeps hardware running.
        assert!(mixer.record_mix_period(480, true, 0));
        assert!(mixer.should_run_hw());
        assert_eq!(mixer.stats().frames_mixed, 480);

        // 1st empty period keeps hardware running (grace period).
        assert!(mixer.record_mix_period(480, false, 0));
        assert!(mixer.should_run_hw());

        // 2nd consecutive empty period transitions should_run_hw -> false.
        assert!(!mixer.record_mix_period(480, false, 0));
        assert!(!mixer.should_run_hw());
        mixer.set_hw_running(false);
        assert_eq!(mixer.stats().active_streams, 0);
        assert_eq!(mixer.stats().idle_wakeups, 0);

        // New queued audio reactivates playback.
        assert!(mixer.set_stream_active(s1, true));
        assert!(mixer.should_run_hw());

        // Closing the last stream immediately stops hardware.
        assert_eq!(mixer.close_stream(s1, 1, false), Ok(()));
        assert!(!mixer.should_run_hw());
        assert_eq!(mixer.stats().idle_wakeups, 0);
    }

    #[test]
    fn output_switching_and_driver_restart_preserve_streams() {
        let mut mixer = MixerCore::new();
        mixer.set_outputs(vec![sample_output(10, "Intel HDA"), sample_output(20, "virtio-sound")]);
        assert_eq!(mixer.active_output_id(), Some(10));
        assert!(mixer.outputs()[0].active);
        assert!(!mixer.outputs()[1].active);

        // Unknown output rejected; idempotent re-select returns Ok(false).
        assert_eq!(mixer.select_output(99), Err(Error::UnknownOutput));
        assert_eq!(mixer.select_output(10), Ok(false));
        assert_eq!(mixer.select_output(20), Ok(true));
        assert_eq!(mixer.active_output_id(), Some(20));
        assert!(!mixer.outputs()[0].active);
        assert!(mixer.outputs()[1].active);

        // Open two active client streams with custom settings.
        mixer.set_hw_open(true);
        mixer.set_master_volume(80, false);
        let s1 = mixer.open_stream(11, "game").unwrap();
        let s2 = mixer.open_stream(22, "voice").unwrap();
        mixer.set_stream_volume(s1, 11, false, 60, false).unwrap();
        mixer.set_stream_volume(s2, 22, false, 90, true).unwrap();
        mixer.set_hw_running(true);
        assert!(mixer.should_run_hw());

        // Driver dies (`gone`): hw stops, but client streams survive unchanged.
        mixer.on_device_gone();
        assert!(!mixer.is_hw_open());
        assert!(!mixer.is_hw_running());
        assert!(!mixer.should_run_hw());
        assert_eq!(mixer.streams().len(), 2);

        // Driver restarts: counter increments and playback is immediately runnable again.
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
