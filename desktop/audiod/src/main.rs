//! Capability-scoped PCM audio mixer service (`audiod`, `silica.audio.Mixer`).
//!
//! Discovers `Class::Audio` playback outputs and capture inputs via
//! `silica.device.Manager`, owns single hardware playback & capture rings
//! (`SharedMemory`) on the active `silica.audio.Device` (`hda` / `virtio-sound`),
//! maps client-lent PCM rings via `mem::Lent` (Move #3: revoking a client frame
//! never faults `audiod`), resamples & remixes arbitrary client rates/channels/
//! formats, wakes hardware DMA immediately on `SIG_CLIENT_DATA` after idle
//! silence (0 idle wakeups when silent), and tears down all playback & capture
//! streams of a revoked delegated grant within one hardware period via kernel
//! `CapNotice` (`SIG_GRANT_REVOKED`).
//!
//! Grants: 0 its `silica.audio.Mixer` endpoint, 1 `silica.device.Manager:audio+list`.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use audiod::{
    DEFAULT_CHANNELS, DEFAULT_PERIOD_FRAMES, DEFAULT_SAMPLE_RATE, HW_RING_BITS, InputSlot, MAX_CHANNELS, MAX_OUTPUTS, MAX_RING_BITS,
    MAX_STREAMS, MixerCore, OutputSlot, StreamResampler, client_frame_bytes, decode_client_pcm, decode_hw_to_s16le, delegated_badge,
    encode_client_pcm, encode_samples_to_hw, mix_s16le, remix_channels, sample_format_to_hw,
};
use silica_audio::protocol::{self as audio_dev, Direction, Format};
use silica_audio::{
    DIR_CAPTURE, DIR_PLAYBACK, MIN_RING_BITS, OFF_CAPACITY, OFF_READ_POS, OFF_WAKE_FLAGS, OFF_WRITE_POS, available_frames, frame_bytes,
    frame_spans, free_frames, ring_capacity_frames,
};
use silica_idl_rt::{Array, CallError, Caller, CapList, Header, ReplyBuf, Status, refusal, status_reply};
use silica_protocols::audio::mixer::{
    self, CloseStreamReply, DelegateReply, Error, InputInfo, ListInputsReply, ListInputsRequest, ListOutputsReply, ListOutputsRequest,
    OpenCaptureReply, OpenPlaybackReply, OpenPlaybackV2Reply, OutputInfo, SampleFormat, SelectInputReply, SelectOutputReply,
    SetInputMuteReply, SetMasterVolumeReply, SetPeriodFramesReply, SetStreamVolumeReply, StatsReply, StreamClockReply, WatchDevicesReply,
};
use silica_protocols::device::manager;
use silica_protocols::scope;
use silica_rt::alloc::string::String;
use silica_rt::alloc::vec::Vec;
use silica_rt::ipc::{Channel, DRIVER_CALL_LIMIT, Events, Handle, free_slot, release_slot, serve_events};
use silica_rt::mem::{self, SharedMemory};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

/// Grants: 0 its service endpoint, 1 the device manager (`audio+list`).
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 1);

/// Notification bitmasks on `slots::EVENTS` (below `UP = 1 << 30`, `END = 1 << 31`).
const SIG_DEVMGR_RESTART: u64 = 1 << 0;
const SIG_DEVICES_CHANGED: u64 = 1 << 16;
const SIG_DEVICE_GONE: u64 = 1 << 17;
const SIG_HW_PERIOD: u64 = 1 << 18;
const SIG_HW_CAPTURE_PERIOD: u64 = 1 << 19;
const SIG_CLIENT_DATA: u64 = 1 << 20;
const SIG_GRANT_REVOKED: u64 = 1 << 21;
const SIG_CAPTURE_DEVICE_GONE: u64 = 1 << 22;

/// Maximum accepted hardware period length in frames.
const MAX_HW_PERIOD_FRAMES: u32 = 4096;

const _: () = {
    assert!(mixer::scope::PLAY == scope::MIXER_PLAY);
    assert!(mixer::scope::CAPTURE == scope::MIXER_CAPTURE);
    assert!(mixer::scope::CONTROL == scope::MIXER_CONTROL);
};

/// Derive a capability from `cap` with `rights` and `badge` in a free slot.
fn lend(cap: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, cap, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

/// Register a kernel `CapNotice` on `watched` signalling `sig` on `slots::EVENTS`
/// the instant `watched` is revoked or its last peer disappears.
fn watch_gone(watched: Cap, sig: u64) -> Option<Handle> {
    let slot = free_slot()?;
    let notice = Handle::new(Cap(slot));
    if sys::cap_notice(watched, slots::EVENTS, notice.cap(), sig).is_err() {
        return None;
    }
    Some(notice)
}

/// Active hardware audio output connection and its single playback ring.
struct HwOutput {
    id: u32,
    name: String,
    device: audio_dev::Client<Channel, Handle>,
    ring: SharedMemory,
    format: Format,
    sample_rate_hz: u32,
    channels: u32,
    period_frames: u32,
    frame_bytes: usize,
    cap_frames: u32,
    write_pos: u32,
    last_hw_underruns: u64,
}

/// Active hardware audio capture input connection and its single capture ring.
struct HwInput {
    id: u32,
    name: String,
    device: audio_dev::Client<Channel, Handle>,
    ring: SharedMemory,
    format: Format,
    sample_rate_hz: u32,
    channels: u32,
    period_frames: u32,
    frame_bytes: usize,
    cap_frames: u32,
    read_pos: u32,
}

/// Active delegated mixer grant watched via kernel `CapNotice`.
struct DelegationWatch {
    id: u32,
    watch: Handle,
    _notice: Option<Handle>,
}

impl DelegationWatch {
    fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.watch.cap().0), Ok(Some(s)) if s.ty == ObjectType::Notification)
    }
}

/// Client-lent playback or capture stream ring mapping and wakeup notification.
struct ClientStream {
    id: u32,
    is_capture: bool,
    ring: Handle,
    _ring_notice: Option<Handle>,
    events: Handle,
    mapped: mem::Lent,
    cap_frames: u32,
    sample_rate_hz: u32,
    channels: u32,
    format: SampleFormat,
    frame_bytes: usize,
    /// Playback: consumer read cursor. Capture: producer write cursor.
    cursor: u32,
    resampler: StreamResampler,
}

impl ClientStream {
    /// Whether the client's lent `Frame` capability is still live in our CapSpace.
    fn is_alive(&self) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, self.ring.cap().0), Ok(Some(s)) if s.ty == ObjectType::Frame)
    }
}

/// Reusable scratch buffers sized to the active hardware period geometry
/// (zero per-period heap allocations on the audio mixing/capture paths).
struct MixScratch {
    client_raw: Vec<u8>,
    client_decoded: Vec<i16>,
    client_remixed: Vec<i16>,
    client_pcm: [Vec<i16>; MAX_STREAMS],
    mix_out: Vec<i16>,
    hw_raw: Vec<u8>,
    cap_hw_raw: Vec<u8>,
    cap_hw_pcm: Vec<i16>,
    cap_resampled: Vec<i16>,
    cap_remixed: Vec<i16>,
    cap_client_raw: Vec<u8>,
}

impl MixScratch {
    fn new() -> Self {
        Self {
            client_raw: Vec::new(),
            client_decoded: Vec::new(),
            client_remixed: Vec::new(),
            client_pcm: core::array::from_fn(|_| Vec::new()),
            mix_out: Vec::new(),
            hw_raw: Vec::new(),
            cap_hw_raw: Vec::new(),
            cap_hw_pcm: Vec::new(),
            cap_resampled: Vec::new(),
            cap_remixed: Vec::new(),
            cap_client_raw: Vec::new(),
        }
    }

    fn ensure_playback_geometry(&mut self, period_frames: u32, channels: u32, hw_fb: usize) {
        let samples = period_frames as usize * channels as usize;
        // Up to 4x period for 192 kHz -> 48 kHz downsampling, 8 channels, 4 bytes/sample.
        let max_in_frames = (period_frames as usize).saturating_mul(5).max(512);
        let client_bytes = max_in_frames * MAX_CHANNELS * 4;
        let client_samples = max_in_frames * MAX_CHANNELS;
        let hw_bytes = period_frames as usize * hw_fb;
        if self.client_raw.len() < client_bytes {
            self.client_raw.resize(client_bytes, 0);
        }
        if self.client_decoded.len() < client_samples {
            self.client_decoded.resize(client_samples, 0);
        }
        if self.client_remixed.len() < max_in_frames * (channels as usize).max(2) {
            self.client_remixed.resize(max_in_frames * (channels as usize).max(2), 0);
        }
        for buf in &mut self.client_pcm {
            if buf.len() < samples {
                buf.resize(samples, 0);
            }
        }
        if self.mix_out.len() < samples {
            self.mix_out.resize(samples, 0);
        }
        if self.hw_raw.len() < hw_bytes {
            self.hw_raw.resize(hw_bytes, 0);
        }
    }

    fn ensure_capture_geometry(&mut self, period_frames: u32, hw_channels: u32, hw_fb: usize) {
        let hw_bytes = period_frames as usize * hw_fb;
        let hw_samples = period_frames as usize * hw_channels as usize;
        let max_out_frames = (period_frames as usize).saturating_mul(5).max(512);
        let max_out_samples = max_out_frames * MAX_CHANNELS;
        let max_out_bytes = max_out_samples * 4;
        if self.cap_hw_raw.len() < hw_bytes {
            self.cap_hw_raw.resize(hw_bytes, 0);
        }
        if self.cap_hw_pcm.len() < hw_samples {
            self.cap_hw_pcm.resize(hw_samples, 0);
        }
        if self.cap_resampled.len() < max_out_frames * (hw_channels as usize).max(2) {
            self.cap_resampled.resize(max_out_frames * (hw_channels as usize).max(2), 0);
        }
        if self.cap_remixed.len() < max_out_samples {
            self.cap_remixed.resize(max_out_samples, 0);
        }
        if self.cap_client_raw.len() < max_out_bytes {
            self.cap_client_raw.resize(max_out_bytes, 0);
        }
    }
}

/// Runtime state of the `audiod` service.
struct AudioService {
    devices: manager::Client<Channel, Handle>,
    core: MixerCore,
    hw: Option<HwOutput>,
    hw_cap: Option<HwInput>,
    clients: Vec<ClientStream>,
    delegations: Vec<DelegationWatch>,
    device_watchers: Vec<Handle>,
    requested_period_frames: u32,
    scratch: MixScratch,
    /// True after a `gone` death notice until the restarted driver reopens.
    pending_recovery: bool,
    /// Full kernel badge of the IPC caller currently being dispatched.
    caller_badge: u64,
    /// Decoded protocol scope bits (`scope::of(caller_badge)`) of current caller.
    caller_scopes: u64,
}

impl AudioService {
    fn new(devices: manager::Client<Channel, Handle>) -> Self {
        Self {
            devices,
            core: MixerCore::new(),
            hw: None,
            hw_cap: None,
            clients: Vec::new(),
            delegations: Vec::new(),
            device_watchers: Vec::new(),
            requested_period_frames: DEFAULT_PERIOD_FRAMES,
            scratch: MixScratch::new(),
            pending_recovery: false,
            caller_badge: 0,
            caller_scopes: 0,
        }
    }

    /// Register `devmgr.watch(Class::Audio, ...)` on `slots::EVENTS`.
    fn register_watch(&mut self) {
        if let Some(changed) = lend(slots::EVENTS, Rights::WRITE, SIG_DEVICES_CHANGED) {
            let _ = self.devices.watch(manager::Class::Audio, changed);
        }
    }

    /// Reap any delegated grant whose `watch` notification was revoked (O(1) live
    /// `CapRevoke`), plus any client stream whose lent `Frame` was revoked.
    fn reap_revoked(&mut self) {
        let mut revoked_ids = Vec::new();
        let mut d_idx = 0;
        while d_idx < self.delegations.len() {
            if !self.delegations[d_idx].is_alive() {
                let removed = self.delegations.remove(d_idx);
                revoked_ids.push(removed.id);
            } else {
                d_idx += 1;
            }
        }
        let mut any_closed = false;
        for del_id in revoked_ids {
            let closed_streams = self.core.revoke_delegation(del_id);
            if !closed_streams.is_empty() {
                any_closed = true;
                self.clients.retain(|c| !closed_streams.contains(&c.id));
            }
        }

        let mut i = 0;
        while i < self.clients.len() {
            if !self.clients[i].is_alive() {
                let removed = self.clients.remove(i);
                self.core.force_close_stream(removed.id);
                any_closed = true;
            } else {
                i += 1;
            }
        }

        if any_closed {
            if !self.core.should_run_hw() && self.core.is_hw_running() {
                self.stop_hw();
            }
            if !self.core.should_run_hw_capture() && self.core.is_hw_capture_running() {
                self.stop_hw_capture();
            }
        }
    }

    /// Query `devmgr` for all running `Class::Audio` devices and update playback
    /// outputs and capture inputs in `MixerCore`.
    fn refresh_devices(&mut self) {
        let mut raw: Vec<(u32, String)> = Vec::new();
        let mut from = 0u32;
        while let Ok(listed) = self.devices.list(manager::Class::Audio, from) {
            for d in listed.devices.iter() {
                if raw.len() >= MAX_OUTPUTS {
                    break;
                }
                if !raw.iter().any(|(id, _)| *id == d.id) {
                    raw.push((d.id, String::from(d.driver)));
                }
            }
            if listed.next == 0 || listed.next <= from || raw.len() >= MAX_OUTPUTS {
                break;
            }
            from = listed.next;
        }

        let mut out_slots = Vec::with_capacity(raw.len());
        let mut in_slots = Vec::with_capacity(raw.len());
        for (id, driver_name) in raw {
            let mut handled_out = false;
            let mut handled_in = false;
            if let Some(hw) = &self.hw
                && hw.id == id
            {
                out_slots.push(OutputSlot {
                    id,
                    name: hw.name.clone(),
                    sample_rate_hz: hw.sample_rate_hz,
                    channels: hw.channels,
                    period_frames: hw.period_frames,
                    active: false,
                });
                handled_out = true;
            }
            if let Some(hc) = &self.hw_cap
                && hc.id == id
            {
                in_slots.push(InputSlot {
                    id,
                    name: hc.name.clone(),
                    sample_rate_hz: hc.sample_rate_hz,
                    channels: hc.channels,
                    period_frames: hc.period_frames,
                    active: false,
                });
                handled_in = true;
            }
            if !handled_out && let Some(cached) = self.core.outputs().iter().find(|o| o.id == id) {
                out_slots.push(cached.clone());
                handled_out = true;
            }
            if !handled_in && let Some(cached) = self.core.inputs().iter().find(|i| i.id == id) {
                in_slots.push(cached.clone());
                handled_in = true;
            }
            if handled_out && handled_in {
                continue;
            }
            // Probe newly seen device capabilities via a short-lived open without `gone`.
            if let Ok(opened) = self.devices.open(id, None) {
                let mut dev = audio_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, DRIVER_CALL_LIMIT));
                if let Ok(rep) = dev.info() {
                    let name = if rep.info.name.is_empty() { driver_name } else { String::from(rep.info.name) };
                    let sample_rate_hz = if rep.info.sample_rate_hz > 0 { rep.info.sample_rate_hz } else { DEFAULT_SAMPLE_RATE };
                    let channels = if rep.info.channels > 0 { rep.info.channels } else { DEFAULT_CHANNELS };
                    let period_frames = if rep.info.period_frames > 0 { rep.info.period_frames } else { DEFAULT_PERIOD_FRAMES };
                    if !handled_out && (rep.info.directions & DIR_PLAYBACK != 0) {
                        out_slots.push(OutputSlot { id, name: name.clone(), sample_rate_hz, channels, period_frames, active: false });
                    }
                    if !handled_in && (rep.info.directions & DIR_CAPTURE != 0) {
                        in_slots.push(InputSlot { id, name, sample_rate_hz, channels, period_frames, active: false });
                    }
                    continue;
                }
            }
            if !handled_out {
                out_slots.push(OutputSlot {
                    id,
                    name: driver_name,
                    sample_rate_hz: DEFAULT_SAMPLE_RATE,
                    channels: DEFAULT_CHANNELS,
                    period_frames: DEFAULT_PERIOD_FRAMES,
                    active: false,
                });
            }
        }
        self.core.set_outputs(out_slots);
        self.core.set_inputs(in_slots);
    }

    /// Open a hardware `silica.audio.Device` for playback, allocate its single
    /// playback ring, and attach the playback stream.
    fn open_hw_device(&mut self, id: u32, fallback_name: &str) -> Result<HwOutput, ()> {
        let gone = lend(slots::EVENTS, Rights::WRITE, SIG_DEVICE_GONE).ok_or(())?;
        let opened = self.devices.open(id, Some(gone)).map_err(|_| ())?;
        let mut device = audio_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, DRIVER_CALL_LIMIT));
        let rep = device.info().map_err(|_| ())?;
        if rep.info.directions & DIR_PLAYBACK == 0 {
            return Err(());
        }
        let name = if rep.info.name.is_empty() { String::from(fallback_name) } else { String::from(rep.info.name) };
        let sample_rate_hz = rep.info.sample_rate_hz;
        let channels = rep.info.channels;
        let period_frames = rep.info.period_frames;
        let format = rep.info.format;

        let fb = frame_bytes(channels, format).ok_or(())?;
        if sample_rate_hz == 0 || period_frames == 0 || period_frames > MAX_HW_PERIOD_FRAMES {
            return Err(());
        }

        let ring_bytes = 1usize << HW_RING_BITS;
        let expected_cap = ring_capacity_frames(ring_bytes, channels, format).ok_or(())?;
        if expected_cap < period_frames.saturating_mul(2) {
            return Err(());
        }

        let ring = SharedMemory::new(HW_RING_BITS).map_err(|_| ())?;
        let region = ring.shared();
        region.store_release32(OFF_WRITE_POS, 0);
        region.store_release32(OFF_READ_POS, 0);
        region.store_release32(OFF_WAKE_FLAGS, 1);
        region.store_release32(OFF_CAPACITY, expected_cap);

        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let ring_cap = lend(ring.frame(), rw, 0).ok_or(())?;
        let events_cap = lend(slots::EVENTS, Rights::WRITE, SIG_HW_PERIOD).ok_or(())?;
        device.open_stream(Direction::Playback, ring_cap, events_cap).map_err(|_| ())?;

        let driver_cap = region.load_acquire32(OFF_CAPACITY);
        let cap_frames = if driver_cap >= period_frames && driver_cap <= expected_cap { driver_cap } else { expected_cap };
        let initial_read = region.load_acquire32(OFF_READ_POS);
        region.store_release32(OFF_WRITE_POS, initial_read);

        self.scratch.ensure_playback_geometry(period_frames, channels, fb);
        for c in &mut self.clients {
            if !c.is_capture {
                c.resampler.set_dst_rate(sample_rate_hz);
            }
        }
        Ok(HwOutput {
            id,
            name,
            device,
            ring,
            format,
            sample_rate_hz,
            channels,
            period_frames,
            frame_bytes: fb,
            cap_frames,
            write_pos: initial_read,
            last_hw_underruns: 0,
        })
    }

    /// Open a hardware `silica.audio.Device` for capture, allocate its single
    /// capture ring, and attach the capture stream.
    fn open_hw_capture_device(&mut self, id: u32, fallback_name: &str) -> Result<HwInput, ()> {
        let gone = lend(slots::EVENTS, Rights::WRITE, SIG_CAPTURE_DEVICE_GONE).ok_or(())?;
        let opened = self.devices.open(id, Some(gone)).map_err(|_| ())?;
        let mut device = audio_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, DRIVER_CALL_LIMIT));
        let rep = device.info().map_err(|_| ())?;
        if rep.info.directions & DIR_CAPTURE == 0 {
            return Err(());
        }
        let name = if rep.info.name.is_empty() { String::from(fallback_name) } else { String::from(rep.info.name) };
        let sample_rate_hz = rep.info.sample_rate_hz;
        let channels = rep.info.channels;
        let period_frames = rep.info.period_frames;
        let format = rep.info.format;

        let fb = frame_bytes(channels, format).ok_or(())?;
        if sample_rate_hz == 0 || period_frames == 0 || period_frames > MAX_HW_PERIOD_FRAMES {
            return Err(());
        }

        let ring_bytes = 1usize << HW_RING_BITS;
        let expected_cap = ring_capacity_frames(ring_bytes, channels, format).ok_or(())?;
        if expected_cap < period_frames.saturating_mul(2) {
            return Err(());
        }

        let ring = SharedMemory::new(HW_RING_BITS).map_err(|_| ())?;
        let region = ring.shared();
        region.store_release32(OFF_WRITE_POS, 0);
        region.store_release32(OFF_READ_POS, 0);
        region.store_release32(OFF_WAKE_FLAGS, 1);
        region.store_release32(OFF_CAPACITY, expected_cap);

        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let ring_cap = lend(ring.frame(), rw, 0).ok_or(())?;
        let events_cap = lend(slots::EVENTS, Rights::WRITE, SIG_HW_CAPTURE_PERIOD).ok_or(())?;
        device.open_stream(Direction::Capture, ring_cap, events_cap).map_err(|_| ())?;

        let driver_cap = region.load_acquire32(OFF_CAPACITY);
        let cap_frames = if driver_cap >= period_frames && driver_cap <= expected_cap { driver_cap } else { expected_cap };
        let initial_write = region.load_acquire32(OFF_WRITE_POS);
        region.store_release32(OFF_READ_POS, initial_write);

        self.scratch.ensure_capture_geometry(period_frames, channels, fb);
        Ok(HwInput {
            id,
            name,
            device,
            ring,
            format,
            sample_rate_hz,
            channels,
            period_frames,
            frame_bytes: fb,
            cap_frames,
            read_pos: initial_write,
        })
    }

    /// Attach to the selected (or first available) hardware playback output and
    /// capture input.
    fn refresh_and_attach_devices(&mut self) {
        self.refresh_devices();
        if self.hw.is_none() {
            let target = self
                .core
                .active_output()
                .map(|o| (o.id, o.name.clone()))
                .or_else(|| self.core.outputs().first().map(|o| (o.id, o.name.clone())));
            if let Some((id, name)) = target
                && let Ok(hw) = self.open_hw_device(id, &name)
            {
                let slot = OutputSlot {
                    id: hw.id,
                    name: hw.name.clone(),
                    sample_rate_hz: hw.sample_rate_hz,
                    channels: hw.channels,
                    period_frames: hw.period_frames,
                    active: true,
                };
                self.core.upsert_output(slot);
                let _ = self.core.select_output(hw.id);
                self.hw = Some(hw);
                if self.pending_recovery {
                    self.pending_recovery = false;
                    self.core.on_device_restarted();
                    println!("audiod: recovered audio output {id:#x} ({name})");
                } else {
                    self.core.set_hw_open(true);
                    println!("audiod: opened audio output {id:#x} ({name})");
                }
                if self.core.should_run_hw() {
                    self.start_hw();
                }
            }
        }

        if self.hw_cap.is_none() && self.core.has_capture_streams() {
            self.ensure_hw_capture_attached();
        }
    }

    fn ensure_hw_capture_attached(&mut self) {
        if self.hw_cap.is_some() {
            return;
        }
        let target =
            self.core.active_input().map(|i| (i.id, i.name.clone())).or_else(|| self.core.inputs().first().map(|i| (i.id, i.name.clone())));
        let Some((id, name)) = target else { return };
        if let Ok(hc) = self.open_hw_capture_device(id, &name) {
            let slot = InputSlot {
                id: hc.id,
                name: hc.name.clone(),
                sample_rate_hz: hc.sample_rate_hz,
                channels: hc.channels,
                period_frames: hc.period_frames,
                active: true,
            };
            self.core.upsert_input(slot);
            let _ = self.core.select_input(hc.id);
            self.hw_cap = Some(hc);
            self.core.set_hw_capture_open(true);
            println!("audiod: opened audio capture input {id:#x} ({name})");
            if self.core.should_run_hw_capture() {
                self.start_hw_capture();
            }
        }
    }

    /// Handle death of the active hardware playback driver.
    fn handle_device_gone(&mut self) {
        if let Some(hw) = self.hw.take() {
            println!("audiod: audio output {:#x} ({}) gone; waiting for restart", hw.id, hw.name);
        }
        self.core.on_device_gone();
        self.pending_recovery = true;
        self.refresh_and_attach_devices();
    }

    /// Handle death of the active hardware capture driver.
    fn handle_capture_device_gone(&mut self) {
        if let Some(hc) = self.hw_cap.take() {
            println!("audiod: audio capture input {:#x} ({}) gone; waiting for restart", hc.id, hc.name);
        }
        self.core.on_capture_device_gone();
        self.refresh_and_attach_devices();
    }

    /// Prime playback and replenish any periods the driver took during start.
    fn start_hw(&mut self) {
        if self.core.is_hw_running() || !self.core.should_run_hw() || self.hw.is_none() {
            return;
        }
        if let Some(hw) = &mut self.hw {
            let region = hw.ring.shared();
            let hw_read = region.load_acquire32(OFF_READ_POS);
            if hw.write_pos.wrapping_sub(hw_read) > hw.cap_frames {
                hw.write_pos = hw_read;
                region.store_release32(OFF_WRITE_POS, hw_read);
            }
            region.store_release32(OFF_WAKE_FLAGS, 1);
        }
        self.mix_periods_into_hw(true);
        let res = match &mut self.hw {
            Some(hw) => hw.device.start(Direction::Playback),
            None => return,
        };
        match res {
            Ok(_) => {
                self.core.set_hw_running(true);
                // The start reply publishes the driver’s new read position. The
                // first interrupt may cover several descriptors, so refill now
                // without counting startup silence toward the idle threshold.
                self.mix_periods_into_hw(true);
            }
            Err(CallError::Transport(_)) => self.handle_device_gone(),
            Err(CallError::Error(e)) => println!("audiod: hardware start failed: {e:?}"),
        }
    }

    /// Stop hardware playback DMA cleanly (0 idle wakeups when silent).
    fn stop_hw(&mut self) {
        if !self.core.is_hw_running() {
            return;
        }
        self.core.set_hw_running(false);
        let res = match &mut self.hw {
            Some(hw) => {
                hw.ring.shared().store_release32(OFF_WAKE_FLAGS, 0);
                hw.device.stop(Direction::Playback)
            }
            None => return,
        };
        if matches!(res, Err(CallError::Transport(_))) {
            self.handle_device_gone();
        }
    }

    /// Start hardware capture DMA streaming.
    fn start_hw_capture(&mut self) {
        if self.core.is_hw_capture_running() || !self.core.should_run_hw_capture() || self.hw_cap.is_none() {
            return;
        }
        if let Some(hc) = &mut self.hw_cap {
            let region = hc.ring.shared();
            hc.read_pos = region.load_acquire32(OFF_WRITE_POS);
            region.store_release32(OFF_READ_POS, hc.read_pos);
            region.store_release32(OFF_WAKE_FLAGS, 1);
        }
        let res = match &mut self.hw_cap {
            Some(hc) => hc.device.start(Direction::Capture),
            None => return,
        };
        match res {
            Ok(_) => self.core.set_hw_capture_running(true),
            Err(CallError::Transport(_)) => self.handle_capture_device_gone(),
            Err(CallError::Error(e)) => println!("audiod: hardware capture start failed: {e:?}"),
        }
    }

    /// Stop hardware capture DMA cleanly when no capture streams remain.
    fn stop_hw_capture(&mut self) {
        if !self.core.is_hw_capture_running() {
            return;
        }
        self.core.set_hw_capture_running(false);
        let res = match &mut self.hw_cap {
            Some(hc) => {
                hc.ring.shared().store_release32(OFF_WAKE_FLAGS, 0);
                hc.device.stop(Direction::Capture)
            }
            None => return,
        };
        if matches!(res, Err(CallError::Transport(_))) {
            self.handle_capture_device_gone();
        }
    }

    /// Sync hardware underrun telemetry from the active driver into `MixerCore`.
    fn sync_hw_underruns(&mut self) {
        let Some(hw) = &mut self.hw else { return };
        match hw.device.stats(Direction::Playback) {
            Ok(rep) => {
                let delta = rep.stats.underruns.saturating_sub(hw.last_hw_underruns);
                hw.last_hw_underruns = rep.stats.underruns;
                if delta > 0 {
                    self.core.record_underruns(delta);
                }
            }
            Err(CallError::Transport(_)) => self.handle_device_gone(),
            Err(CallError::Error(_)) => {}
        }
    }

    /// Check if any live idle playback client has newly queued PCM frames in its
    /// ring (e.g. signalled via `SIG_CLIENT_DATA`) and start/stop hardware DMA.
    fn sync_playback_state(&mut self) {
        self.reap_revoked();
        for c in &self.clients {
            if c.is_capture {
                continue;
            }
            let region = c.mapped.region();
            let wp = region.load_acquire32(OFF_WRITE_POS);
            if available_frames(wp, c.cursor, c.cap_frames) > 0 {
                self.core.set_stream_active(c.id, true);
            }
        }
        if self.core.should_run_hw() {
            if !self.core.is_hw_running() {
                self.start_hw();
            }
        } else if self.core.is_hw_running() {
            self.stop_hw();
        }
    }

    /// Pull available PCM frames from each live playback client ring (decoding
    /// `S16LE`/`S24LE`/`F32LE`, remixing channels, and resampling to HW rate),
    /// mix with `mix_s16le`, write into the hardware playback ring, signal
    /// clients with free ring space, and stop HW DMA after 2 empty periods.
    fn mix_periods_into_hw(&mut self, priming: bool) {
        self.reap_revoked();
        if !priming && !self.core.has_playback_streams() {
            if !self.core.should_run_hw() {
                self.stop_hw();
            }
            return;
        }

        let Some(hw) = &mut self.hw else { return };
        let hw_region = hw.ring.shared();
        let hw_read = hw_region.load_acquire32(OFF_READ_POS);
        if hw.write_pos.wrapping_sub(hw_read) > hw.cap_frames {
            hw.write_pos = hw_read;
        }
        let queued = available_frames(hw.write_pos, hw_read, hw.cap_frames);
        let free = free_frames(hw.write_pos, hw_read, hw.cap_frames);
        let target_periods = 4;
        let target = hw.period_frames.saturating_mul(target_periods).min(hw.cap_frames);
        let want = target.saturating_sub(queued).min(free);
        let periods = (want / hw.period_frames).min(4);
        if periods == 0 {
            return;
        }

        let period_frames = hw.period_frames;
        let hw_channels = hw.channels;
        let hw_format = hw.format;
        let hw_fb = hw.frame_bytes;
        let hw_cap = hw.cap_frames;
        let period_samples = period_frames as usize * hw_channels as usize;
        let hw_period_bytes = period_frames as usize * hw_fb;
        self.scratch.ensure_playback_geometry(period_frames, hw_channels, hw_fb);

        let mut wake_client = [false; MAX_STREAMS];
        let mut stop_after = false;

        for _ in 0..periods {
            let mut had_audio = false;
            let mut active_len = [0usize; MAX_STREAMS];
            let mut active_vol = [100u32; MAX_STREAMS];
            let mut active_mute = [false; MAX_STREAMS];
            let client_count = self.clients.len().min(MAX_STREAMS);

            for ci in 0..client_count {
                let c = &mut self.clients[ci];
                if c.is_capture || !c.is_alive() {
                    continue;
                }
                let Some(slot) = self.core.stream(c.id) else { continue };
                active_vol[ci] = slot.volume_pct;
                active_mute[ci] = slot.muted;

                let region = c.mapped.region();
                let wp = region.load_acquire32(OFF_WRITE_POS);
                let avail = available_frames(wp, c.cursor, c.cap_frames);
                if avail == 0 {
                    continue;
                }

                let need = c.resampler.input_frames_for(period_frames as usize);
                let max_buf_frames = self.scratch.client_raw.len() / c.frame_bytes.max(1);
                let take = (avail as usize).min(need).min(max_buf_frames) as u32;
                if take == 0 {
                    continue;
                }

                if let Some((o1, l1, o2, l2)) = frame_spans(c.cursor, take, c.cap_frames, c.frame_bytes) {
                    let total_bytes = l1 + l2;
                    if l1 > 0 {
                        region.read_bytes(o1, &mut self.scratch.client_raw[..l1]);
                    }
                    if l2 > 0 {
                        region.read_bytes(o2, &mut self.scratch.client_raw[l1..total_bytes]);
                    }
                    let decoded_samples =
                        decode_client_pcm(&self.scratch.client_raw[..total_bytes], c.format, &mut self.scratch.client_decoded);
                    let remixed_frames = remix_channels(
                        &self.scratch.client_decoded[..decoded_samples],
                        c.channels as usize,
                        &mut self.scratch.client_remixed,
                        hw_channels as usize,
                    );
                    let remixed_samples = remixed_frames * hw_channels as usize;
                    let (consumed_frames, produced_frames) = c
                        .resampler
                        .process(&self.scratch.client_remixed[..remixed_samples], &mut self.scratch.client_pcm[ci][..period_samples]);

                    if consumed_frames > 0 {
                        c.cursor = c.cursor.wrapping_add(consumed_frames as u32);
                        region.store_release32(OFF_READ_POS, c.cursor);
                        self.core.record_stream_frames(c.id, consumed_frames as u64);
                        wake_client[ci] = true;
                    }
                    if produced_frames > 0 {
                        active_len[ci] = produced_frames * hw_channels as usize;
                        had_audio = true;
                        self.core.set_stream_active(c.id, true);
                    }
                }
            }

            let mut inputs: [(&[i16], u32, bool); MAX_STREAMS] = [(&[], 0, true); MAX_STREAMS];
            let mut n_inputs = 0usize;
            for ci in 0..client_count {
                let len = active_len[ci];
                if len > 0 {
                    inputs[n_inputs] = (&self.scratch.client_pcm[ci][..len], active_vol[ci], active_mute[ci]);
                    n_inputs += 1;
                }
            }

            mix_s16le(
                &mut self.scratch.mix_out[..period_samples],
                &inputs[..n_inputs],
                self.core.master_volume_pct(),
                self.core.master_muted(),
            );
            let encoded =
                encode_samples_to_hw(&self.scratch.mix_out[..period_samples], hw_format, &mut self.scratch.hw_raw[..hw_period_bytes]);
            if encoded == hw_period_bytes
                && let Some(hw) = &mut self.hw
                && let Some((o1, l1, o2, l2)) = frame_spans(hw.write_pos, period_frames, hw_cap, hw_fb)
            {
                let hreg = hw.ring.shared();
                if l1 > 0 {
                    hreg.write_bytes(o1, &self.scratch.hw_raw[..l1]);
                }
                if l2 > 0 {
                    hreg.write_bytes(o2, &self.scratch.hw_raw[l1..l1 + l2]);
                }
                hw.write_pos = hw.write_pos.wrapping_add(period_frames);
                hreg.store_release32(OFF_WRITE_POS, hw.write_pos);
            }

            if !priming {
                if !self.core.record_mix_period(u64::from(period_frames), had_audio, 0) {
                    stop_after = true;
                    break;
                }
            } else if had_audio {
                self.core.record_mix_period(u64::from(period_frames), true, 0);
            }
        }

        for (ci, c) in self.clients.iter().enumerate() {
            if c.is_capture || !c.is_alive() {
                continue;
            }
            let region = c.mapped.region();
            if region.load_acquire32(OFF_WAKE_FLAGS) & 1 == 0 {
                continue;
            }
            let wp = region.load_acquire32(OFF_WRITE_POS);
            let min_space = c.resampler.input_frames_for(period_frames as usize).min(c.cap_frames as usize) as u32;
            let has_space = free_frames(wp, c.cursor, c.cap_frames) >= min_space.max(1);
            if (ci < MAX_STREAMS && wake_client[ci]) || has_space {
                let _ = sys::signal(c.events.cap());
            }
        }

        self.reap_revoked();
        if stop_after || (!priming && !self.core.should_run_hw()) {
            self.stop_hw();
        }
    }

    /// Drain newly captured hardware PCM periods from `self.hw_cap`, convert &
    /// resample into every live capture client ring, and signal client `events`.
    fn drain_capture_from_hw(&mut self) {
        self.reap_revoked();
        if !self.core.has_capture_streams() {
            self.stop_hw_capture();
            return;
        }
        let Some(hc) = &mut self.hw_cap else { return };
        let hw_region = hc.ring.shared();
        let hw_write = hw_region.load_acquire32(OFF_WRITE_POS);
        let avail = available_frames(hw_write, hc.read_pos, hc.cap_frames);
        if avail < hc.period_frames {
            return;
        }

        let period_frames = hc.period_frames;
        let hw_channels = hc.channels;
        let hw_format = hc.format;
        let hw_fb = hc.frame_bytes;
        let hw_cap = hc.cap_frames;
        let periods = (avail / period_frames).min(4);
        let input_muted = self.core.input_muted();
        self.scratch.ensure_capture_geometry(period_frames, hw_channels, hw_fb);

        for _ in 0..periods {
            let Some(hc) = &mut self.hw_cap else { break };
            let Some((o1, l1, o2, l2)) = frame_spans(hc.read_pos, period_frames, hw_cap, hw_fb) else {
                break;
            };
            let total_bytes = l1 + l2;
            let hreg = hc.ring.shared();
            if l1 > 0 {
                hreg.read_bytes(o1, &mut self.scratch.cap_hw_raw[..l1]);
            }
            if l2 > 0 {
                hreg.read_bytes(o2, &mut self.scratch.cap_hw_raw[l1..total_bytes]);
            }
            hc.read_pos = hc.read_pos.wrapping_add(period_frames);
            hreg.store_release32(OFF_READ_POS, hc.read_pos);

            let hw_samples = period_frames as usize * hw_channels as usize;
            if input_muted {
                self.scratch.cap_hw_pcm[..hw_samples].fill(0);
            } else {
                let decoded =
                    decode_hw_to_s16le(&self.scratch.cap_hw_raw[..total_bytes], hw_format, &mut self.scratch.cap_hw_pcm[..hw_samples]);
                if decoded < hw_samples {
                    self.scratch.cap_hw_pcm[decoded..hw_samples].fill(0);
                }
            }

            let client_count = self.clients.len();
            for ci in 0..client_count {
                let c = &mut self.clients[ci];
                if !c.is_capture || !c.is_alive() {
                    continue;
                }
                let (_consumed, out_frames) = c.resampler.process(&self.scratch.cap_hw_pcm[..hw_samples], &mut self.scratch.cap_resampled);
                if out_frames == 0 {
                    continue;
                }
                let resampled_samples = out_frames * hw_channels as usize;
                let remixed_frames = remix_channels(
                    &self.scratch.cap_resampled[..resampled_samples],
                    hw_channels as usize,
                    &mut self.scratch.cap_remixed,
                    c.channels as usize,
                );
                if remixed_frames == 0 {
                    continue;
                }

                let region = c.mapped.region();
                let rp = region.load_acquire32(OFF_READ_POS);
                let free = free_frames(c.cursor, rp, c.cap_frames) as usize;
                let write_frames = remixed_frames.min(free);
                if write_frames == 0 {
                    continue;
                }
                let write_samples = write_frames * c.channels as usize;
                let encoded_bytes =
                    encode_client_pcm(&self.scratch.cap_remixed[..write_samples], c.format, &mut self.scratch.cap_client_raw);
                if let Some((co1, cl1, co2, cl2)) = frame_spans(c.cursor, write_frames as u32, c.cap_frames, c.frame_bytes)
                    && cl1 + cl2 == encoded_bytes
                {
                    if cl1 > 0 {
                        region.write_bytes(co1, &self.scratch.cap_client_raw[..cl1]);
                    }
                    if cl2 > 0 {
                        region.write_bytes(co2, &self.scratch.cap_client_raw[cl1..encoded_bytes]);
                    }
                    c.cursor = c.cursor.wrapping_add(write_frames as u32);
                    region.store_release32(OFF_WRITE_POS, c.cursor);
                    self.core.record_stream_frames(c.id, write_frames as u64);
                    if region.load_acquire32(OFF_WAKE_FLAGS) & 1 != 0 {
                        let _ = sys::signal(c.events.cap());
                    }
                }
            }
        }
    }

    /// Answer `list_outputs` directly so `OutputInfo<'_>` can borrow dynamic
    /// output names from `self.core.outputs()`.
    fn answer_list_outputs(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        if let Err(e) = ListOutputsRequest::decode_message(request, caps) {
            return status_reply(reply, reply_caps, ListOutputsRequest::ORDINAL, mixer::VERSION, refusal(e));
        }
        let items: Vec<OutputInfo<'_>> = self
            .core
            .outputs()
            .iter()
            .map(|o| OutputInfo {
                id: o.id,
                name: o.name.as_str(),
                sample_rate_hz: o.sample_rate_hz,
                channels: o.channels,
                active: o.active,
            })
            .collect();
        let rep = ListOutputsReply {
            outputs: Array::new(&items),
            master_volume_pct: self.core.master_volume_pct(),
            muted: self.core.master_muted(),
        };
        match rep.encode_message(reply, reply_caps) {
            Ok(n) => n,
            Err(_) => status_reply(reply, reply_caps, ListOutputsRequest::ORDINAL, mixer::VERSION, Status::ReplyTooLarge),
        }
    }

    /// Answer `list_inputs` directly so `InputInfo<'_>` can borrow dynamic
    /// capture input names from `self.core.inputs()`.
    fn answer_list_inputs(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        if let Err(e) = ListInputsRequest::decode_message(request, caps) {
            return status_reply(reply, reply_caps, ListInputsRequest::ORDINAL, mixer::VERSION, refusal(e));
        }
        let muted = self.core.input_muted();
        let items: Vec<InputInfo<'_>> = self
            .core
            .inputs()
            .iter()
            .map(|i| InputInfo {
                id: i.id,
                name: i.name.as_str(),
                sample_rate_hz: i.sample_rate_hz,
                channels: i.channels,
                active: i.active,
                muted,
            })
            .collect();
        let rep = ListInputsReply { inputs: Array::new(&items), muted };
        match rep.encode_message(reply, reply_caps) {
            Ok(n) => n,
            Err(_) => status_reply(reply, reply_caps, ListInputsRequest::ORDINAL, mixer::VERSION, Status::ReplyTooLarge),
        }
    }

    /// Validate a client-lent ring and notification capability pair and map the ring.
    fn map_client_ring(
        ring: &Handle,
        events: &Handle,
        channels: u32,
        format: SampleFormat,
        min_frames: u32,
    ) -> Result<(mem::Lent, u32, usize), Error> {
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let bits = match sys::inspect_slot(slots::SPACE, ring.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Frame && s.bits >= MIN_RING_BITS && s.bits <= MAX_RING_BITS && s.rights.has(rw) => s.bits,
            _ => return Err(Error::BadMemory),
        };
        match sys::inspect_slot(slots::SPACE, events.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE) => {}
            _ => return Err(Error::BadMemory),
        }
        let hw_fmt = sample_format_to_hw(format).ok_or(Error::UnsupportedFormat)?;
        let fb = client_frame_bytes(channels, format).ok_or(Error::UnsupportedFormat)?;
        let ring_bytes = 1usize.checked_shl(u32::from(bits)).ok_or(Error::BadMemory)?;
        let cap_frames = ring_capacity_frames(ring_bytes, channels, hw_fmt).ok_or(Error::BadMemory)?;
        if cap_frames < min_frames.max(1) {
            return Err(Error::BadMemory);
        }
        let mapped = mem::Lent::map(ring.cap(), bits, rw).map_err(|_| Error::BadMemory)?;
        mapped.region().store_release32(OFF_CAPACITY, cap_frames);
        Ok((mapped, cap_frames, fb))
    }

    /// Clean shutdown on `silica_rt::END`: stop hardware DMA and exit 0.
    fn shutdown(&mut self) -> ! {
        self.stop_hw();
        self.stop_hw_capture();
        self.hw = None;
        self.hw_cap = None;
        self.clients.clear();
        self.delegations.clear();
        silica_rt::exit(0)
    }
}

impl mixer::Server<Handle> for AudioService {
    fn open_playback<'a>(&'a mut self, label: &'a str, ring: Handle, events: Handle) -> Result<OpenPlaybackReply, Error> {
        self.reap_revoked();
        if self.hw.is_none() && !self.pending_recovery {
            self.refresh_and_attach_devices();
            if self.hw.is_none() && self.core.outputs().is_empty() {
                return Err(Error::NoDevice);
            }
        }

        let (sample_rate_hz, channels, period_frames) = self.core.active_geometry();
        let (mapped, cap_frames, fb) = Self::map_client_ring(&ring, &events, channels, SampleFormat::S16le, period_frames)?;
        let read_pos = mapped.region().load_acquire32(OFF_READ_POS);
        let ring_notice = watch_gone(ring.cap(), SIG_GRANT_REVOKED);

        let stream_id = self.core.open_stream_v2(self.caller_badge, false, label, sample_rate_hz, channels, SampleFormat::S16le)?;
        self.clients.push(ClientStream {
            id: stream_id,
            is_capture: false,
            ring,
            _ring_notice: ring_notice,
            events,
            mapped,
            cap_frames,
            sample_rate_hz,
            channels,
            format: SampleFormat::S16le,
            frame_bytes: fb,
            cursor: read_pos,
            resampler: StreamResampler::new(sample_rate_hz, sample_rate_hz, channels as usize),
        });

        if self.core.should_run_hw() && !self.core.is_hw_running() {
            self.start_hw();
        }

        Ok(OpenPlaybackReply { stream_id, sample_rate_hz, channels, period_frames })
    }

    fn open_playback_v2<'a>(
        &'a mut self,
        label: &'a str,
        sample_rate_hz: u32,
        channels: u32,
        format: SampleFormat,
        ring: Handle,
        events: Handle,
    ) -> Result<OpenPlaybackV2Reply<Handle>, Error> {
        self.reap_revoked();
        if self.hw.is_none() && !self.pending_recovery {
            self.refresh_and_attach_devices();
            if self.hw.is_none() && self.core.outputs().is_empty() {
                return Err(Error::NoDevice);
            }
        }

        let (hw_sample_rate_hz, hw_channels, period_frames) = self.core.active_geometry();
        let min_frames = (((u64::from(period_frames) * u64::from(sample_rate_hz)) / u64::from(hw_sample_rate_hz.max(1))) as u32).max(16);
        let (mapped, cap_frames, fb) = Self::map_client_ring(&ring, &events, channels, format, min_frames)?;
        let read_pos = mapped.region().load_acquire32(OFF_READ_POS);
        let wake = lend(slots::EVENTS, Rights::WRITE, SIG_CLIENT_DATA).ok_or(Error::TooManyStreams)?;
        let ring_notice = watch_gone(ring.cap(), SIG_GRANT_REVOKED);

        let stream_id = self.core.open_stream_v2(self.caller_badge, false, label, sample_rate_hz, channels, format)?;
        self.clients.push(ClientStream {
            id: stream_id,
            is_capture: false,
            ring,
            _ring_notice: ring_notice,
            events,
            mapped,
            cap_frames,
            sample_rate_hz,
            channels,
            format,
            frame_bytes: fb,
            cursor: read_pos,
            resampler: StreamResampler::new(sample_rate_hz, hw_sample_rate_hz, hw_channels as usize),
        });

        if self.core.should_run_hw() && !self.core.is_hw_running() {
            self.start_hw();
        }

        Ok(OpenPlaybackV2Reply { stream_id, wake, hw_sample_rate_hz, hw_channels, period_frames })
    }

    fn open_capture<'a>(
        &'a mut self,
        label: &'a str,
        sample_rate_hz: u32,
        channels: u32,
        format: SampleFormat,
        ring: Handle,
        events: Handle,
    ) -> Result<OpenCaptureReply<Handle>, Error> {
        self.reap_revoked();
        self.refresh_devices();
        self.ensure_hw_capture_attached();
        if self.hw_cap.is_none() && self.core.inputs().is_empty() {
            return Err(Error::NoDevice);
        }

        let (hw_sample_rate_hz, hw_channels, period_frames) = self.core.active_capture_geometry();
        let min_frames = (((u64::from(period_frames) * u64::from(sample_rate_hz)) / u64::from(hw_sample_rate_hz.max(1))) as u32).max(16);
        let (mapped, cap_frames, fb) = Self::map_client_ring(&ring, &events, channels, format, min_frames)?;
        let write_pos = mapped.region().load_acquire32(OFF_WRITE_POS);
        let wake = lend(slots::EVENTS, Rights::WRITE, SIG_CLIENT_DATA).ok_or(Error::TooManyStreams)?;
        let ring_notice = watch_gone(ring.cap(), SIG_GRANT_REVOKED);

        let stream_id = self.core.open_stream_v2(self.caller_badge, true, label, sample_rate_hz, channels, format)?;
        self.clients.push(ClientStream {
            id: stream_id,
            is_capture: true,
            ring,
            _ring_notice: ring_notice,
            events,
            mapped,
            cap_frames,
            sample_rate_hz,
            channels,
            format,
            frame_bytes: fb,
            cursor: write_pos,
            resampler: StreamResampler::new(hw_sample_rate_hz, sample_rate_hz, hw_channels as usize),
        });

        self.ensure_hw_capture_attached();
        if self.core.should_run_hw_capture() && !self.core.is_hw_capture_running() {
            self.start_hw_capture();
        }

        Ok(OpenCaptureReply { stream_id, wake, hw_sample_rate_hz, hw_channels, period_frames })
    }

    fn close_stream(&mut self, stream_id: u32) -> Result<CloseStreamReply, Error> {
        self.reap_revoked();
        let has_control = (self.caller_scopes & scope::MIXER_CONTROL) != 0;
        self.core.close_stream(stream_id, self.caller_badge, has_control)?;
        if let Some(pos) = self.clients.iter().position(|c| c.id == stream_id) {
            self.clients.remove(pos);
        }
        if !self.core.should_run_hw() && self.core.is_hw_running() {
            self.stop_hw();
        }
        if !self.core.should_run_hw_capture() && self.core.is_hw_capture_running() {
            self.stop_hw_capture();
        }
        Ok(CloseStreamReply {})
    }

    fn set_stream_volume(&mut self, stream_id: u32, volume_pct: u32, muted: bool) -> Result<SetStreamVolumeReply, Error> {
        self.reap_revoked();
        let has_control = (self.caller_scopes & scope::MIXER_CONTROL) != 0;
        self.core.set_stream_volume(stream_id, self.caller_badge, has_control, volume_pct, muted)?;
        self.sync_playback_state();
        Ok(SetStreamVolumeReply {})
    }

    fn list_outputs<'a>(&'a mut self) -> ListOutputsReply<'a> {
        ListOutputsReply { outputs: Array::new(&[]), master_volume_pct: self.core.master_volume_pct(), muted: self.core.master_muted() }
    }

    fn select_output(&mut self, output_id: u32) -> Result<SelectOutputReply, Error> {
        if self.core.select_output(output_id).is_err() {
            self.refresh_devices();
            self.core.select_output(output_id)?;
        }
        let already_attached = self.hw.as_ref().is_some_and(|hw| hw.id == output_id);
        if !already_attached {
            self.stop_hw();
            self.hw = None;
            self.core.set_hw_open(false);
            let name = self.core.active_output().map(|o| o.name.clone()).unwrap_or_default();
            match self.open_hw_device(output_id, &name) {
                Ok(hw) => {
                    self.hw = Some(hw);
                    self.core.set_hw_open(true);
                    self.pending_recovery = false;
                    self.sync_playback_state();
                }
                Err(()) => return Err(Error::Hardware),
            }
        }
        self.device_watchers.retain(|h| sys::signal(h.cap()).is_ok());
        Ok(SelectOutputReply {})
    }

    fn set_master_volume(&mut self, volume_pct: u32, muted: bool) -> Result<SetMasterVolumeReply, Error> {
        self.core.set_master_volume(volume_pct, muted);
        Ok(SetMasterVolumeReply {})
    }

    fn stats(&mut self) -> StatsReply {
        self.reap_revoked();
        if self.core.is_hw_running() {
            self.sync_hw_underruns();
        }
        StatsReply { stats: self.core.stats() }
    }

    fn list_inputs<'a>(&'a mut self) -> ListInputsReply<'a> {
        ListInputsReply { inputs: Array::new(&[]), muted: self.core.input_muted() }
    }

    fn select_input(&mut self, input_id: u32) -> Result<SelectInputReply, Error> {
        if self.core.select_input(input_id).is_err() {
            self.refresh_devices();
            self.core.select_input(input_id)?;
        }
        let already_attached = self.hw_cap.as_ref().is_some_and(|hc| hc.id == input_id);
        if !already_attached {
            self.stop_hw_capture();
            self.hw_cap = None;
            self.core.set_hw_capture_open(false);
            if self.core.has_capture_streams() {
                let name = self.core.active_input().map(|i| i.name.clone()).unwrap_or_default();
                match self.open_hw_capture_device(input_id, &name) {
                    Ok(hc) => {
                        let hw_rate = hc.sample_rate_hz;
                        for c in &mut self.clients {
                            if c.is_capture {
                                c.resampler = StreamResampler::new(hw_rate, c.sample_rate_hz, hc.channels as usize);
                            }
                        }
                        self.hw_cap = Some(hc);
                        self.core.set_hw_capture_open(true);
                        if self.core.should_run_hw_capture() {
                            self.start_hw_capture();
                        }
                    }
                    Err(()) => return Err(Error::Hardware),
                }
            }
        }
        Ok(SelectInputReply {})
    }

    fn stream_clock(&mut self, stream_id: u32) -> Result<StreamClockReply, Error> {
        self.reap_revoked();
        let has_control = (self.caller_scopes & scope::MIXER_CONTROL) != 0;
        let is_capture = self.core.stream(stream_id).is_some_and(|s| s.is_capture);
        let (hw_latency, hw_rate) = if is_capture {
            match &self.hw_cap {
                Some(hc) => {
                    let wp = hc.ring.shared().load_acquire32(OFF_WRITE_POS);
                    (available_frames(wp, hc.read_pos, hc.cap_frames).saturating_add(hc.period_frames), hc.sample_rate_hz)
                }
                None => (0, DEFAULT_SAMPLE_RATE),
            }
        } else {
            match &self.hw {
                Some(hw) => {
                    let rp = hw.ring.shared().load_acquire32(OFF_READ_POS);
                    (available_frames(hw.write_pos, rp, hw.cap_frames), hw.sample_rate_hz)
                }
                None => (0, DEFAULT_SAMPLE_RATE),
            }
        };
        let clock = self.core.stream_clock(stream_id, self.caller_badge, has_control, hw_latency, hw_rate)?;
        Ok(StreamClockReply { clock })
    }

    fn delegate(&mut self, scopes: u64, watch: Handle) -> Result<DelegateReply<Handle>, Error> {
        self.reap_revoked();
        let allowed = scope::MIXER_PLAY | scope::MIXER_CAPTURE | scope::MIXER_CONTROL;
        if scopes == 0 || (scopes & !allowed) != 0 || (scopes & !self.caller_scopes) != 0 {
            return Err(Error::Refused);
        }
        match sys::inspect_slot(slots::SPACE, watch.cap().0) {
            Ok(Some(s)) if s.ty == ObjectType::Notification => {}
            _ => return Err(Error::BadMemory),
        }
        let del_id = self.core.create_delegation(scopes)?;
        let badge = delegated_badge(del_id, scopes);
        let rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
        let Some(mixer) = lend(ENDPOINT, rights, badge) else {
            let _ = self.core.revoke_delegation(del_id);
            return Err(Error::TooManyStreams);
        };
        let notice = watch_gone(watch.cap(), SIG_GRANT_REVOKED);
        self.delegations.push(DelegationWatch { id: del_id, watch, _notice: notice });
        Ok(DelegateReply { mixer })
    }

    fn set_input_mute(&mut self, muted: bool) -> Result<SetInputMuteReply, Error> {
        self.core.set_input_mute(muted);
        Ok(SetInputMuteReply {})
    }

    fn watch_devices(&mut self, note: Handle) -> Result<WatchDevicesReply, Error> {
        let info = sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE)) {
            return Err(Error::BadMemory);
        }
        if self.device_watchers.len() >= 32 {
            self.device_watchers.retain(|h| sys::inspect_slot(slots::SPACE, h.cap().0).ok().flatten().is_some());
        }
        if self.device_watchers.len() >= 32 {
            return Err(Error::TooManyStreams);
        }
        self.device_watchers.push(note);
        Ok(WatchDevicesReply {})
    }

    fn set_period_frames(&mut self, stream_id: u32, period_frames: u32) -> Result<SetPeriodFramesReply, Error> {
        if !(128..=2048).contains(&period_frames) {
            return Err(Error::UnsupportedFormat);
        }
        let has_control = (self.caller_scopes & scope::MIXER_CONTROL) != 0;
        let _ = self.core.stream_clock(stream_id, self.caller_badge, has_control, 0, DEFAULT_SAMPLE_RATE)?;
        self.requested_period_frames = period_frames;
        let actual = self.hw.as_ref().map_or(self.requested_period_frames, |h| h.period_frames.min(self.requested_period_frames).max(128));
        Ok(SetPeriodFramesReply { actual_period_frames: actual })
    }
}

impl Events for AudioService {
    fn call(
        &mut self,
        badge: u64,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut dyn ReplyBuf,
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.reap_revoked();
        self.caller_badge = badge;
        self.caller_scopes = scope::of(badge);
        if !self.core.is_caller_live(badge) {
            let ord = Header::decode(request).map_or(0, |h| h.ordinal);
            return status_reply(reply.buf(), reply_caps, ord, mixer::VERSION, Status::PermissionDenied);
        }
        if let Ok(h) = Header::decode(request)
            && !h.reply
        {
            if h.ordinal == ListOutputsRequest::ORDINAL {
                return self.answer_list_outputs(request, caps, reply.buf(), reply_caps);
            }
            if h.ordinal == ListInputsRequest::ORDINAL {
                return self.answer_list_inputs(request, caps, reply.buf(), reply_caps);
            }
        }
        mixer::dispatch_scoped(self, Caller::new(self.caller_scopes), request, caps, reply, reply_caps)
    }

    fn signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.shutdown();
        }
        if bits & SIG_GRANT_REVOKED != 0 {
            self.reap_revoked();
        }
        if bits & SIG_DEVMGR_RESTART != 0 {
            self.register_watch();
            self.refresh_and_attach_devices();
        }
        if bits & SIG_DEVICE_GONE != 0 {
            self.handle_device_gone();
        }
        if bits & SIG_CAPTURE_DEVICE_GONE != 0 {
            self.handle_capture_device_gone();
        }
        if bits & SIG_DEVICES_CHANGED != 0 {
            self.refresh_and_attach_devices();
            self.device_watchers.retain(|h| sys::signal(h.cap()).is_ok());
        }
        if bits & SIG_CLIENT_DATA != 0 {
            self.sync_playback_state();
            if self.core.is_hw_running() {
                self.mix_periods_into_hw(false);
            }
        }
        if bits & SIG_HW_PERIOD != 0 && self.core.is_hw_running() {
            self.mix_periods_into_hw(false);
        }
        if bits & SIG_HW_CAPTURE_PERIOD != 0 && self.core.is_hw_capture_running() {
            self.drain_capture_from_hw();
        }
    }

    fn deadline(&self) -> Option<u64> {
        None
    }

    fn timer(&mut self) {
        if !self.core.should_run_hw() && !self.core.should_run_hw_capture() {
            self.core.note_idle_wakeup();
        }
    }
}

fn main(_info: &'static ProcessInfo) -> i64 {
    let devices = manager::Client::<Channel, Handle>::from(Channel::new(DEVICES));
    let mut service = AudioService::new(devices);
    service.register_watch();
    service.refresh_and_attach_devices();
    if service.hw.is_none() {
        println!("audiod: no audio output yet; watching device manager");
    }
    serve_events(ENDPOINT, slots::EVENTS, &mut service)
}
