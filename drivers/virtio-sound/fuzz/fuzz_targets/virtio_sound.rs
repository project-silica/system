//! Untrusted Virtio-Sound device wire messages (`DeviceConfig`, `Hdr`,
//! `Event`, `QueryInfo`, `PcmHdr`, `PcmInfo`, `PcmSetParams`, `PcmXfer`,
//! `PcmStatus`, `R_PCM_INFO` control responses) and hostile client PCM rings:
//! decoders, negotiation, and bulk period transfers never panic or access out
//! of bounds.
#![no_main]
#![forbid(unsafe_code)]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use virtio_sound::silica_audio::protocol::{Direction, Format};
use virtio_sound::silica_audio::{
    MIN_RING_BYTES, OFF_CAPACITY, OFF_READ_POS, OFF_WAKE_FLAGS, OFF_WRITE_POS, ring_capacity_frames,
};
use virtio_sound::{
    ByteMem, D_INPUT, D_OUTPUT, DeviceConfig, Event, Hdr, HwPcmState, MAX_STREAMS, PCM_STATUS_SIZE, PERIOD_COUNT, PERIOD_DMA_BITS,
    PERIOD_STRIDE_BYTES, PcmHdr, PcmInfo, PcmSetParams, PcmStatus, PcmXfer, QueryInfo, RingMem, StreamScheduler,
    decode_pcm_info_response, negotiate_streams,
};

struct FuzzMem(RefCell<Vec<u8>>);

impl FuzzMem {
    fn new(size: usize) -> Self {
        Self(RefCell::new(vec![0u8; size]))
    }

    fn write_u32(&self, off: usize, v: u32) {
        if off + 4 <= self.0.borrow().len() {
            self.0.borrow_mut()[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

impl ByteMem for FuzzMem {
    fn len(&self) -> usize {
        self.0.borrow().len()
    }

    fn read_u64(&self, offset: usize) -> u64 {
        assert!(offset.is_multiple_of(8));
        let b = self.0.borrow();
        u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
    }

    fn write_u64(&self, offset: usize, value: u64) {
        assert!(offset.is_multiple_of(8));
        let mut b = self.0.borrow_mut();
        b[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn read_bytes(&self, offset: usize, out: &mut [u8]) {
        let b = self.0.borrow();
        out.copy_from_slice(&b[offset..offset + out.len()]);
    }

    fn write_bytes(&self, offset: usize, src: &[u8]) {
        let mut b = self.0.borrow_mut();
        b[offset..offset + src.len()].copy_from_slice(src);
    }
}

impl RingMem for FuzzMem {
    fn load_acquire_u32(&self, offset: usize) -> u32 {
        let b = self.0.borrow();
        u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
    }

    fn store_release_u32(&self, offset: usize, value: u32) {
        self.write_u32(offset, value);
    }
}

fn le32(data: &[u8], off: usize) -> u32 {
    data.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn le64(data: &[u8], off: usize) -> u64 {
    data.get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fuzz_target!(|data: &[u8]| {
    // 1. Untrusted Virtio-Sound device config, headers, eventq records, and status words.
    if let Ok(cfg) = DeviceConfig::decode(data) {
        assert!(cfg.bounded_streams() <= MAX_STREAMS);
        assert_eq!(DeviceConfig::decode(&cfg.encode()), Ok(cfg));
    }
    let _ = Hdr::decode(data);
    let _ = Hdr::decode_status(data);
    if let Ok(evt) = Event::decode(data) {
        assert_eq!(Event::decode(&evt.encode()), Ok(evt));
    }
    let _ = QueryInfo::decode(data);
    let _ = PcmHdr::decode(data);
    let _ = PcmSetParams::decode(data);
    let _ = PcmXfer::decode(data);
    if let Ok(st) = PcmStatus::decode(data) {
        assert!((0x8000..=0x8003).contains(&st.status.raw()));
        assert_eq!(PcmStatus::decode(&st.encode()), Ok(st));
    }
    if let Ok(info) = PcmInfo::decode(data) {
        assert!(info.direction == D_OUTPUT || info.direction == D_INPUT);
        assert!(info.channels_min >= 1 && info.channels_min <= info.channels_max);
        assert_eq!(PcmInfo::decode(&info.encode()), Ok(info));
    }

    // 2. Untrusted R_PCM_INFO control responses and stream negotiation.
    let mut infos = [PcmInfo::default(); 8];
    for count in 0..=infos.len() {
        if let Ok(n) = decode_pcm_info_response(data, &mut infos[..count]) {
            assert_eq!(n, count);
            if let Some(dev) = negotiate_streams(&infos[..n]) {
                assert!(dev.period_bytes > 0 && dev.period_bytes <= PERIOD_STRIDE_BYTES);
                assert!(dev.playback_stream.is_some() || dev.capture_stream.is_some());
                if let Some(id) = dev.playback_stream {
                    assert!((id as usize) < n);
                }
                if let Some(id) = dev.capture_stream {
                    assert!((id as usize) < n);
                }
            }
        }
    }

    // 3. Hostile client ring pointers & device completions on playback and capture schedulers.
    if data.len() >= 32 {
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, Format::PcmS16le).unwrap();
        let ring = FuzzMem::new(MIN_RING_BYTES);
        let periods = FuzzMem::new(1 << PERIOD_DMA_BITS);

        let write_pos = le32(data, 0);
        let read_pos = le32(data, 4);
        let wake_flags = le32(data, 8);
        let hostile_cap = le32(data, 12);
        let init_cursor = le32(data, 16);
        let written_bytes = le32(data, 20);
        let token = le64(data, 24);
        let slot = (data[0] as usize) % (PERIOD_COUNT + 2);

        // Populate ring header with hostile client values and sample payload bytes.
        ring.write_u32(OFF_WRITE_POS, write_pos);
        ring.write_u32(OFF_READ_POS, read_pos);
        ring.write_u32(OFF_WAKE_FLAGS, wake_flags);
        ring.write_u32(OFF_CAPACITY, hostile_cap);
        let payload_len = data.len().min(MIN_RING_BYTES - 64);
        ring.write_bytes(64, &data[..payload_len]);
        let period_len = data.len().min(1920);
        periods.write_bytes(0, &data[..period_len]);

        let mut status_bytes = [0u8; PCM_STATUS_SIZE];
        let copy_st = data.len().min(PCM_STATUS_SIZE);
        status_bytes[..copy_st].copy_from_slice(&data[..copy_st]);

        let _ = StreamScheduler::client_wants_wake(&ring);

        let mut pb = StreamScheduler::new(Direction::Playback, 0, 480, 4, 1920, PERIOD_COUNT);
        if pb.open(cap, init_cursor).is_ok() && pb.begin_start().is_ok() {
            if let Some((s, tok)) = pb.take_free_slot() {
                let rep = pb.fill_playback_period(&ring, &periods, s);
                assert!(rep.frames_copied <= 480);
                let _ = pb.on_completion(tok, written_bytes, &status_bytes);
            }
            let _ = pb.fill_playback_period(&ring, &periods, slot);
            let _ = pb.on_completion(token, written_bytes, &status_bytes);
            pb.note_xrun();
            let _ = pb.stats();
            let _ = pb.begin_stop();
        }

        // 4. Exercise HwPcmState Virtio 1.2 §5.14.6.6 transition invariants.
        for &op in data.iter().take(32) {
            let prev = pb.hw_state();
            let _ = prev.next_teardown_cmd();
            match op % 5 {
                0 => assert_eq!(pb.note_hw_set_params(), prev.can_set_params()),
                1 => assert_eq!(pb.note_hw_prepare(), prev.can_prepare()),
                2 => assert_eq!(pb.note_hw_start(), prev.can_start()),
                3 => assert_eq!(pb.note_hw_stop(), prev.needs_stop()),
                _ => assert_eq!(pb.note_hw_release(), prev.needs_release()),
            }
            if pb.hw_state() == HwPcmState::Stopped {
                assert!(!pb.hw_state().can_set_params());
                assert!(!pb.hw_state().needs_stop());
                assert!(pb.hw_state().needs_release());
            }
        }

        let mut cp = StreamScheduler::new(Direction::Capture, 1, 480, 4, 1920, PERIOD_COUNT);
        if cp.open(cap, init_cursor).is_ok() && cp.begin_start().is_ok() {
            if let Some((s, tok)) = cp.take_free_slot() {
                let dr = cp.drain_capture_period(&ring, &periods, s, written_bytes);
                assert!(dr.frames_written <= dr.frames_received);
                assert!(dr.frames_received <= 480);
                let _ = cp.on_completion(tok, written_bytes, &status_bytes);
            }
            let _ = cp.drain_capture_period(&ring, &periods, slot, written_bytes);
            let _ = cp.on_completion(token, written_bytes, &status_bytes);
            cp.note_xrun();
            let _ = cp.stats();
            let _ = cp.begin_stop();
        }
    }
});
