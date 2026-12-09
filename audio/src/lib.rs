//! Shared audio device class helpers (`silica.audio.Device` v1).
//!
//! Defines the shared-memory PCM ring layout and checked geometry helpers
//! shared by Intel HDA (`drivers/hda`), `drivers/virtio-sound`, and `audiod`.
//!
//! Ring layout inside a client-lent `Frame` (`>= MIN_RING_BYTES`, power of two):
//! - Bytes `0..64`: control header (`u32` LE):
//!   - offset `0`: `write_pos` (frames written by producer, monotonic wrapping u32)
//!   - offset `4`: `read_pos` (frames consumed by consumer, monotonic wrapping u32)
//!   - offset `8`: `wake_flags` (bit 0 = producer/client wants period wakeup)
//!   - offset `12`: `capacity_frames` (number of PCM frames in data region)
//! - Bytes `64..`: interleaved PCM sample ring (`capacity_frames * frame_bytes`).
#![no_std]
#![forbid(unsafe_code)]

pub use silica_protocols::audio::device as protocol;

/// Byte size of the audio ring control header (cache-line aligned).
pub const HEADER_BYTES: usize = 64;
/// Minimum lent frame size for a PCM ring (16 KiB = 4 pages).
pub const MIN_RING_BITS: u8 = 14;
/// Minimum lent frame size in bytes.
pub const MIN_RING_BYTES: usize = 1 << MIN_RING_BITS;

/// Header field byte offsets inside the shared PCM ring frame.
pub const OFF_WRITE_POS: usize = 0;
pub const OFF_READ_POS: usize = 4;
pub const OFF_WAKE_FLAGS: usize = 8;
pub const OFF_CAPACITY: usize = 12;

/// Direction bitmask flags for [`protocol::Info::directions`].
pub const DIR_PLAYBACK: u32 = 1 << 0;
pub const DIR_CAPTURE: u32 = 1 << 1;

/// Bytes per single channel sample for `format`.
pub const fn sample_bytes(format: protocol::Format) -> Option<usize> {
    match format {
        protocol::Format::PcmS16le => Some(2),
        protocol::Format::PcmS24le | protocol::Format::PcmF32le => Some(4),
        _ => None,
    }
}

/// Bytes per interleaved audio frame (`channels * sample_bytes`), checked.
pub const fn frame_bytes(channels: u32, format: protocol::Format) -> Option<usize> {
    if channels == 0 || channels > 8 {
        return None;
    }
    let Some(sb) = sample_bytes(format) else { return None };
    (channels as usize).checked_mul(sb)
}

/// Capacity in PCM frames that fit in a `ring_bytes` lent frame after the header.
pub const fn ring_capacity_frames(ring_bytes: usize, channels: u32, format: protocol::Format) -> Option<u32> {
    if ring_bytes < MIN_RING_BYTES {
        return None;
    }
    let Some(fb) = frame_bytes(channels, format) else { return None };
    let usable = ring_bytes - HEADER_BYTES;
    let frames = usable / fb;
    if frames == 0 || frames > u32::MAX as usize { None } else { Some(frames as u32) }
}

/// Available unread frames in the ring given monotonic `write_pos`, `read_pos`,
/// and `capacity_frames`. Returns `0` if the untrusted producer moved pointers
/// past `capacity_frames` (fail-closed, never panics or over-reads).
pub const fn available_frames(write_pos: u32, read_pos: u32, capacity_frames: u32) -> u32 {
    let diff = write_pos.wrapping_sub(read_pos);
    if diff > capacity_frames { 0 } else { diff }
}

/// Free writable frames remaining in the ring.
pub const fn free_frames(write_pos: u32, read_pos: u32, capacity_frames: u32) -> u32 {
    let diff = write_pos.wrapping_sub(read_pos);
    capacity_frames.saturating_sub(diff)
}

/// Byte spans `(first_offset, first_len, second_offset, second_len)` inside the
/// ring frame for `count` frames starting at `pos` (handling wrap-around).
pub const fn frame_spans(pos: u32, count: u32, capacity_frames: u32, fb: usize) -> Option<(usize, usize, usize, usize)> {
    if capacity_frames == 0 || fb == 0 || count > capacity_frames {
        return None;
    }
    let start = (pos % capacity_frames) as usize;
    let count = count as usize;
    let cap = capacity_frames as usize;
    let first_frames = if start + count <= cap { count } else { cap - start };
    let second_frames = count - first_frames;
    let off1 = HEADER_BYTES + start * fb;
    let len1 = first_frames * fb;
    let off2 = HEADER_BYTES;
    let len2 = second_frames * fb;
    Some((off1, len1, off2, len2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stereo_s16le_capacity_and_spans_wrap_cleanly() {
        let fb = frame_bytes(2, protocol::Format::PcmS16le).unwrap();
        assert_eq!(fb, 4);
        let cap = ring_capacity_frames(MIN_RING_BYTES, 2, protocol::Format::PcmS16le).unwrap();
        assert_eq!(cap, ((16384 - 64) / 4) as u32);
        // Wrap around the tail of the ring.
        let (o1, l1, o2, l2) = frame_spans(cap - 10, 25, cap, fb).unwrap();
        assert_eq!((o1, l1), (HEADER_BYTES + (cap as usize - 10) * 4, 40));
        assert_eq!((o2, l2), (HEADER_BYTES, 60));
    }

    #[test]
    fn hostile_ring_pointers_fail_closed() {
        assert_eq!(available_frames(100, 10, 64), 0);
        assert_eq!(free_frames(100, 10, 64), 0);
        // Monotonic wrap across u32::MAX works properly.
        assert_eq!(available_frames(5, u32::MAX - 4, 64), 10);
        assert_eq!(free_frames(5, u32::MAX - 4, 64), 54);
        assert_eq!(frame_spans(0, 65, 64, 4), None);
        assert_eq!(frame_bytes(0, protocol::Format::PcmS16le), None);
        assert_eq!(ring_capacity_frames(4096, 2, protocol::Format::PcmS16le), None);
    }
}
