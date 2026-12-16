#![no_main]

use libfuzzer_sys::fuzz_target;
use uvc::{FrameReassembler, PixelFormat, UvcDescriptor, UvcMode, UvcProbeCommit};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Fuzz USB UVC Configuration Descriptor parser and bandwidth selector.
    if let Some(desc) = UvcDescriptor::parse(data) {
        let req = u32::from(data[0]) * 16;
        let _ = desc.select_alt_for_bandwidth(req);
        if let Some(mode) = desc.modes.first() {
            let probe = UvcProbeCommit::for_mode(mode);
            let enc = probe.encode();
            let _ = UvcProbeCommit::parse(&enc);
        }
    }

    // 2. Fuzz Probe/Commit response parsing on raw bytes.
    let _ = UvcProbeCommit::parse(data);

    // 3. Fuzz UVC payload header parser and frame reassembler across MJPEG, YUY2, NV12.
    let fmt = match data[0] % 3 {
        0 => PixelFormat::Mjpeg,
        1 => PixelFormat::Yuy2,
        _ => PixelFormat::Nv12,
    };
    let mode = UvcMode {
        format_index: 1,
        frame_index: 1,
        width: 32,
        height: 16,
        default_interval_100ns: 333_333,
        fps_num: 30,
        fps_den: 1,
        format: fmt,
        max_frame_bytes: 2048,
    };
    let mut reasm = FrameReassembler::new(mode);
    let mut slot = [0u8; 2048];
    let mut pos = 1usize;
    while pos < data.len() {
        let pkt_len = (data[pos] as usize).min(data.len() - pos - 1);
        pos += 1;
        if pkt_len > 0 {
            let _ = reasm.push_packet(&data[pos..pos + pkt_len], &mut slot);
            pos += pkt_len;
        }
    }
});
