//! Any bytes from a hostile Intel HDA controller, codec, or audio client:
//! codec graph walkers (playback + capture), connection list expansion,
//! RIRB/UNSOL response decoding, BDL/format/DPLBASE parsing, and client ring
//! pointer arithmetic never panic and always enforce bounded loops/copies.
#![no_main]

use hda::{
    CAPTURE_STREAM_TAG, CaptureState, CodecGraph, MAX_PATH_LEN, MAX_WIDGET_CONNS, NUM_PERIODS, PERIOD_FRAMES, PlaybackState, STREAM_TAG,
    StreamGeometry, WidgetInfo, apply_pin_sense_update, build_bdl_with_period, build_deactivate_input_verbs, build_deactivate_route_verbs,
    build_input_route_verbs, build_route_verbs, build_unsol_enable_verbs, collect_jack_pins, decode_ring_size, encode_stream_format,
    find_best_input_route, find_best_route, parse_conn_list_len, parse_conn_list_word, parse_gcap, parse_pin_config, parse_unsol_rirb,
    resolve_dma_pos, sd_ctl_dword, select_best_codec_route, select_best_input_route, select_bus_geometry, select_stream_geometry,
};
use libfuzzer_sys::fuzz_target;

fn take_u8(cur: &mut &[u8]) -> u8 {
    if let Some((&b, rest)) = cur.split_first() {
        *cur = rest;
        b
    } else {
        0
    }
}

fn take_u16(cur: &mut &[u8]) -> u16 {
    u16::from_le_bytes([take_u8(cur), take_u8(cur)])
}

fn take_u32(cur: &mut &[u8]) -> u32 {
    u32::from_le_bytes([take_u8(cur), take_u8(cur), take_u8(cur), take_u8(cur)])
}

fn take_u64(cur: &mut &[u8]) -> u64 {
    u64::from_le_bytes([take_u8(cur), take_u8(cur), take_u8(cur), take_u8(cur), take_u8(cur), take_u8(cur), take_u8(cur), take_u8(cur)])
}

fuzz_target!(|data: &[u8]| {
    let mut cur = data;

    // 1. Controller register, format, BDL, and DPLBASE decoders.
    let gcap = take_u16(&mut cur);
    if let Some(g) = parse_gcap(gcap) {
        assert!(g.oss > 0);
    }
    let _ = decode_ring_size(take_u8(&mut cur));
    let rate = match take_u8(&mut cur) & 3 {
        0 => 48_000,
        1 => 44_100,
        2 => 96_000,
        _ => take_u32(&mut cur),
    };
    let bits = take_u8(&mut cur);
    let chans = take_u8(&mut cur);
    let _ = encode_stream_format(rate, bits, chans);

    let pcm_caps = take_u32(&mut cur);
    let geom = select_stream_geometry(pcm_caps);
    let dma_base = take_u64(&mut cur);
    let pb = take_u16(&mut cur) as usize;
    if let Some(bdl) = build_bdl_with_period(dma_base, pb) {
        assert_eq!(bdl.len(), NUM_PERIODS);
        assert_eq!(dma_base & 0x7F, 0);
    }

    let dpl_pos = take_u32(&mut cur);
    let lpib = take_u32(&mut cur);
    let mut dpl_ever_nonzero = (take_u8(&mut cur) & 1) != 0;
    let resolved = resolve_dma_pos(dpl_pos, &mut dpl_ever_nonzero, geom.cyclic_bytes, || lpib);
    assert_eq!(resolved.is_some(), (dpl_pos < geom.cyclic_bytes && (dpl_pos != 0 || dpl_ever_nonzero)) || lpib < geom.cyclic_bytes);
    assert!(resolved.is_none_or(|pos| pos < geom.cyclic_bytes));
    let wrapped = resolve_dma_pos(0, &mut dpl_ever_nonzero, geom.cyclic_bytes, || lpib);
    assert_eq!(wrapped, if dpl_ever_nonzero { Some(0) } else { (lpib < geom.cyclic_bytes).then_some(lpib) });
    let ctl = sd_ctl_dword(take_u8(&mut cur), take_u16(&mut cur));
    assert_eq!(ctl >> 24, 0);

    // 2. RIRB unsolicited response & connection list parsing.
    let resp = take_u32(&mut cur);
    let resp_ex = take_u32(&mut cur);
    if let Some(ev) = parse_unsol_rirb(resp, resp_ex) {
        assert!(ev.cad < 16);
        assert!(ev.tag < 64);
        assert!(ev.subtag < 32);
    }

    let clen_raw = take_u32(&mut cur);
    let (clen, long_form) = parse_conn_list_len(clen_raw);
    let mut conns = Vec::new();
    let word0 = take_u32(&mut cur);
    parse_conn_list_word(word0, long_form, clen as usize, &mut conns);
    assert!(conns.len() <= MAX_WIDGET_CONNS);

    // 3. Untrusted multi-codec widget graphs (cycles, dangling NIDs, huge lists).
    let codec_count = ((take_u8(&mut cur) & 3) as usize).min(3);
    let mut codecs = Vec::with_capacity(codec_count);
    for c in 0..codec_count {
        let w_count = (take_u8(&mut cur) as usize).min(24);
        let afg_nid = take_u8(&mut cur);
        let afg_out_amp_caps = take_u32(&mut cur);
        let afg_in_amp_caps = take_u32(&mut cur);
        let afg_pcm_caps = take_u32(&mut cur);
        let mut widgets = Vec::with_capacity(w_count);
        for _ in 0..w_count {
            let nid = take_u8(&mut cur);
            let caps = take_u32(&mut cur);
            let pin_caps = take_u32(&mut cur);
            let config_default = take_u32(&mut cur);
            let _ = parse_pin_config(config_default);
            let pin_sense = take_u32(&mut cur);
            let c_len = (take_u8(&mut cur) as usize).min(8);
            let mut w_conns = Vec::with_capacity(c_len);
            for _ in 0..c_len {
                w_conns.push(take_u8(&mut cur));
            }
            widgets.push(WidgetInfo {
                nid,
                caps,
                pin_caps,
                config_default,
                pin_sense,
                out_amp_caps: afg_out_amp_caps,
                in_amp_caps: afg_in_amp_caps,
                pcm_caps: afg_pcm_caps,
                connections: w_conns,
            });
        }
        codecs.push(CodecGraph {
            cad: (c as u8) & 0x0F,
            vendor_id: take_u16(&mut cur),
            device_id: take_u16(&mut cur),
            afg_nid,
            afg_out_amp_caps,
            afg_in_amp_caps,
            afg_pcm_caps,
            widgets,
        });
    }

    for codec in &codecs {
        if let Some(r) = find_best_route(codec) {
            assert!(r.steps.len() >= 2 && r.steps.len() <= MAX_PATH_LEN + 1);
            let _ = build_route_verbs(&r, codec, STREAM_TAG, geom.hda_fmt);
            let _ = build_deactivate_route_verbs(&r, codec);
        }
        if let Some(r) = find_best_input_route(codec) {
            assert!(r.steps.len() >= 2 && r.steps.len() <= MAX_PATH_LEN + 1);
            let _ = build_input_route_verbs(&r, codec, CAPTURE_STREAM_TAG, geom.hda_fmt);
            let _ = build_deactivate_input_verbs(&r);
        }
    }
    let out_sel = select_best_codec_route(&codecs);
    let in_sel = select_best_input_route(&codecs);
    if let Some(ref o) = out_sel {
        let _ = select_bus_geometry(&codecs, o, in_sel.as_ref());
    }
    let jacks = collect_jack_pins(&codecs);
    let _ = build_unsol_enable_verbs(&jacks);
    if let Some(first) = jacks.first() {
        let _ = apply_pin_sense_update(&mut codecs, first.cad, first.nid, take_u32(&mut cur));
        let _ = select_best_codec_route(&codecs);
    }

    // 4. Hostile client ring pointers & DMA positions in playback + capture state machines.
    let active_geom = if (take_u8(&mut cur) & 1) != 0 { StreamGeometry::s24le() } else { StreamGeometry::s16le() };
    let ring_bytes = 16_384usize;
    let cap_frames = ((ring_bytes - 64) / active_geom.frame_bytes) as u32;
    let mut ring = vec![0u8; ring_bytes];
    let mut dma_buf = vec![0u8; active_geom.cyclic_bytes as usize];

    let mut pb_state = PlaybackState::with_geometry(cap_frames, active_geom);
    let wp0 = take_u32(&mut cur);
    let _ = pb_state.start_prefill(wp0, |o, d| d.copy_from_slice(&ring[o..o + d.len()]), |o, s| dma_buf[o..o + s.len()].copy_from_slice(s));
    let r_pb = pb_state.on_period_irq(
        take_u32(&mut cur),
        take_u32(&mut cur),
        |o, d| d.copy_from_slice(&ring[o..o + d.len()]),
        |o, s| dma_buf[o..o + s.len()].copy_from_slice(s),
    );
    assert!(r_pb.periods_filled <= NUM_PERIODS);
    assert!(r_pb.frames_copied <= PERIOD_FRAMES * NUM_PERIODS as u32);

    let mut cap_state = CaptureState::new(cap_frames, active_geom);
    cap_state.start();
    let r_cap = cap_state.on_period_irq(
        take_u32(&mut cur),
        take_u32(&mut cur),
        |o, d| d.copy_from_slice(&dma_buf[o..o + d.len()]),
        |o, s| ring[o..o + s.len()].copy_from_slice(s),
    );
    assert!(r_cap.periods_drained <= NUM_PERIODS);
    assert!(r_cap.frames_written <= PERIOD_FRAMES * NUM_PERIODS as u32);
});
