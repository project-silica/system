//! Intel High Definition Audio (HDA 1.0a) driver providing `silica.audio.Device` v1.
//!
//! Targets Intel Tiger Lake-LP HDA/cAVS (`8086:a0c8` BAR 0 legacy HDA +
//! Realtek ALC256 3.5mm jack/mic + Intel Display Audio HDMI/DP) and QEMU
//! (`-device intel-hda -device hda-duplex`).
//!
//! Security & minimalism:
//! - `#![forbid(unsafe_code)]`; all MMIO/DMA goes through `Mmio` and `Dma`/`DmaMemory`.
//! - IOMMU least-privilege: CORB, BDLs, and playback PCM DMA buffers are mapped
//!   device read-only; only RIRB, `DPLBASE`, and capture PCM DMA are device read-write.
//! - Independent per-direction single-holder ownership (`in_use`); revoked client
//!   rings (`mem::Lent`) stop only that stream cleanly; zero idle wakeups when stopped.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use hda::{
    AWC_AMP_OVERRIDE, AWC_CONN_LIST, AWC_FMT_OVERRIDE, AWC_IN_AMP, AWC_OUT_AMP, AWC_POWER_CNTRL, CAPTURE_STREAM_TAG, CHANNELS, CORBCTL_RUN,
    CORBRP_RST, CORBSTS_CMEI, CaptureState, CodecGraph, DPLBASE_ENABLE, FUNC_GROUP_AUDIO, GCTL_CRST, GCTL_UNSOL, ICIS_ICB, ICIS_IRV,
    INTCTL_CIE, INTCTL_GIE, INTSTS_CIS, INTSTS_GIS, InputRoute, JackPin, NUM_PERIODS, OutputRoute, PARAM_AUDIO_WIDGET_CAPS,
    PARAM_CONN_LIST_LEN, PARAM_FUNC_GROUP_TYPE, PARAM_IN_AMP_CAPS, PARAM_OUT_AMP_CAPS, PARAM_PCM_SIZE_RATE, PARAM_PIN_CAPS,
    PARAM_SUB_NODE_COUNT, PARAM_VENDOR_ID, PERIOD_FRAMES, PIN_CAP_PRESENCE, POWER_D0, PlaybackState, REG_CORBCTL, REG_CORBLBASE,
    REG_CORBRP, REG_CORBSIZE, REG_CORBSTS, REG_CORBUBASE, REG_CORBWP, REG_DPLBASE, REG_DPUBASE, REG_GCAP, REG_GCTL, REG_ICII, REG_ICIS,
    REG_ICOI, REG_INTCTL, REG_INTSTS, REG_RINTCNT, REG_RIRBCTL, REG_RIRBLBASE, REG_RIRBSIZE, REG_RIRBSTS, REG_RIRBUBASE, REG_RIRBWP,
    REG_SSYNC, REG_STATESTS, REG_WAKEEN, RIRB_EX_UNSOL, RIRBCTL_DMAEN, RIRBCTL_RINTCTL, RIRBSTS_RINTFL, RIRBSTS_RIRBOIS, RIRBWP_RST,
    SAMPLE_RATE_HZ, SD_BDPL, SD_BDPU, SD_CBL, SD_CTL_DEIE, SD_CTL_FEIE, SD_CTL_HI, SD_CTL_IOCE, SD_CTL_LO, SD_CTL_RUN, SD_CTL_SRST, SD_FMT,
    SD_LPIB, SD_LVI, SD_STRIDE, SD_STS, SD_STS_BCIS, SD_STS_DESE, SD_STS_FIFOE, SD_STS_RW1C_MASK, STATESTS_CODEC_MASK, STREAM_TAG,
    StreamGeometry, UnsolEvent, VERB_GET_CONFIG_DEFAULT, VERB_GET_CONN_LIST, VERB_GET_PARAMETER, VERB_GET_PIN_SENSE, VERB_SET_POWER_STATE,
    WidgetInfo, WidgetType, apply_pin_sense_update, build_bdl_with_period, build_deactivate_input_verbs, build_deactivate_route_verbs,
    build_input_route_verbs, build_route_verbs, build_unsol_enable_verbs, codec_display_name, collect_jack_pins, decode_ring_size,
    dpl_entry_offset, input_stream_base, input_stream_index, is_dead_hw16, is_dead_hw32, output_stream_base, output_stream_index,
    parse_conn_list_len, parse_conn_list_word, parse_func_group_type, parse_gcap, parse_sub_node_count, parse_unsol_rirb,
    parse_vendor_device, parse_widget_type, resolve_dma_pos, sd_ctl_dword, select_best_codec_route, select_best_input_route,
    select_bus_geometry, verb,
};
use silica_audio::{
    DIR_CAPTURE, DIR_PLAYBACK, MIN_RING_BITS, OFF_CAPACITY, OFF_READ_POS, OFF_WAKE_FLAGS, OFF_WRITE_POS, ring_capacity_frames,
};
use silica_driver::dma::{self, Dma, DmaMemory};
#[cfg(feature = "harness")]
use silica_driver::inject::{self, Fault};
use silica_driver::irq::{Interrupt, Signals};
use silica_driver::pci::MSI_SIGNAL;
use silica_driver::{Device, DeviceError, grant, granted, settle};
use silica_idl_rt::{CapList, ReplyBuf};
use silica_protocols::audio::device::{self, Direction, Error, Info, InfoReply, OpenStreamReply, StartReply, Stats, StatsReply, StopReply};
use silica_rt::ipc::{Events, Handle, serve_events};
use silica_rt::mem;
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, println, slots};

silica_rt::main!(main);

const IRQ_SIGNAL: u64 = MSI_SIGNAL;
const RESET_TIMEOUT_NS: u64 = 100_000_000;
const CRST_HOLD_NS: u64 = 100_000; // HDA 1.0a tRST >= 100 us link reset pulse
const CODEC_ENUM_TIMEOUT_NS: u64 = 50_000_000;
const CODEC_SETTLE_NS: u64 = 2_000_000; // >= 2 ms after CRST=1 (spec min 521 us; Tiger Lake ALC256 + HDMI need ~1-2 ms)
const VERB_TIMEOUT_NS: u64 = 50_000_000;
const STREAM_RESET_TIMEOUT_NS: u64 = 50_000_000;
const MAX_RING_BITS: u8 = 30;
const MAX_UNSOL_PER_IRQ: usize = 64;
const MAX_UNSOL_PASSES: usize = 4;
const MAX_IRQ_PASSES: usize = 4;

fn check_dma_addr(addr: u64, ok64: bool) -> Result<(), DeviceError> {
    if !ok64 && addr > u32::MAX as u64 {
        return Err(DeviceError::Missing("64-bit DMA address support on HDA controller"));
    }
    Ok(())
}

fn wait_ns(ns: u64, what: &'static str) {
    let until = silica_rt::clock().now().saturating_add(ns);
    let _ = settle(ns.saturating_mul(2).max(1), what, || Ok(silica_rt::clock().now() >= until));
}

fn settle_u8(regs: &Mmio, off: usize, timeout: u64, what: &'static str, pred: impl Fn(u8) -> bool) -> Result<(), DeviceError> {
    settle(timeout, what, || {
        let v = regs.read8(off);
        if v == u8::MAX {
            return Err(DeviceError::Protocol("HDA controller vanished"));
        }
        Ok(pred(v))
    })
}

fn settle_u16(regs: &Mmio, off: usize, timeout: u64, what: &'static str, pred: impl Fn(u16) -> bool) -> Result<(), DeviceError> {
    settle(timeout, what, || {
        let v = regs.read16(off);
        if is_dead_hw16(v) {
            return Err(DeviceError::Protocol("HDA controller vanished"));
        }
        Ok(pred(v))
    })
}

fn settle_u32(regs: &Mmio, off: usize, timeout: u64, what: &'static str, pred: impl Fn(u32) -> bool) -> Result<(), DeviceError> {
    settle(timeout, what, || {
        let v = regs.read32(off);
        if is_dead_hw32(v) {
            return Err(DeviceError::Protocol("HDA controller vanished"));
        }
        Ok(pred(v))
    })
}

// ---------------------------------------------------------------------------
// Codec Command Transport (CORB/RIRB DMA with ICOI/ICII Immediate fallback)
// ---------------------------------------------------------------------------

struct CorbRirb {
    _corb: DmaMemory,
    corb_mem: Mmio,
    _rirb: DmaMemory,
    rirb_mem: Mmio,
    corb_entries: u16,
    rirb_entries: u16,
    corb_wp: u16,
    rirb_rp: u16,
    pending_unsol: Vec<UnsolEvent>,
}

enum VerbBus {
    CorbRirb(CorbRirb),
    Immediate,
}

impl VerbBus {
    fn init(regs: &Mmio, dma: &Dma, ok64: bool) -> Result<Self, DeviceError> {
        let (corb_reg, rirb_reg) = (regs.read8(REG_CORBSIZE), regs.read8(REG_RIRBSIZE));
        let (Some((corb_sel, corb_entries)), Some((rirb_sel, rirb_entries))) = (decode_ring_size(corb_reg), decode_ring_size(rirb_reg))
        else {
            return Ok(VerbBus::Immediate);
        };

        regs.write8(REG_CORBCTL, 0);
        settle_u8(regs, REG_CORBCTL, RESET_TIMEOUT_NS, "HDA CORB stop", |v| v & CORBCTL_RUN == 0)?;
        regs.write8(REG_RIRBCTL, 0);
        settle_u8(regs, REG_RIRBCTL, RESET_TIMEOUT_NS, "HDA RIRB stop", |v| v & RIRBCTL_DMAEN == 0)?;

        let (corb, rirb) = (dma.memory(12, false)?, dma.memory(12, true)?);
        let (corb_addr, rirb_addr) = (corb.device_address(), rirb.device_address());
        check_dma_addr(corb_addr, ok64)?;
        check_dma_addr(rirb_addr, ok64)?;
        let (corb_mem, rirb_mem) = (corb.shared(), rirb.shared());
        zero_mmio(&corb_mem, 4096);
        zero_mmio(&rirb_mem, 4096);
        dma::write_barrier();

        regs.write32(REG_CORBLBASE, corb_addr as u32);
        regs.write32(REG_CORBUBASE, (corb_addr >> 32) as u32);
        regs.write8(REG_CORBSIZE, (corb_reg & !0x03) | corb_sel);
        regs.write16(REG_CORBWP, 0);

        // Intel PCH CORBRP reset sequence (HDA 1.0a §3.3.21): write 1<<15, bounded wait
        // for bit 15 == 1 (tolerant of QEMU timeout which does not latch bit 15, but still
        // failing closed on dead hardware 0xFFFF), then write 0 and wait for bit 15 == 0.
        regs.write16(REG_CORBRP, CORBRP_RST);
        match settle_u16(regs, REG_CORBRP, 2_000_000, "HDA CORBRP reset assert", |v| v & CORBRP_RST != 0) {
            Ok(()) => {}
            Err(DeviceError::Timeout(_)) => {
                println!("hda: CORBRP.RST did not latch within 2 ms (known QEMU quirk; continuing reset clear)");
            }
            Err(e) => return Err(e),
        }
        regs.write16(REG_CORBRP, 0);
        settle_u16(regs, REG_CORBRP, RESET_TIMEOUT_NS, "HDA CORBRP reset clear", |v| v & CORBRP_RST == 0)?;
        regs.write8(REG_CORBSTS, CORBSTS_CMEI);

        regs.write32(REG_RIRBLBASE, rirb_addr as u32);
        regs.write32(REG_RIRBUBASE, (rirb_addr >> 32) as u32);
        regs.write8(REG_RIRBSIZE, (rirb_reg & !0x03) | rirb_sel);
        regs.write16(REG_RIRBWP, RIRBWP_RST);
        // Set RINTCNT to 0xFF (255) while running polled CORB/RIRB enumeration so
        // controllers (and QEMU ich9-intel-hda) do not stall CORB after 1 response
        // when RIRBCTL_RINTCTL is disabled; `enable_unsol_irq` sets RINTCNT = 1.
        regs.write16(REG_RINTCNT, 0xFF);
        regs.write8(REG_RIRBSTS, RIRBSTS_RINTFL | RIRBSTS_RIRBOIS);

        regs.write8(REG_CORBCTL, CORBCTL_RUN);
        settle_u8(regs, REG_CORBCTL, RESET_TIMEOUT_NS, "HDA CORB start", |v| v & CORBCTL_RUN != 0)?;
        regs.write8(REG_RIRBCTL, RIRBCTL_DMAEN);
        settle_u8(regs, REG_RIRBCTL, RESET_TIMEOUT_NS, "HDA RIRB start", |v| v & RIRBCTL_DMAEN != 0)?;

        Ok(VerbBus::CorbRirb(CorbRirb {
            _corb: corb,
            corb_mem,
            _rirb: rirb,
            rirb_mem,
            corb_entries,
            rirb_entries,
            corb_wp: 0,
            rirb_rp: 0,
            pending_unsol: Vec::new(),
        }))
    }

    fn is_corb_rirb(&self) -> bool {
        matches!(self, VerbBus::CorbRirb(_))
    }

    fn enable_unsol_irq(&mut self, regs: &Mmio) {
        if let VerbBus::CorbRirb(cr) = self {
            cr.rirb_rp = (regs.read16(REG_RIRBWP) & 0xFF) % cr.rirb_entries;
            cr.pending_unsol.clear();
            regs.write16(REG_RINTCNT, 1);
            regs.write8(REG_RIRBSTS, RIRBSTS_RINTFL | RIRBSTS_RIRBOIS);
            regs.write8(REG_RIRBCTL, RIRBCTL_DMAEN | RIRBCTL_RINTCTL);
        }
    }

    fn has_pending_unsol(&self, regs: &Mmio) -> bool {
        if let VerbBus::CorbRirb(cr) = self {
            if !cr.pending_unsol.is_empty() {
                return true;
            }
            let wp_raw = regs.read16(REG_RIRBWP);
            !is_dead_hw16(wp_raw) && ((wp_raw & 0xFF) % cr.rirb_entries) != cr.rirb_rp
        } else {
            false
        }
    }

    fn drain_unsol(&mut self, regs: &Mmio) -> Result<Vec<UnsolEvent>, DeviceError> {
        let mut events = Vec::new();
        if let VerbBus::CorbRirb(cr) = self {
            events.append(&mut cr.pending_unsol);
            let wp_raw = regs.read16(REG_RIRBWP);
            if is_dead_hw16(wp_raw) {
                return Err(DeviceError::Protocol("HDA RIRBWP read as 0xFFFF"));
            }
            let wp = (wp_raw & 0xFF) % cr.rirb_entries;
            let mut steps = 0usize;
            while cr.rirb_rp != wp && steps < MAX_UNSOL_PER_IRQ {
                cr.rirb_rp = (cr.rirb_rp + 1) % cr.rirb_entries;
                dma::read_barrier();
                let off = cr.rirb_rp as usize * 8;
                if let Some(ev) = parse_unsol_rirb(cr.rirb_mem.read32(off), cr.rirb_mem.read32(off + 4))
                    && events.len() < MAX_UNSOL_PER_IRQ
                {
                    events.push(ev);
                }
                steps += 1;
            }
            if cr.rirb_rp != wp {
                cr.rirb_rp = wp;
            }
            regs.write8(REG_RIRBSTS, RIRBSTS_RINTFL | RIRBSTS_RIRBOIS);
        }
        Ok(events)
    }

    fn send(&mut self, regs: &Mmio, cad: u8, cmd: u32) -> Result<u32, DeviceError> {
        match self {
            VerbBus::CorbRirb(cr) => {
                // Prevent polled-mode RINTCNT saturation on large multi-codec scans (>255 verbs).
                if cr.corb_wp & 0x7F == 0 {
                    regs.write16(REG_RINTCNT, 0xFF);
                }
                let next_wp = (cr.corb_wp + 1) % cr.corb_entries;
                cr.corb_mem.write32(next_wp as usize * 4, cmd);
                dma::write_barrier();
                regs.write16(REG_CORBWP, next_wp);
                cr.corb_wp = next_wp;

                let mut result = None;
                let deadline = silica_rt::clock().now().saturating_add(VERB_TIMEOUT_NS);
                loop {
                    let (rp_cur, entries) = (cr.rirb_rp, cr.rirb_entries);
                    let rem = deadline.saturating_sub(silica_rt::clock().now()).max(1);
                    if let Err(e) = settle_u16(regs, REG_RIRBWP, rem, "HDA RIRB response", |wp| ((wp & 0xFF) % entries) != rp_cur) {
                        println!(
                            "hda: RIRB timeout cad={cad} cmd={cmd:#010x} corbwp={:#x} corbrp={:#x} corbctl={:#x} corbsts={:#x} rirbwp={:#x} rirbctl={:#x} rirbsts={:#x}",
                            regs.read16(REG_CORBWP),
                            regs.read16(REG_CORBRP),
                            regs.read8(REG_CORBCTL),
                            regs.read8(REG_CORBSTS),
                            regs.read16(REG_RIRBWP),
                            regs.read8(REG_RIRBCTL),
                            regs.read8(REG_RIRBSTS),
                        );
                        return Err(e);
                    }
                    let wp_raw = regs.read16(REG_RIRBWP);
                    if is_dead_hw16(wp_raw) {
                        return Err(DeviceError::Protocol("HDA RIRBWP read as 0xFFFF"));
                    }
                    let wp = (wp_raw & 0xFF) % entries;
                    while cr.rirb_rp != wp {
                        cr.rirb_rp = (cr.rirb_rp + 1) % entries;
                        dma::read_barrier();
                        let off = cr.rirb_rp as usize * 8;
                        let (resp, ex) = (cr.rirb_mem.read32(off), cr.rirb_mem.read32(off + 4));
                        if ex & RIRB_EX_UNSOL != 0 {
                            if let Some(ev) = parse_unsol_rirb(resp, ex)
                                && cr.pending_unsol.len() < MAX_UNSOL_PER_IRQ
                            {
                                cr.pending_unsol.push(ev);
                            }
                        } else if (ex & 0x0F) as u8 == (cad & 0x0F) {
                            result = Some(resp);
                        }
                    }
                    regs.write8(REG_RIRBSTS, RIRBSTS_RINTFL | RIRBSTS_RIRBOIS);
                    if let Some(v) = result {
                        return Ok(v);
                    }
                    if silica_rt::clock().now() >= deadline {
                        return Err(DeviceError::Timeout("HDA solicited RIRB response"));
                    }
                }
            }
            VerbBus::Immediate => {
                settle_u16(regs, REG_ICIS, VERB_TIMEOUT_NS, "HDA ICOI idle", |s| s & ICIS_ICB == 0)?;
                regs.write16(REG_ICIS, ICIS_IRV);
                regs.write32(REG_ICOI, cmd);
                regs.write16(REG_ICIS, ICIS_ICB);
                settle_u16(regs, REG_ICIS, VERB_TIMEOUT_NS, "HDA ICII result", |s| (s & (ICIS_ICB | ICIS_IRV)) == ICIS_IRV)?;
                let resp = regs.read32(REG_ICII);
                regs.write16(REG_ICIS, ICIS_IRV);
                Ok(resp)
            }
        }
    }

    fn send_while_unsol(&mut self, regs: &Mmio, cad: u8, cmd: u32) -> Result<u32, DeviceError> {
        if self.is_corb_rirb() {
            regs.write8(REG_RIRBCTL, RIRBCTL_DMAEN);
            regs.write16(REG_RINTCNT, 0xFF);
        }
        let res = self.send(regs, cad, cmd);
        if self.is_corb_rirb() {
            regs.write16(REG_RINTCNT, 1);
            regs.write8(REG_RIRBSTS, RIRBSTS_RINTFL | RIRBSTS_RIRBOIS);
            regs.write8(REG_RIRBCTL, RIRBCTL_DMAEN | RIRBCTL_RINTCTL);
        }
        res
    }

    fn stop(&mut self, regs: &Mmio) {
        if self.is_corb_rirb() {
            regs.write8(REG_CORBCTL, 0);
            regs.write8(REG_RIRBCTL, 0);
            let _ = settle(RESET_TIMEOUT_NS, "HDA CORB stop", || Ok(regs.read8(REG_CORBCTL) & CORBCTL_RUN == 0));
            let _ = settle(RESET_TIMEOUT_NS, "HDA RIRB stop", || Ok(regs.read8(REG_RIRBCTL) & RIRBCTL_DMAEN == 0));
        }
    }
}

// ---------------------------------------------------------------------------
// Codec Enumeration over VerbBus
// ---------------------------------------------------------------------------

fn enumerate_codec(bus: &mut VerbBus, regs: &Mmio, cad: u8) -> Result<Option<CodecGraph>, DeviceError> {
    let get_p = |bus: &mut VerbBus, nid, p| bus.send(regs, cad, verb(cad, nid, VERB_GET_PARAMETER, p));
    let vid_did = get_p(bus, 0, PARAM_VENDOR_ID)?;
    if is_dead_hw32(vid_did) {
        return Err(DeviceError::Protocol("HDA codec VENDOR_ID read as 0xFFFFFFFF"));
    }
    if vid_did == 0 {
        return Ok(None);
    }
    let (vendor_id, device_id) = parse_vendor_device(vid_did);
    let (fg_start, fg_count) = parse_sub_node_count(get_p(bus, 0, PARAM_SUB_NODE_COUNT)?);
    if fg_start == 0 || fg_count == 0 {
        return Ok(None);
    }

    let mut afg_nid = 0u8;
    for i in 0..fg_count {
        let Some(nid) = fg_start.checked_add(i) else { break };
        let fg = get_p(bus, nid, PARAM_FUNC_GROUP_TYPE)?;
        if parse_func_group_type(fg) == FUNC_GROUP_AUDIO {
            afg_nid = nid;
            break;
        }
    }
    if afg_nid == 0 {
        return Ok(None);
    }

    let _ = bus.send(regs, cad, verb(cad, afg_nid, VERB_SET_POWER_STATE, POWER_D0))?;
    let afg_out_amp_caps = get_p(bus, afg_nid, PARAM_OUT_AMP_CAPS)?;
    let afg_in_amp_caps = get_p(bus, afg_nid, PARAM_IN_AMP_CAPS)?;
    let afg_pcm_caps = get_p(bus, afg_nid, PARAM_PCM_SIZE_RATE)?;
    let (w_start, w_count) = parse_sub_node_count(get_p(bus, afg_nid, PARAM_SUB_NODE_COUNT)?);
    if w_start == 0 || w_count == 0 {
        return Ok(None);
    }

    let mut widgets = Vec::with_capacity(w_count as usize);
    for i in 0..w_count {
        let Some(nid) = w_start.checked_add(i) else { break };
        let caps = get_p(bus, nid, PARAM_AUDIO_WIDGET_CAPS)?;
        let wty = parse_widget_type(caps);
        let is_pin = wty == WidgetType::PinComplex;
        let pin_caps = if is_pin { get_p(bus, nid, PARAM_PIN_CAPS)? } else { 0 };
        let config_default = if is_pin { bus.send(regs, cad, verb(cad, nid, VERB_GET_CONFIG_DEFAULT, 0))? } else { 0 };
        let pin_sense = if is_pin && (pin_caps & PIN_CAP_PRESENCE != 0) {
            if caps & AWC_POWER_CNTRL != 0 {
                let _ = bus.send(regs, cad, verb(cad, nid, VERB_SET_POWER_STATE, POWER_D0))?;
            }
            bus.send(regs, cad, verb(cad, nid, VERB_GET_PIN_SENSE, 0))?
        } else {
            0
        };
        let out_amp_caps = if (caps & (AWC_OUT_AMP | AWC_AMP_OVERRIDE)) == (AWC_OUT_AMP | AWC_AMP_OVERRIDE) {
            get_p(bus, nid, PARAM_OUT_AMP_CAPS)?
        } else {
            0
        };
        let in_amp_caps = if (caps & (AWC_IN_AMP | AWC_AMP_OVERRIDE)) == (AWC_IN_AMP | AWC_AMP_OVERRIDE) {
            get_p(bus, nid, PARAM_IN_AMP_CAPS)?
        } else {
            0
        };
        let pcm_caps = if matches!(wty, WidgetType::AudioOutput | WidgetType::AudioInput) && (caps & AWC_FMT_OVERRIDE != 0) {
            get_p(bus, nid, PARAM_PCM_SIZE_RATE)?
        } else {
            0
        };
        let mut connections = Vec::new();
        if caps & AWC_CONN_LIST != 0 {
            let clen_raw = get_p(bus, nid, PARAM_CONN_LIST_LEN)?;
            let (clen, long_form) = parse_conn_list_len(clen_raw);
            let step = if long_form { 2usize } else { 4usize };
            let mut off = 0usize;
            while off < clen as usize && connections.len() < hda::MAX_WIDGET_CONNS {
                let word = bus.send(regs, cad, verb(cad, nid, VERB_GET_CONN_LIST, off as u16))?;
                parse_conn_list_word(word, long_form, clen as usize - off, &mut connections);
                off += step;
            }
        }
        widgets.push(WidgetInfo { nid, caps, pin_caps, config_default, pin_sense, out_amp_caps, in_amp_caps, pcm_caps, connections });
    }
    Ok(Some(CodecGraph { cad, vendor_id, device_id, afg_nid, afg_out_amp_caps, afg_in_amp_caps, afg_pcm_caps, widgets }))
}

// ---------------------------------------------------------------------------
// Stream Hardware & Slot Management (Shared across Playback & Capture)
// ---------------------------------------------------------------------------

fn cap_live(cap: Cap) -> bool {
    matches!(sys::inspect_slot(slots::SPACE, cap.0), Ok(Some(_)))
}

fn zero_mmio(mem: &Mmio, len: usize) {
    let zeros = [0u8; 256];
    let mut off = 0usize;
    while off < len {
        let n = (len - off).min(zeros.len());
        mem.write_bytes(off, &zeros[..n]);
        off += n;
    }
}

struct StreamHw {
    sd_base: usize,
    stream_idx: u8,
    stream_tag: u8,
    dpl_ever_nonzero: bool,
    bdl: DmaMemory,
    _pcm: DmaMemory,
    pcm_mem: Mmio,
}

impl StreamHw {
    fn alloc(
        dma: &Dma,
        ok64: bool,
        sd_base: usize,
        stream_idx: u8,
        stream_tag: u8,
        geom: StreamGeometry,
        device_writes_pcm: bool,
    ) -> Result<Self, DeviceError> {
        let (bdl, pcm) = (dma.memory(12, false)?, dma.memory(geom.pcm_dma_bits, device_writes_pcm)?);
        check_dma_addr(bdl.device_address(), ok64)?;
        check_dma_addr(pcm.device_address(), ok64)?;
        let entries =
            build_bdl_with_period(pcm.device_address(), geom.period_bytes).ok_or(DeviceError::Protocol("invalid HDA BDL DMA address"))?;
        let bdl_mem = bdl.shared();
        for (i, e) in entries.iter().enumerate() {
            let off = i * 16;
            bdl_mem.write32(off, e.addr as u32);
            bdl_mem.write32(off + 4, (e.addr >> 32) as u32);
            bdl_mem.write32(off + 8, e.length);
            bdl_mem.write32(off + 12, e.ioc);
        }
        let pcm_mem = pcm.shared();
        zero_mmio(&pcm_mem, geom.cyclic_bytes as usize);
        dma::write_barrier();
        Ok(Self { sd_base, stream_idx, stream_tag, dpl_ever_nonzero: false, bdl, _pcm: pcm, pcm_mem })
    }

    fn stop(&self, regs: &Mmio) {
        let ctl = regs.read16(self.sd_base + SD_CTL_LO);
        if !is_dead_hw16(ctl) {
            regs.write16(self.sd_base + SD_CTL_LO, ctl & !(SD_CTL_RUN | SD_CTL_IOCE | SD_CTL_FEIE | SD_CTL_DEIE));
            let _ = settle(STREAM_RESET_TIMEOUT_NS, "HDA stream stop", || {
                let c = regs.read16(self.sd_base + SD_CTL_LO);
                Ok(is_dead_hw16(c) || (c & SD_CTL_RUN == 0))
            });
            regs.write8(self.sd_base + SD_STS, SD_STS_RW1C_MASK);
        }
    }

    fn reset_and_program(&mut self, regs: &Mmio, pos_buf_mem: &Mmio, geom: StreamGeometry) -> Result<(), DeviceError> {
        self.stop(regs);
        regs.write16(self.sd_base + SD_CTL_LO, SD_CTL_SRST);
        settle_u16(regs, self.sd_base + SD_CTL_LO, STREAM_RESET_TIMEOUT_NS, "HDA stream reset assert", |c| c & SD_CTL_SRST != 0)?;
        regs.write16(self.sd_base + SD_CTL_LO, 0);
        settle_u16(regs, self.sd_base + SD_CTL_LO, STREAM_RESET_TIMEOUT_NS, "HDA stream reset clear", |c| c & SD_CTL_SRST == 0)?;

        self.dpl_ever_nonzero = false;
        let pos_off = dpl_entry_offset(self.stream_idx);
        pos_buf_mem.write32(pos_off, 0);
        pos_buf_mem.write32(pos_off + 4, 0);
        dma::write_barrier();

        regs.write8(self.sd_base + SD_STS, SD_STS_RW1C_MASK);
        regs.write32(self.sd_base + SD_CBL, geom.cyclic_bytes);
        regs.write16(self.sd_base + SD_LVI, (NUM_PERIODS - 1) as u16);
        regs.write16(self.sd_base + SD_FMT, geom.hda_fmt);
        let bdl_addr = self.bdl.device_address();
        regs.write32(self.sd_base + SD_BDPL, bdl_addr as u32);
        regs.write32(self.sd_base + SD_BDPU, (bdl_addr >> 32) as u32);
        regs.write8(self.sd_base + SD_CTL_HI, (self.stream_tag & 0x0F) << 4);
        Ok(())
    }

    fn start_dma(&self, regs: &Mmio) {
        let ssync_bit = 1u32 << self.stream_idx;
        let ssync = regs.read32(REG_SSYNC);
        if !is_dead_hw32(ssync) && (ssync & ssync_bit != 0) {
            regs.write32(REG_SSYNC, ssync & !ssync_bit);
        }
        // 32-bit write with bits 31:24 == 0 preserves RW1C SD_STS while atomically setting
        // RUN | IOCE | FEIE | DEIE and STRM tag in bits 23:20.
        regs.write32(self.sd_base + SD_CTL_LO, sd_ctl_dword(self.stream_tag, SD_CTL_RUN | SD_CTL_IOCE | SD_CTL_FEIE | SD_CTL_DEIE));
    }

    fn ack_status(&self, regs: &Mmio) -> Result<u8, DeviceError> {
        let sts = regs.read8(self.sd_base + SD_STS);
        if sts == u8::MAX {
            return Err(DeviceError::Protocol("HDA SD_STS read as 0xFF"));
        }
        if sts & SD_STS_RW1C_MASK != 0 {
            regs.write8(self.sd_base + SD_STS, sts & SD_STS_RW1C_MASK);
        }
        if sts & SD_STS_DESE != 0 {
            return Err(DeviceError::Protocol("HDA BDL descriptor error (DESE)"));
        }
        Ok(sts)
    }

    fn read_dma_pos(&mut self, regs: &Mmio, pos_buf_mem: &Mmio, cyclic_bytes: u32) -> Option<u32> {
        dma::read_barrier();
        let dpl_pos = pos_buf_mem.read32(dpl_entry_offset(self.stream_idx));
        resolve_dma_pos(dpl_pos, &mut self.dpl_ever_nonzero, cyclic_bytes, || regs.read32(self.sd_base + SD_LPIB))
    }
}

struct ClientStream<S> {
    ring: Handle,
    lent: mem::Lent,
    events: Handle,
    owner: u64,
    state: S,
}

struct StreamSlot<S> {
    hw: StreamHw,
    client: Option<ClientStream<S>>,
    wake: bool,
}

impl<S> StreamSlot<S> {
    fn reap_if_revoked(&mut self, regs: &Mmio) -> bool {
        if self.client.as_ref().is_some_and(|c| !cap_live(c.ring.cap())) {
            self.hw.stop(regs);
            self.client = None;
            self.wake = false;
            true
        } else {
            false
        }
    }

    fn take_wake_cap(&mut self) -> Option<Cap> {
        if self.wake {
            self.wake = false;
            self.client.as_ref().map(|c| c.events.cap())
        } else {
            None
        }
    }
}

fn validate_and_map_ring(ring: &Handle, events: &Handle, geom: StreamGeometry) -> Result<(mem::Lent, u32), Error> {
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let ring_bits = match sys::inspect_slot(slots::SPACE, ring.cap().0) {
        Ok(Some(s)) if s.ty == ObjectType::Frame && s.bits >= MIN_RING_BITS && s.bits <= MAX_RING_BITS && (s.rights.0 & rw.0) == rw.0 => {
            s.bits
        }
        _ => return Err(Error::BadMemory),
    };
    match sys::inspect_slot(slots::SPACE, events.cap().0) {
        Ok(Some(s)) if s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0 => {}
        _ => return Err(Error::BadMemory),
    }
    let capacity_frames = ring_capacity_frames(1usize << ring_bits, CHANNELS, geom.format).ok_or(Error::BadMemory)?;
    if capacity_frames < PERIOD_FRAMES {
        return Err(Error::BadMemory);
    }
    let lent = mem::Lent::map(ring.cap(), ring_bits, rw).map_err(|_| Error::BadMemory)?;
    Ok((lent, capacity_frames))
}

struct HdaDriver {
    regs: Mmio,
    geom: StreamGeometry,
    name: &'static str,
    _dma: Dma,
    _pos_buf: DmaMemory,
    pos_buf_mem: Mmio,
    _msix: Option<Interrupt>,
    playback: StreamSlot<PlaybackState>,
    capture: Option<StreamSlot<CaptureState>>,
    bus: Option<VerbBus>,
    codecs: Vec<CodecGraph>,
    active_output: (usize, OutputRoute),
    active_input: Option<(usize, InputRoute)>,
    jack_pins: Vec<JackPin>,
    unsol_armed: bool,
    caller: u64,
}

impl HdaDriver {
    fn update_intctl(&self) {
        let mut mask = if self.unsol_armed { INTCTL_CIE } else { 0 };
        if self.playback.client.as_ref().is_some_and(|c| c.state.running()) {
            mask |= 1u32 << self.playback.hw.stream_idx;
        }
        if let Some(cap) = &self.capture
            && cap.client.as_ref().is_some_and(|c| c.state.running())
        {
            mask |= 1u32 << cap.hw.stream_idx;
        }
        self.regs.write32(REG_INTCTL, if mask != 0 { mask | INTCTL_GIE } else { 0 });
    }

    fn stop_all_hw(&mut self) {
        self.regs.write32(REG_INTCTL, 0);
        self.playback.hw.stop(&self.regs);
        if let Some(cap) = &self.capture {
            cap.hw.stop(&self.regs);
        }
        if let Some(bus) = self.bus.as_mut() {
            bus.stop(&self.regs);
        }
        self.unsol_armed = false;
        self.regs.write32(REG_DPLBASE, 0);
    }

    fn reap_revoked(&mut self) {
        let pb = self.playback.reap_if_revoked(&self.regs);
        let cap = self.capture.as_mut().is_some_and(|c| c.reap_if_revoked(&self.regs));
        if pb || cap {
            self.update_intctl();
        }
    }

    fn give_up(&mut self, why: DeviceError) -> ! {
        println!("ERROR: hda: {why:?}; stopping DMA and exiting for restart");
        self.stop_all_hw();
        self.playback.client = None;
        if let Some(cap) = self.capture.as_mut() {
            cap.client = None;
        }
        silica_rt::exit(2)
    }

    fn handle_unsol_irq(&mut self) {
        for _ in 0..MAX_UNSOL_PASSES {
            let events = {
                let Some(bus) = self.bus.as_mut() else { return };
                match bus.drain_unsol(&self.regs) {
                    Ok(ev) => ev,
                    Err(e) => self.give_up(e),
                }
            };
            if events.is_empty() {
                return;
            }

            let (mut sense_changed, mut queried) = (false, Vec::new());
            for ev in events {
                let Some(jp) = self.jack_pins.iter().find(|p| p.cad == ev.cad && p.tag == ev.tag).copied() else { continue };
                if queried.contains(&(jp.cad, jp.nid)) {
                    continue;
                }
                queried.push((jp.cad, jp.nid));
                let sense_res = self.bus.as_mut().expect("bus present").send_while_unsol(
                    &self.regs,
                    jp.cad,
                    verb(jp.cad, jp.nid, VERB_GET_PIN_SENSE, 0),
                );
                match sense_res {
                    Ok(sense) => sense_changed |= apply_pin_sense_update(&mut self.codecs, jp.cad, jp.nid, sense),
                    Err(DeviceError::Protocol(m)) => self.give_up(DeviceError::Protocol(m)),
                    Err(_) => {}
                }
            }

            if sense_changed {
                if let Some((new_idx, new_route)) = select_best_codec_route(&self.codecs)
                    && (new_route.cad, new_route.pin_nid()) != (self.active_output.1.cad, self.active_output.1.pin_nid())
                {
                    let old_cad = self.active_output.1.cad;
                    let deact = build_deactivate_route_verbs(&self.active_output.1, &self.codecs[self.active_output.0]);
                    let act = build_route_verbs(&new_route, &self.codecs[new_idx], STREAM_TAG, self.geom.hda_fmt);
                    for cmd in deact {
                        if let Err(DeviceError::Protocol(m)) =
                            self.bus.as_mut().expect("bus present").send_while_unsol(&self.regs, old_cad, cmd)
                        {
                            self.give_up(DeviceError::Protocol(m));
                        }
                    }
                    let mut ok = true;
                    for cmd in act {
                        match self.bus.as_mut().expect("bus present").send_while_unsol(&self.regs, new_route.cad, cmd) {
                            Ok(_) => {}
                            Err(DeviceError::Protocol(m)) => self.give_up(DeviceError::Protocol(m)),
                            Err(_) => ok = false,
                        }
                    }
                    if ok {
                        self.name = codec_display_name(new_route.vendor_id, new_route.device_id, new_route.kind);
                        println!(
                            "hda: jack event -> switched output to {} (codec {} DAC {:#04x}->Pin {:#04x}, {:?})",
                            self.name,
                            new_route.cad,
                            new_route.dac_nid(),
                            new_route.pin_nid(),
                            new_route.kind,
                        );
                        self.active_output = (new_idx, new_route);
                    } else {
                        // Roll back to previous output route so audio is not left muted/detached.
                        let restore =
                            build_route_verbs(&self.active_output.1, &self.codecs[self.active_output.0], STREAM_TAG, self.geom.hda_fmt);
                        for cmd in restore {
                            if let Err(DeviceError::Protocol(m)) =
                                self.bus.as_mut().expect("bus present").send_while_unsol(&self.regs, old_cad, cmd)
                            {
                                self.give_up(DeviceError::Protocol(m));
                            }
                        }
                    }
                }

                if self.capture.is_some()
                    && let Some((new_in_idx, new_in)) = select_best_input_route(&self.codecs)
                    && self.active_input.as_ref().is_none_or(|(_, old)| (new_in.cad, new_in.pin_nid()) != (old.cad, old.pin_nid()))
                {
                    if let Some((_, old_in)) = &self.active_input {
                        let old_cad = old_in.cad;
                        for cmd in build_deactivate_input_verbs(old_in) {
                            if let Err(DeviceError::Protocol(m)) =
                                self.bus.as_mut().expect("bus present").send_while_unsol(&self.regs, old_cad, cmd)
                            {
                                self.give_up(DeviceError::Protocol(m));
                            }
                        }
                    }
                    let mut ok = true;
                    for cmd in build_input_route_verbs(&new_in, &self.codecs[new_in_idx], CAPTURE_STREAM_TAG, self.geom.hda_fmt) {
                        match self.bus.as_mut().expect("bus present").send_while_unsol(&self.regs, new_in.cad, cmd) {
                            Ok(_) => {}
                            Err(DeviceError::Protocol(m)) => self.give_up(DeviceError::Protocol(m)),
                            Err(_) => ok = false,
                        }
                    }
                    if ok {
                        self.active_input = Some((new_in_idx, new_in));
                    } else if let Some((old_idx, old_in)) = &self.active_input {
                        let old_cad = old_in.cad;
                        for cmd in build_input_route_verbs(old_in, &self.codecs[*old_idx], CAPTURE_STREAM_TAG, self.geom.hda_fmt) {
                            if let Err(DeviceError::Protocol(m)) =
                                self.bus.as_mut().expect("bus present").send_while_unsol(&self.regs, old_cad, cmd)
                            {
                                self.give_up(DeviceError::Protocol(m));
                            }
                        }
                    }
                }
            }

            if !self.bus.as_ref().is_some_and(|b| b.has_pending_unsol(&self.regs)) {
                break;
            }
        }
    }

    fn handle_playback_irq(&mut self) {
        let sts = match self.playback.hw.ack_status(&self.regs) {
            Ok(s) => s,
            Err(e) => self.give_up(e),
        };
        if self.playback.client.as_ref().is_none_or(|c| !c.state.running()) {
            if sts & SD_STS_RW1C_MASK != 0 {
                self.playback.hw.stop(&self.regs);
                self.update_intctl();
            }
            return;
        }
        if self.playback.reap_if_revoked(&self.regs) {
            self.update_intctl();
            return;
        }
        if sts & (SD_STS_BCIS | SD_STS_FIFOE) == 0 {
            return;
        }
        let Some(dma_pos) = self.playback.hw.read_dma_pos(&self.regs, &self.pos_buf_mem, self.geom.cyclic_bytes) else { return };
        let pcm_mem = self.playback.hw.pcm_mem;
        if let Some(client) = self.playback.client.as_mut() {
            let region = client.lent.region();
            let wp = region.load_acquire32(OFF_WRITE_POS);
            let res = client.state.on_period_irq(dma_pos, wp, |o, d| region.read_bytes(o, d), |o, s| pcm_mem.write_bytes(o, s));
            if res.periods_filled == 0 {
                return;
            }
            dma::write_barrier();
            region.store_release32(OFF_READ_POS, res.read_pos);
            if region.load_acquire32(OFF_WAKE_FLAGS) & 1 != 0 {
                self.playback.wake = true;
            }
        }
    }

    fn handle_capture_irq(&mut self) {
        let Some(cap) = self.capture.as_mut() else { return };
        let sts = match cap.hw.ack_status(&self.regs) {
            Ok(s) => s,
            Err(e) => self.give_up(e),
        };
        if cap.client.as_ref().is_none_or(|c| !c.state.running()) {
            if sts & SD_STS_RW1C_MASK != 0 {
                cap.hw.stop(&self.regs);
                self.update_intctl();
            }
            return;
        }
        if cap.reap_if_revoked(&self.regs) {
            self.update_intctl();
            return;
        }
        if sts & (SD_STS_BCIS | SD_STS_FIFOE) == 0 {
            return;
        }
        let Some(dma_pos) = cap.hw.read_dma_pos(&self.regs, &self.pos_buf_mem, self.geom.cyclic_bytes) else { return };
        let pcm_mem = cap.hw.pcm_mem;
        if let Some(client) = cap.client.as_mut() {
            let region = client.lent.region();
            let rp = region.load_acquire32(OFF_READ_POS);
            let res = client.state.on_period_irq(dma_pos, rp, |o, d| pcm_mem.read_bytes(o, d), |o, s| region.write_bytes(o, s));
            if res.periods_drained == 0 {
                return;
            }
            region.store_release32(OFF_WRITE_POS, res.write_pos);
            if region.load_acquire32(OFF_WAKE_FLAGS) & 1 != 0 {
                cap.wake = true;
            }
        }
    }
}

impl device::Server<Handle> for HdaDriver {
    fn info<'a>(&'a mut self) -> InfoReply<'a> {
        InfoReply {
            info: Info {
                name: self.name,
                directions: if self.capture.is_some() { DIR_PLAYBACK | DIR_CAPTURE } else { DIR_PLAYBACK },
                channels: CHANNELS,
                sample_rate_hz: SAMPLE_RATE_HZ,
                period_frames: PERIOD_FRAMES,
                format: self.geom.format,
            },
        }
    }

    fn open_stream(&mut self, direction: Direction, ring: Handle, events: Handle) -> Result<OpenStreamReply, Error> {
        self.reap_revoked();
        let (geom, caller) = (self.geom, self.caller);
        match direction {
            Direction::Playback => {
                if self.playback.client.is_some() {
                    return Err(Error::InUse);
                }
                let (lent, cap_frames) = validate_and_map_ring(&ring, &events, geom)?;
                let region = lent.region();
                region.store_release32(OFF_READ_POS, 0);
                region.store_release32(OFF_CAPACITY, cap_frames);
                self.playback.client =
                    Some(ClientStream { ring, lent, events, owner: caller, state: PlaybackState::with_geometry(cap_frames, geom) });
                Ok(OpenStreamReply {})
            }
            Direction::Capture => {
                let cap = self.capture.as_mut().ok_or(Error::Unsupported)?;
                if cap.client.is_some() {
                    return Err(Error::InUse);
                }
                let (lent, cap_frames) = validate_and_map_ring(&ring, &events, geom)?;
                let region = lent.region();
                region.store_release32(OFF_WRITE_POS, 0);
                region.store_release32(OFF_CAPACITY, cap_frames);
                cap.client = Some(ClientStream { ring, lent, events, owner: caller, state: CaptureState::new(cap_frames, geom) });
                Ok(OpenStreamReply {})
            }
            Direction::Unknown(_) => Err(Error::Unsupported),
        }
    }

    fn start(&mut self, direction: Direction) -> Result<StartReply, Error> {
        self.reap_revoked();
        let (geom, caller) = (self.geom, self.caller);
        let is_capture = match direction {
            Direction::Playback => {
                let client = self.playback.client.as_ref().ok_or(Error::NotOpen)?;
                if client.owner != caller {
                    return Err(Error::InUse);
                }
                if client.state.running() {
                    return Ok(StartReply {});
                }
                self.playback.hw.reset_and_program(&self.regs, &self.pos_buf_mem, geom).map_err(|_| Error::Hardware)?;
                let pcm_mem = self.playback.hw.pcm_mem;
                let client = self.playback.client.as_mut().ok_or(Error::NotOpen)?;
                let region = client.lent.region();
                let wp = region.load_acquire32(OFF_WRITE_POS);
                let rp = client.state.start_prefill(wp, |o, d| region.read_bytes(o, d), |o, s| pcm_mem.write_bytes(o, s));
                region.store_release32(OFF_READ_POS, rp);
                dma::write_barrier();
                false
            }
            Direction::Capture => {
                let cap = self.capture.as_mut().ok_or(Error::Unsupported)?;
                let client = cap.client.as_ref().ok_or(Error::NotOpen)?;
                if client.owner != caller {
                    return Err(Error::InUse);
                }
                if client.state.running() {
                    return Ok(StartReply {});
                }
                cap.hw.reset_and_program(&self.regs, &self.pos_buf_mem, geom).map_err(|_| Error::Hardware)?;
                zero_mmio(&cap.hw.pcm_mem, geom.cyclic_bytes as usize);
                dma::write_barrier();
                cap.client.as_mut().ok_or(Error::NotOpen)?.state.start();
                true
            }
            Direction::Unknown(_) => return Err(Error::Unsupported),
        };

        #[cfg(feature = "harness")]
        if inject::due() == Some(Fault::Stuck) && inject::pending(Fault::Stuck) {
            return Ok(StartReply {});
        }
        self.update_intctl();
        if is_capture {
            if let Some(cap) = &self.capture {
                cap.hw.start_dma(&self.regs);
            }
        } else {
            self.playback.hw.start_dma(&self.regs);
        }
        Ok(StartReply {})
    }

    fn stop(&mut self, direction: Direction) -> Result<StopReply, Error> {
        self.reap_revoked();
        let caller = self.caller;
        match direction {
            Direction::Playback => {
                let client = self.playback.client.as_mut().ok_or(Error::NotOpen)?;
                if client.owner != caller {
                    return Err(Error::InUse);
                }
                client.state.mark_stopped();
                self.playback.wake = false;
                self.playback.hw.stop(&self.regs);
            }
            Direction::Capture => {
                let cap = self.capture.as_mut().ok_or(Error::Unsupported)?;
                let client = cap.client.as_mut().ok_or(Error::NotOpen)?;
                if client.owner != caller {
                    return Err(Error::InUse);
                }
                client.state.mark_stopped();
                cap.wake = false;
                cap.hw.stop(&self.regs);
            }
            Direction::Unknown(_) => return Err(Error::Unsupported),
        }
        self.update_intctl();
        Ok(StopReply {})
    }

    fn stats(&mut self, direction: Direction) -> Result<StatsReply, Error> {
        self.reap_revoked();
        let stats = match direction {
            Direction::Playback => {
                let c = self.playback.client.as_ref().ok_or(Error::NotOpen)?;
                if c.owner != self.caller {
                    return Err(Error::InUse);
                }
                Stats { frames_transferred: c.state.frames_transferred(), underruns: c.state.underruns(), running: c.state.running() }
            }
            Direction::Capture => {
                let c = self.capture.as_ref().ok_or(Error::Unsupported)?.client.as_ref().ok_or(Error::NotOpen)?;
                if c.owner != self.caller {
                    return Err(Error::InUse);
                }
                Stats { frames_transferred: c.state.frames_transferred(), underruns: c.state.overruns(), running: c.state.running() }
            }
            Direction::Unknown(_) => return Err(Error::Unsupported),
        };
        Ok(StatsReply { stats })
    }
}

impl Events for HdaDriver {
    fn call(&mut self, badge: u64, req: &[u8], caps: CapList<Handle>, reply: &mut dyn ReplyBuf, r_caps: &mut CapList<Handle>) -> usize {
        self.caller = badge;
        device::dispatch(self, req, caps, reply, r_caps)
    }

    fn signals(&mut self, signals: u64) {
        if signals & silica_rt::END != 0 {
            self.stop_all_hw();
            self.playback.client = None;
            if let Some(cap) = self.capture.as_mut() {
                cap.client = None;
            }
            silica_rt::exit(0);
        }
        if signals & IRQ_SIGNAL == 0 {
            return;
        }
        #[cfg(feature = "harness")]
        if inject::pending(Fault::Missed) {
            return;
        }
        // Drain all active interrupt sources in a bounded loop so INTSTS.GIS drops to 0
        // before returning, preventing edge-triggered MSI/MSI-X loss under concurrent
        // playback + capture + UNSOL jack events.
        for pass in 0..MAX_IRQ_PASSES {
            let intsts = self.regs.read32(REG_INTSTS);
            if is_dead_hw32(intsts) {
                self.give_up(DeviceError::Protocol("HDA INTSTS read as 0xFFFFFFFF"));
            }
            if pass > 0 && (intsts & INTSTS_GIS == 0) {
                break;
            }
            if self.unsol_armed && (intsts & INTSTS_CIS != 0) {
                self.handle_unsol_irq();
            }
            self.handle_playback_irq();
            if self.capture.is_some() {
                self.handle_capture_irq();
            }
        }
    }

    fn take_wake(&mut self) -> Option<Cap> {
        let pb = self.playback.take_wake_cap();
        let cap = self.capture.as_mut().and_then(StreamSlot::take_wake_cap);
        match (pb, cap) {
            (Some(p), Some(c)) => {
                let _ = sys::signal(c);
                Some(p)
            }
            (Some(p), None) => Some(p),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Entry Point & Hardware Bring-Up
// ---------------------------------------------------------------------------

fn main(info: &ProcessInfo) -> i64 {
    match run(info) {
        Ok(never) => match never {},
        Err(e) => {
            println!("ERROR: hda: {e:?}");
            1
        }
    }
}

struct CodecSetup {
    bus: Option<VerbBus>,
    codecs: Vec<CodecGraph>,
    active_output: (usize, OutputRoute),
    active_input: Option<(usize, InputRoute)>,
    jack_pins: Vec<JackPin>,
    geom: StreamGeometry,
    unsol_armed: bool,
}

fn configure_codecs(regs: &Mmio, dma: &Dma, ok64: bool, statests: u16, allow_capture: bool) -> Result<Option<CodecSetup>, DeviceError> {
    let mut bus = VerbBus::init(regs, dma, ok64)?;
    let mut codecs = Vec::new();
    for cad in 0..15u8 {
        if statests & (1u16 << cad) != 0 {
            match enumerate_codec(&mut bus, regs, cad) {
                Ok(Some(graph)) => codecs.push(graph),
                Ok(None) => {}
                Err(e) => {
                    bus.stop(regs);
                    return Err(e);
                }
            }
        }
    }
    let Some(active_output) = select_best_codec_route(&codecs) else {
        bus.stop(regs);
        return Ok(None);
    };
    let active_input = if allow_capture { select_best_input_route(&codecs) } else { None };
    let geom = select_bus_geometry(&codecs, &active_output, active_input.as_ref());

    for cmd in build_route_verbs(&active_output.1, &codecs[active_output.0], STREAM_TAG, geom.hda_fmt) {
        if let Err(e) = bus.send(regs, active_output.1.cad, cmd) {
            bus.stop(regs);
            return Err(e);
        }
    }
    if let Some((in_idx, ref in_route)) = active_input {
        for cmd in build_input_route_verbs(in_route, &codecs[in_idx], CAPTURE_STREAM_TAG, geom.hda_fmt) {
            if let Err(e) = bus.send(regs, in_route.cad, cmd) {
                bus.stop(regs);
                return Err(e);
            }
        }
    }

    let jack_pins = collect_jack_pins(&codecs);
    let (kept_bus, unsol_armed) = if !jack_pins.is_empty() && bus.is_corb_rirb() {
        regs.write32(REG_GCTL, GCTL_CRST | GCTL_UNSOL);
        for (cad, cmd) in build_unsol_enable_verbs(&jack_pins) {
            if let Err(e) = bus.send(regs, cad, cmd) {
                bus.stop(regs);
                return Err(e);
            }
        }
        bus.enable_unsol_irq(regs);
        (Some(bus), true)
    } else {
        bus.stop(regs);
        (None, false)
    };
    Ok(Some(CodecSetup { bus: kept_bus, codecs, active_output, active_input, jack_pins, geom, unsol_armed }))
}

fn run(info: &ProcessInfo) -> Result<core::convert::Infallible, DeviceError> {
    let device = Device::take(info)?;
    let regs = device.bar(0).ok_or(DeviceError::Missing("BAR 0 (HDA registers)"))?;
    if regs.len() < 0x100 {
        return Err(DeviceError::Missing("HDA BAR 0 register space"));
    }
    let gcap = parse_gcap(regs.read16(REG_GCAP)).ok_or(DeviceError::Protocol("invalid or dead HDA GCAP"))?;
    let (pb_sd_base, pb_stream_idx) = (output_stream_base(gcap.iss, 0), output_stream_index(gcap.iss, 0));
    if pb_sd_base + SD_STRIDE > regs.len() || pb_stream_idx >= 30 {
        return Err(DeviceError::Protocol("HDA output stream 0 lies outside BAR 0"));
    }
    let allow_capture = gcap.iss > 0 && input_stream_base(0) + SD_STRIDE <= regs.len();
    let dma = Dma::new(&device)?;

    // 1. Reset HDA controller (CRST: 0 -> hold >= 100 us -> 1) with IRQs, DPLBASE, and SSYNC masked.
    regs.write32(REG_INTCTL, 0);
    regs.write16(REG_WAKEEN, 0);
    regs.write32(REG_DPLBASE, 0);
    regs.write32(REG_DPUBASE, 0);
    regs.write32(REG_SSYNC, 0);
    let gctl = regs.read32(REG_GCTL);
    if is_dead_hw32(gctl) {
        return Err(DeviceError::Protocol("HDA GCTL read as 0xFFFFFFFF"));
    }
    if gctl & GCTL_CRST != 0 {
        // Clear stale STATESTS BEFORE asserting CRST=0 so controllers that repopulate
        // STATESTS during CRST 1->0 reset (e.g. QEMU ich9-intel-hda) keep their codec bits.
        regs.write16(REG_STATESTS, STATESTS_CODEC_MASK);
        regs.write32(REG_GCTL, gctl & !GCTL_CRST);
        settle_u32(&regs, REG_GCTL, RESET_TIMEOUT_NS, "HDA CRST assert", |g| g & GCTL_CRST == 0)?;
    }
    wait_ns(CRST_HOLD_NS, "HDA CRST link reset hold");
    regs.write32(REG_GCTL, GCTL_CRST);
    settle_u32(&regs, REG_GCTL, RESET_TIMEOUT_NS, "HDA CRST release", |g| g & GCTL_CRST != 0)?;

    // 2. Wait at least 2 ms after CRST=1 before reading STATESTS (spec minimum 521 us;
    //    Tiger Lake PCH + Realtek ALC256 on SDI 0 + Intel Display Audio HDMI on SDI 2 need ~1-2 ms).
    wait_ns(CODEC_SETTLE_NS, "HDA codec SDI settle");
    let mut statests = regs.read16(REG_STATESTS);
    if is_dead_hw16(statests) {
        return Err(DeviceError::Protocol("HDA STATESTS read as 0xFFFF"));
    }
    if statests & STATESTS_CODEC_MASK == 0 {
        match settle_u16(&regs, REG_STATESTS, CODEC_ENUM_TIMEOUT_NS, "HDA codec enumeration", |s| s & STATESTS_CODEC_MASK != 0) {
            Ok(()) => {}
            Err(DeviceError::Timeout(_)) => {
                println!("hda: no codecs reported in STATESTS; leaving controller alone");
                silica_rt::exit(0);
            }
            Err(e) => return Err(e),
        }
        wait_ns(CODEC_SETTLE_NS, "HDA secondary codec settle");
        statests = regs.read16(REG_STATESTS);
        if is_dead_hw16(statests) {
            return Err(DeviceError::Protocol("HDA STATESTS read as 0xFFFF"));
        }
    }
    statests &= STATESTS_CODEC_MASK;
    regs.write16(REG_STATESTS, statests);

    // 3. Probe codecs, select output + optional capture routes, negotiate 16/24-bit, arm UNSOL.
    let Some(setup) = configure_codecs(&regs, &dma, gcap.ok64, statests, allow_capture)? else {
        println!("hda: no usable audio output route found across STATESTS={statests:#06x}; leaving controller alone");
        silica_rt::exit(0);
    };

    // 4. Allocate and enable 4 KiB RW DMA Position Buffer (`DPUBASE` / `DPLBASE | 1`).
    let pos_buf = dma.memory(12, true)?;
    let pos_addr = pos_buf.device_address();
    check_dma_addr(pos_addr, gcap.ok64)?;
    let pos_buf_mem = pos_buf.shared();
    zero_mmio(&pos_buf_mem, 4096);
    dma::write_barrier();
    regs.write32(REG_DPUBASE, (pos_addr >> 32) as u32);
    regs.write32(REG_DPLBASE, (pos_addr as u32) | DPLBASE_ENABLE);

    // 5. Allocate playback BDL (RO) + PCM (RO), and optional capture BDL (RO) + PCM (RW).
    let pb_hw = StreamHw::alloc(&dma, gcap.ok64, pb_sd_base, pb_stream_idx, STREAM_TAG, setup.geom, false)?;
    pb_hw.stop(&regs);
    let capture = if setup.active_input.is_some() {
        let cap_hw = StreamHw::alloc(&dma, gcap.ok64, input_stream_base(0), input_stream_index(0), CAPTURE_STREAM_TAG, setup.geom, true)?;
        cap_hw.stop(&regs);
        Some(StreamSlot { hw: cap_hw, client: None, wake: false })
    } else {
        None
    };

    // 6. Bind interrupts: MSI-X vector 0 if present, else `devmgr`'s PCI MSI on `slots::EVENTS`.
    let signals = Signals::new()?;
    let msix = if device.config().msix().is_some() { Some(Interrupt::bind_to(&device, 0, signals.sender(IRQ_SIGNAL)?)?) } else { None };
    #[cfg(feature = "harness")]
    inject::interrupts(signals.sender(IRQ_SIGNAL)?);

    let r = &setup.active_output.1;
    let name = codec_display_name(r.vendor_id, r.device_id, r.kind);
    let (out_cad, out_vid, out_did, out_dac, out_pin, out_kind) = (r.cad, r.vendor_id, r.device_id, r.dac_nid(), r.pin_nid(), r.kind);
    let in_desc = setup.active_input.as_ref().map(|(_, i)| (i.cad, i.adc_nid(), i.pin_nid(), i.kind));
    let unsol_count = setup.jack_pins.len();

    let mut driver = HdaDriver {
        regs,
        geom: setup.geom,
        name,
        _dma: dma,
        _pos_buf: pos_buf,
        pos_buf_mem,
        _msix: msix,
        playback: StreamSlot { hw: pb_hw, client: None, wake: false },
        capture,
        bus: setup.bus,
        codecs: setup.codecs,
        active_output: setup.active_output,
        active_input: setup.active_input,
        jack_pins: setup.jack_pins,
        unsol_armed: setup.unsol_armed,
        caller: 0,
    };
    driver.update_intctl();

    println!(
        "hda: {} (codec {} {:04x}:{:04x}, DAC {:#04x}->Pin {:#04x} {:?}, capture {:?}, {:?} {} Hz {} ch, {}x{} BDL, DPLBASE, {} unsol pins, DMA {})",
        name,
        out_cad,
        out_vid,
        out_did,
        out_dac,
        out_pin,
        out_kind,
        in_desc,
        driver.geom.format,
        SAMPLE_RATE_HZ,
        CHANNELS,
        NUM_PERIODS,
        driver.geom.period_bytes,
        unsol_count,
        if driver._dma.confined() { "confined by the IOMMU" } else { "not confined" },
    );

    serve_events(granted(grant::SERVICE), signals.listen(), &mut driver)
}
