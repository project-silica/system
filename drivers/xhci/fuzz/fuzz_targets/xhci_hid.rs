//! Any bytes from a hostile USB device or xHCI controller: device/config/hub/string
//! descriptors, HID report descriptor parser, HID report decoder, PORTSC/capability
//! helpers, and xHCI Event TRB ring decoding never panic or violate bounds.
#![no_main]

use libfuzzer_sys::fuzz_target;
use xhci::hid::{parse_report_descriptor, HidDecoder, HidMap};
use xhci::regs::*;
use xhci::trb::{EventRing, EventTrb, Trb};
use xhci::usb::{decode_string_descriptor, ConfigSummary, DeviceDescriptor, HubDescriptor};

fuzz_target!(|data: &[u8]| {
    // 1. Untrusted USB Device, Configuration, Hub, and String descriptors.
    let _ = DeviceDescriptor::parse_ep0_mps(data);
    let _ = DeviceDescriptor::parse(data);
    let _ = ConfigSummary::parse_header(data);
    if let Some(cfg) = ConfigSummary::parse(data) {
        assert!(cfg.hid_count <= xhci::usb::MAX_HID_INTERFACES);
    }
    if let Some(hub) = HubDescriptor::parse(data) {
        assert!((1..=15).contains(&hub.num_ports));
    }
    let mut name = [0u8; 64];
    let n = decode_string_descriptor(data, &mut name);
    assert!(n <= name.len());
    for &b in &name[..n] {
        assert!((0x20..=0x7E).contains(&b));
    }

    // 2. Untrusted HID Report Descriptor + HID report decoding (parsed and boot fallback).
    if let Some((&split, rest)) = data.split_first() {
        let cut = (split as usize).min(rest.len());
        let (rdesc, report) = rest.split_at(cut);
        if let Some(map) = parse_report_descriptor(rdesc) {
            assert!(map.count >= 1 && map.count <= xhci::hid::MAX_REPORT_LAYOUTS);
            let mut dec = HidDecoder::new(map);
            dec.decode_report(report, |_| {});
            dec.release_all(|_| {});
        }
        let mut kbd = HidDecoder::new(HidMap::boot_keyboard());
        kbd.decode_report(report, |_| {});
        kbd.release_all(|_| {});
        let mut mouse = HidDecoder::new(HidMap::boot_mouse());
        mouse.decode_report(report, |_| {});
        mouse.release_all(|_| {});
    }

    // 3. Untrusted xHCI Event TRB ring decoding + PORTSC RW1C invariants.
    let mut ring = EventRing::new(0x1000_0000, 16);
    for chunk in data.chunks_exact(16) {
        let trb = Trb::from_words([
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
            u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
            u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]),
        ]);
        let _ = EventTrb::decode(trb);
        let _ = ring.try_pop(trb);
        assert!(ring.dequeue_index() < 16);
    }

    if data.len() >= 8 {
        let sc = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let chg = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let rst = portsc_start_reset(sc);
        assert_eq!(rst & (PORTSC_PED | PORTSC_WPR | PORTSC_CHANGE_BITS), 0);
        let wpr = portsc_start_warm_reset(sc);
        assert_eq!(wpr & (PORTSC_PED | PORTSC_PR | PORTSC_CHANGE_BITS), 0);
        let clr = portsc_clear_changes(sc, chg);
        assert_eq!(clr & (PORTSC_PED | PORTSC_PR | PORTSC_WPR), 0);
        let _ = classify_root_port(sc, (data[0] & 1) != 0);
        let _ = parse_protocol_cap(sc, chg);
    }
});
