//! Clean-room, `#![no_std]`, `#![forbid(unsafe_code)]` xHCI 1.2 + USB HID core.
#![no_std]
#![forbid(unsafe_code)]

pub mod hid;
pub mod regs;
pub mod trb;
pub mod usb;

#[cfg(test)]
mod tests {
    extern crate alloc;

    use crate::hid::{
        BadgeRouter, HidDecoder, HidKind, HidMap, HidRoute, KEY_ERR_ROLLOVER, KEY_ERR_UNDEFINED, KEY_POST_FAIL, extract_i32, extract_u32,
        parse_report_descriptor,
    };
    use crate::regs::*;
    use crate::trb::*;
    use crate::usb::*;
    use alloc::{vec, vec::Vec};
    use silica_input::{BTN_BACK, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, Event};

    fn decode(dec: &mut HidDecoder, report: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        dec.decode_report(report, |e| out.push(e));
        out
    }

    #[test]
    fn hcsparams2_scratchpad_count_extraction() {
        // Zero scratchpads, with non-scratchpad bits (IST, ERST Max, SPR=bit 26) set.
        assert_eq!(hcsparams2_max_scratchpads((1 << 26) | 0x0000_00FF), 0);
        // Low 5-bit field only (bits 31:27).
        assert_eq!(hcsparams2_max_scratchpads(16 << 27), 16);
        assert_eq!(hcsparams2_max_scratchpads(31 << 27), 31);
        // High 5-bit field only (bits 25:21).
        assert_eq!(hcsparams2_max_scratchpads(1 << 21), 32);
        assert_eq!(hcsparams2_max_scratchpads(2 << 21), 64);
        assert_eq!(hcsparams2_max_scratchpads(0x1F << 21), 992);
        // Split Hi + Lo fields (Tiger Lake realistic 34 and maximum 1023).
        assert_eq!(hcsparams2_max_scratchpads((1 << 21) | (2 << 27)), 34);
        assert_eq!(hcsparams2_max_scratchpads((0x1F << 21) | (0x1F << 27) | (1 << 26)), 1023);
    }

    #[test]
    fn cap_params_32b_and_64b_tiger_lake() {
        let p = CapParams::parse(0x0120_0080, (16 << 24) | 64, (1 << 21) | (2 << 27), (0x0800 << 16) | 5, 0x2000, 0x3000, 0x10000).unwrap();
        assert_eq!(p.cap_length, 0x80);
        assert_eq!(p.hci_version, 0x0120);
        assert_eq!(p.max_slots, 64);
        assert_eq!(p.max_ports, 16);
        assert_eq!(p.max_scratchpad_bufs, 34);
        assert!(p.context_64);
        assert_eq!(p.ctx_size(), 64);
        assert_eq!(p.xecp_offset, 0x2000);
        assert_eq!(output_ctx_offset(64, 3), 192);
        assert_eq!(input_ctx_offset(64, 3), 256);
        assert_eq!(p.intr0(INTR_IMOD), 0x3024);
        assert_eq!(INTR_IMOD_DEFAULT, 400);

        let p32 = CapParams::parse(0x0100_0040, (4 << 24) | 32, (0x1F << 21) | (0x1F << 27), 1, 0x1000, 0x2000, 0x4000).unwrap();
        assert!(!p32.context_64);
        assert_eq!(p32.ctx_size(), 32);
        assert_eq!(p32.max_scratchpad_bufs, 1023);
        assert_eq!(output_ctx_offset(32, 3), 96);
        assert_eq!(input_ctx_offset(32, 3), 128);

        assert!(CapParams::parse(0x0120_0080, (16 << 24) | 64, 0, 5, 0x2000, 0x3000, 0x1000).is_none());
        assert!(CapParams::parse(0x0100_0040, 0, 0, 0, 0x1000, 0x2000, 0x4000).is_none());
    }

    #[test]
    fn usb2_hub_tt_slot_context_and_route_string() {
        // Route String extension across tiers 1..=5 and port > 15 saturation.
        assert_eq!(extend_route_string(0, 0, 1), None);
        assert_eq!(extend_route_string(0, 6, 1), None);
        assert_eq!(extend_route_string(0, 1, 0), None);
        let r1 = extend_route_string(0, 1, 3).unwrap();
        assert_eq!(r1, 0x00003);
        let r2 = extend_route_string(r1, 2, 7).unwrap();
        assert_eq!(r2, 0x00073);
        let r3 = extend_route_string(r2, 3, 18).unwrap(); // port > 15 saturates to 15 (0xF)
        assert_eq!(r3, 0x00F73);
        let r5 = extend_route_string(0x0_4321, 5, 9).unwrap();
        assert_eq!(r5, 0x9_4321);

        // Low-Speed keyboard behind Single-TT High-Speed hub (slot 2, port 4).
        let ls_stt = encode_slot_ctx(0x00004, UsbSpeed::Low, 5, 2, 4, false);
        assert_eq!(ls_stt[0] & 0xF_FFFF, 0x00004);
        assert_eq!((ls_stt[0] >> 20) & 0xF, UsbSpeed::Low as u32);
        assert_eq!(ls_stt[0] & SLOT_DW0_MTT, 0);
        assert_eq!((ls_stt[0] >> 27) & 0x1F, 1);
        assert_eq!((ls_stt[1] >> 16) & 0xFF, 5);
        assert_eq!(ls_stt[2] & 0xFF, 2); // TT Hub Slot ID
        assert_eq!((ls_stt[2] >> 8) & 0xFF, 4); // TT Port Number

        // Full-Speed mouse behind Multi-TT High-Speed hub (slot 3, port 2).
        let fs_mtt = encode_slot_ctx(0x00002, UsbSpeed::Full, 1, 3, 2, true);
        assert_eq!((fs_mtt[0] >> 20) & 0xF, UsbSpeed::Full as u32);
        assert_ne!(fs_mtt[0] & SLOT_DW0_MTT, 0);
        assert_eq!(fs_mtt[2] & 0xFF, 3);
        assert_eq!((fs_mtt[2] >> 8) & 0xFF, 2);

        // High-Speed and SuperSpeed devices behind a hub MUST NOT populate TT fields or MTT.
        let hs = encode_slot_ctx(0x00002, UsbSpeed::High, 1, 3, 2, true);
        assert_eq!(hs[0] & SLOT_DW0_MTT, 0);
        assert_eq!(hs[2], 0);
        let ss = encode_slot_ctx(0x00002, UsbSpeed::Super, 13, 3, 2, true);
        assert_eq!(ss[0] & SLOT_DW0_MTT, 0);
        assert_eq!(ss[2], 0);

        // Root-port Low-Speed device (tt_hub_slot == 0) MUST NOT populate TT fields or MTT.
        let ls_root = encode_slot_ctx(0, UsbSpeed::Low, 2, 0, 0, true);
        assert_eq!(ls_root[0] & SLOT_DW0_MTT, 0);
        assert_eq!(ls_root[2], 0);

        // Hub Slot Context updates: High-Speed Multi-TT vs SuperSpeed Hub.
        let mut hs_hub = encode_slot_ctx(0, UsbSpeed::High, 2, 0, 0, false);
        apply_hub_slot_ctx(&mut hs_hub, UsbSpeed::High, 4, 2, true, 3);
        assert_ne!(hs_hub[0] & SLOT_DW0_HUB, 0);
        assert_ne!(hs_hub[0] & SLOT_DW0_MTT, 0);
        assert_eq!((hs_hub[0] >> 27) & 0x1F, 3);
        assert_eq!((hs_hub[1] >> 24) & 0xFF, 4);
        assert_eq!((hs_hub[2] >> 16) & 0x3, 2); // TTT set for HS hub

        let mut ss_hub = encode_slot_ctx(0, UsbSpeed::Super, 13, 0, 0, false);
        apply_hub_slot_ctx(&mut ss_hub, UsbSpeed::Super, 4, 3, true, 3);
        assert_ne!(ss_hub[0] & SLOT_DW0_HUB, 0);
        assert_eq!(ss_hub[0] & SLOT_DW0_MTT, 0); // MTT not set on SS hub
        assert_eq!((ss_hub[1] >> 24) & 0xFF, 4);
        assert_eq!((ss_hub[2] >> 16) & 0x3, 0); // TTT MUST be 0 on SS hub
    }

    #[test]
    fn portsc_rw1c_masking_and_superspeed_wpr_transitions() {
        let sc = PORTSC_CCS | PORTSC_PED | PORTSC_PP | PORTSC_CSC | PORTSC_PRC | PORTSC_WRC | (4 << 10);
        assert_eq!(PORTSC_PRESERVE & PORTSC_PP, PORTSC_PP);
        assert_eq!(PORTSC_PRESERVE & (PORTSC_PED | PORTSC_PR | PORTSC_WPR | PORTSC_CHANGE_BITS), 0);

        let clr = portsc_clear_changes(sc, PORTSC_CSC);
        assert_ne!(clr & PORTSC_PP, 0);
        assert_ne!(clr & PORTSC_CSC, 0);
        assert_eq!(clr & (PORTSC_PED | PORTSC_PRC | PORTSC_WRC), 0);

        let rst = portsc_start_reset(sc);
        assert_ne!(rst & PORTSC_PP, 0);
        assert_ne!(rst & PORTSC_PR, 0);
        assert_eq!(rst & (PORTSC_PED | PORTSC_WPR | PORTSC_CHANGE_BITS), 0);

        let wpr = portsc_start_warm_reset(sc);
        assert_ne!(wpr & PORTSC_PP, 0);
        assert_ne!(wpr & PORTSC_WPR, 0);
        assert_eq!(wpr & (PORTSC_PED | PORTSC_PR | PORTSC_CHANGE_BITS), 0);

        let pwr = portsc_power_on(PORTSC_CSC | PORTSC_PED);
        assert_eq!(pwr, PORTSC_PP);

        assert_eq!(
            [UsbSpeed::Low, UsbSpeed::Full, UsbSpeed::High, UsbSpeed::Super, UsbSpeed::SuperPlus,].map(UsbSpeed::default_ep0_mps),
            [8, 8, 64, 512, 512]
        );
        assert!(UsbSpeed::Super.is_superspeed());
        assert!(UsbSpeed::SuperPlus.is_superspeed());
        assert!(!UsbSpeed::High.is_superspeed());

        let ss_ready = PORTSC_PP | PORTSC_CCS | PORTSC_PED | (4 << 10) | ((PLS_U0 as u32) << 5);
        let ss_inact = PORTSC_PP | ((PLS_INACTIVE as u32) << 5);
        let ss_comp = PORTSC_PP | PORTSC_CCS | ((PLS_COMPLIANCE as u32) << 5);
        assert_eq!(classify_root_port(ss_ready, true), PortAction::Enumerate(UsbSpeed::Super));
        assert_eq!(classify_root_port(ss_inact, true), PortAction::WarmReset);
        assert_eq!(classify_root_port(ss_inact, false), PortAction::Ignore);
        assert_eq!(classify_root_port(ss_comp, true), PortAction::WarmReset);
        assert_eq!(classify_root_port(ss_comp, false), PortAction::Reset);
        assert_eq!(classify_root_port(PORTSC_PP | PORTSC_CCS | (3 << 10), false), PortAction::Reset);
        assert_eq!(classify_root_port(PORTSC_PP | ((PLS_RX_DETECT as u32) << 5), true), PortAction::Ignore);
        assert_eq!(parse_protocol_cap((0x03 << 24) | (EXT_CAP_PROTOCOL as u32), (6 << 8) | 13), Some((3, 13, 6)));
        assert_eq!(parse_protocol_cap((0x03 << 24) | (EXT_CAP_PROTOCOL as u32), 0), None);
    }

    #[test]
    fn ext_cap_walker_and_endpoint_context_math() {
        let mut caps = Vec::new();
        walk_ext_caps(
            0x100,
            0x200,
            |off| match off {
                0x100 => (EXT_CAP_LEGACY as u32) | (4 << 8) | USBLEGSUP_BIOS_OWNED,
                0x110 => (EXT_CAP_PROTOCOL as u32) | (0x03 << 24),
                _ => 0,
            },
            |c| caps.push((c.id, c.offset)),
        );
        assert_eq!(caps, vec![(EXT_CAP_LEGACY, 0x100), (EXT_CAP_PROTOCOL, 0x110)]);

        let mut count = 0;
        walk_ext_caps(0x102, 0x200, |_| 0x0001_0101, |_| count += 1);
        walk_ext_caps(0x100, 0x200, |_| u32::MAX, |_| count += 1);
        assert_eq!(count, 0);
        walk_ext_caps(0x100, 0x10000, |_| (1 << 8) | 0xFE, |_| count += 1);
        assert_eq!(count, 64);

        let ctl = usblegctlsts_disable_smi(USBLEGCTLSTS_SMI_ENABLES | (1 << 16));
        assert_eq!(ctl & USBLEGCTLSTS_SMI_ENABLES, 0);
        assert_eq!(ctl & USBLEGCTLSTS_RW1C_STATUS, USBLEGCTLSTS_RW1C_STATUS);

        assert_eq!([0x00, 0x81, 0x01, 0x8F].map(endpoint_dci), [Some(1), Some(3), Some(2), Some(31)]);
        assert_eq!(
            [(UsbSpeed::Low, 1), (UsbSpeed::Full, 8), (UsbSpeed::Full, 255), (UsbSpeed::High, 4), (UsbSpeed::Super, 1),]
                .map(|(s, i)| xhci_interrupt_interval(s, i)),
            [3, 6, 10, 3, 0]
        );

        let ep = encode_ep_ctx(EP_TYPE_INTERRUPT_IN, 8, 0, 6, 0x1000_0C00, true, 0);
        assert_eq!((ep[0] >> 16) & 0xFF, 6);
        assert_eq!((ep[1] >> 1) & 3, 3);
        assert_eq!((ep[1] >> 3) & 7, EP_TYPE_INTERRUPT_IN as u32);
        assert_eq!(ep[1] >> 16, 8);
        assert_eq!(ep[2], 0x1000_0C01);
        assert_eq!(ep[4], (8 << 16) | 8);

        // SuperSpeed endpoint with explicit wBytesPerInterval override.
        let ss_ep = encode_ep_ctx(EP_TYPE_INTERRUPT_IN, 64, 2, 3, 0x2000_1000, false, 192);
        assert_eq!(ss_ep[2], 0x2000_1000); // DCS = 0
        assert_eq!((ss_ep[1] >> 8) & 0xFF, 2); // Max Burst = 2
        assert_eq!(ss_ep[4] >> 16, 192); // Max ESIT Payload Lo = wBytesPerInterval
    }

    #[test]
    fn set_tr_dequeue_pointer_dcs_bit_tracks_ring_cycle() {
        let mut ring = ProducerRing::new(0x4000_0800, 4);
        assert!(ring.cycle);

        // Before wrap: DCS must be 1.
        let dq1 = Trb::set_tr_dequeue(ring.enqueue_addr(), ring.cycle, 5, 3);
        assert_eq!(dq1.trb_type(), TRB_SET_TR_DEQUEUE);
        assert_eq!(dq1.param, 0x4000_0800 | TRB_DEQUEUE_DCS);
        assert_eq!((dq1.control >> 24) & 0xFF, 5);
        assert_eq!((dq1.control >> 16) & 0x1F, 3);

        // Push 3 TRBs to wrap across Link TRB -> cycle flips to false.
        let _ = ring.push(Trb::normal(0x1000, 8, true, true));
        let _ = ring.push(Trb::normal(0x1010, 8, true, true));
        let last = ring.push(Trb::normal(0x1020, 8, true, true));
        assert!(last.wrap_link.is_some());
        assert!(!ring.cycle);
        assert_eq!(ring.enqueue_addr(), 0x4000_0800);

        // After wrap: DCS MUST be 0, and unaligned low bits are masked out cleanly.
        let dq0 = Trb::set_tr_dequeue(ring.enqueue_addr() | 0xE, ring.cycle, 5, 3);
        assert_eq!(dq0.param, 0x4000_0800);
        assert_eq!(dq0.param & TRB_DEQUEUE_DCS, 0);

        // After Reset, ring returns to base with cycle = true -> DCS = 1.
        ring.reset();
        let dq_reset = Trb::set_tr_dequeue(ring.enqueue_addr(), ring.cycle, 5, 1);
        assert_eq!(dq_reset.param, 0x4000_0800 | TRB_DEQUEUE_DCS);
    }

    #[test]
    fn producer_and_event_ring_wrap_cycle_and_trb_decode() {
        let mut ring = ProducerRing::new(0x2000_0000, 4);
        let mut wraps = 0;
        for step in 0..10 {
            let cyc = (step / 3) % 2 == 0;
            let e = ring.push(Trb::cmd(TRB_NOOP_CMD, 0, 0, 0, 0));
            assert_eq!(e.index, step % 3);
            assert_eq!(e.trb_addr, 0x2000_0000 + ((step % 3) as u64) * 16);
            assert_eq!(e.trb.cycle(), cyc);
            assert_eq!(e.trb.trb_type(), TRB_NOOP_CMD);
            if step % 3 == 2 {
                let (li, link) = e.wrap_link.expect("link TRB");
                assert_eq!(li, 3);
                assert_eq!(link.trb_type(), TRB_LINK);
                assert_eq!(link.param, 0x2000_0000);
                assert_eq!(link.cycle(), cyc);
                assert_ne!(link.control & TRB_FLAG_TC, 0);
                wraps += 1;
            }
        }
        assert_eq!(wraps, 3);

        let mut ev = EventRing::new(0x3000_0000, 4);
        assert_eq!(ev.erst_entry(), [0x3000_0000, 0, 4, 0]);
        for i in 0..10u8 {
            let cyc = (i / 4) % 2 == 0;
            let wrong = Trb::new(0, (CC_SUCCESS as u32) << 24, ((TRB_CMD_COMPLETION as u32) << 10) | ((!cyc) as u32));
            assert!(ev.try_pop(wrong).is_none());

            let good = Trb::new(
                0x2000_0010,
                (CC_SUCCESS as u32) << 24,
                ((TRB_CMD_COMPLETION as u32) << 10) | ((i as u32 + 1) << 24) | (cyc as u32),
            );
            assert_eq!(
                ev.try_pop(good),
                Some(EventTrb::CommandCompletion { cmd_trb_ptr: 0x2000_0010, completion_code: CC_SUCCESS, slot_id: i + 1 })
            );
            let next = ((i as usize) + 1) % 4;
            assert_eq!(ev.dequeue_index(), next);
            assert_eq!(ev.erdp_value(), (0x3000_0000 + (next as u64) * 16) | ERDP_EHB);
        }

        let setup = Trb::setup(setup_get_descriptor(DESC_DEVICE, 0, 0, 18), TRT_IN_DATA);
        assert_eq!(setup.trb_type(), TRB_SETUP);
        assert_eq!(setup.status, 8);
        assert_ne!(setup.control & TRB_FLAG_IDT, 0);
        assert_eq!((setup.control >> 16) & 3, TRT_IN_DATA);

        let xfer =
            Trb::new(0x4000_1000, ((CC_SHORT_PACKET as u32) << 24) | 4, ((TRB_TRANSFER_EVENT as u32) << 10) | (3 << 16) | (2 << 24) | 1);
        assert_eq!(
            EventTrb::decode(xfer),
            EventTrb::Transfer { trb_ptr: 0x4000_1000, residual: 4, completion_code: CC_SHORT_PACKET, dci: 3, slot_id: 2 }
        );

        let port = Trb::new(5u64 << 24, (CC_SUCCESS as u32) << 24, ((TRB_PORT_STATUS_CHANGE as u32) << 10) | 1);
        assert_eq!(EventTrb::decode(port), EventTrb::PortStatusChange { port_id: 5, completion_code: CC_SUCCESS });
    }

    #[test]
    fn usb_descriptor_parser_mtt_hub_ss_companion_and_hostile_inputs() {
        // Composite keyboard + mouse config descriptor.
        let cfg: [u8; 59] = [
            9, 2, 59, 0, 2, 1, 0, 0xA0, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, 63, 0, 7, 5, 0x81, 3, 8, 0, 10, 9, 4,
            1, 0, 1, 3, 1, 2, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, 52, 0, 7, 5, 0x82, 3, 4, 0, 8,
        ];
        let p = ConfigSummary::parse(&cfg).expect("composite config");
        assert_eq!(p.config_value, 1);
        assert_eq!(p.hid_count, 2);
        assert_eq!(p.hids[0].unwrap().ep_in.ep_addr, 0x81);
        assert_eq!(p.hids[1].unwrap().ep_in.ep_addr, 0x82);

        // High-Speed Multi-TT Hub with Alt 0 (Single-TT) and Alt 1 (Multi-TT).
        let mtt_hub_cfg: [u8; 41] = [
            9,
            2,
            41,
            0,
            1,
            1,
            0,
            0xE0,
            0,
            // Interface 0, Alt 0, Hub, Single-TT (protocol = 1)
            9,
            4,
            0,
            0,
            1,
            CLASS_HUB,
            0,
            HUB_PROTO_HS_SINGLE_TT,
            0,
            7,
            5,
            0x81,
            3,
            1,
            0,
            12,
            // Interface 0, Alt 1, Hub, Multi-TT (protocol = 2)
            9,
            4,
            0,
            1,
            1,
            CLASS_HUB,
            0,
            HUB_PROTO_HS_MULTI_TT,
            0,
            7,
            5,
            0x81,
            3,
            2,
            0,
            12,
        ];
        let mh = ConfigSummary::parse(&mtt_hub_cfg).expect("MTT hub config");
        assert!(mh.is_hub);
        assert_eq!(mh.hub_iface, Some(0));
        assert_eq!(mh.hub_mtt_alt, Some(1));
        assert_eq!(mh.hub_ep.unwrap().max_packet_size, 1);
        assert_eq!(mh.hub_mtt_ep.unwrap().max_packet_size, 2);

        // SuperSpeed Hub config with SuperSpeed Endpoint Companion Descriptor (0x30).
        let ss_hub_cfg: [u8; 31] = [
            9,
            2,
            31,
            0,
            1,
            1,
            0,
            0xE0,
            0,
            9,
            4,
            0,
            0,
            1,
            CLASS_HUB,
            0,
            0,
            0,
            7,
            5,
            0x81,
            3,
            2,
            0,
            8,
            6,
            DESC_SS_EP_COMPANION,
            3,
            0,
            16,
            0,
        ];
        let sh = ConfigSummary::parse(&ss_hub_cfg).expect("SS hub config");
        let ep = sh.hub_ep.unwrap();
        assert_eq!(ep.max_burst, 3);
        assert_eq!(ep.bytes_per_interval, 16);

        // USB 2.0 and USB 3.x Hub Descriptors.
        let hd2 = HubDescriptor::parse(&[9, DESC_HUB_2, 4, 0x29, 0x00, 50, 0, 0, 0xFF]).expect("hub2");
        assert_eq!(hd2.num_ports, 4);
        assert_eq!(hd2.tt_think_time, 1);
        assert_eq!(hd2.pwr_on_2_pwr_good_2ms, 50);
        assert_eq!(hd2.power_good_ns(), 100_000_000);

        let hd3 = HubDescriptor::parse(&[12, DESC_HUB_3, 4, 0x69, 0x00, 25, 0, 0, 0, 0, 0, 0]).expect("hub3");
        assert_eq!(hd3.num_ports, 4);
        assert_eq!(hd3.tt_think_time, 0); // Always 0 for USB 3.x hubs
        assert_eq!(hd3.power_good_ns(), 50_000_000);

        // UTF-16LE string descriptor decoding.
        let mut out = [0u8; 16];
        let n = decode_string_descriptor(&[12, DESC_STRING, b'U', 0, b'S', 0, b'B', 0, 1, 0, b' ', 0], &mut out);
        assert_eq!(&out[..n], b"USB");

        // Hostile / random descriptors never panic.
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut buf = [0u8; 96];
        for len in 0..=96 {
            for b in &mut buf[..len] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (seed >> 32) as u8;
            }
            let _ = DeviceDescriptor::parse(&buf[..len]);
            let _ = DeviceDescriptor::parse_ep0_mps(&buf[..len]);
            let _ = ConfigSummary::parse(&buf[..len]);
            let _ = HubDescriptor::parse(&buf[..len]);
            let _ = decode_string_descriptor(&buf[..len], &mut out);
        }
        assert!(ConfigSummary::parse(&[9, DESC_CONFIG, 20, 0, 1, 1, 0, 0x80, 50, 0, DESC_INTERFACE, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_some());
    }

    #[test]
    fn hid_multi_report_id_vendor_starvation_isolation_and_nkro() {
        let b = |code, down| Event::Button { code, down };

        // Build a Logitech/Keychron-style descriptor with 10 vendor Report IDs (0x10..=0x19)
        // BEFORE Report ID 1 (Keyboard), Report ID 2 (Mouse), Report ID 3 (Consumer),
        // and Report ID 4 (Secondary Tablet/Stylus with its own buttons).
        let mut desc = Vec::new();
        for vid in 0x10u8..=0x19 {
            desc.extend_from_slice(&[
                0x06, 0x00, 0xFF, // Usage Page (Vendor Defined 0xFF00)
                0x09, 0x01, // Usage (Vendor 1)
                0xA1, 0x01, // Collection (Application)
                0x85, vid, //   Report ID (vid)
                0x09, 0x01, //   Usage (Vendor 1)
                0x15, 0x00, //   Logical Minimum (0)
                0x26, 0xFF, 0x00, //   Logical Maximum (255)
                0x75, 0x08, //   Report Size (8)
                0x95, 0x06, //   Report Count (6)
                0x81, 0x02, //   Input (Data, Var, Abs)
                0xC0, // End Collection
            ]);
        }
        // Report ID 1: Keyboard
        desc.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95,
            0x08, 0x81, 0x02, 0x75, 0x08, 0x95, 0x06, 0x15, 0x00, 0x25, 0x65, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, 0xC0,
        ]);
        // Report ID 2: Mouse (5 buttons + 12-bit rel X/Y + 8-bit wheel)
        desc.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95,
            0x05, 0x81, 0x02, 0x75, 0x03, 0x95, 0x01, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x16, 0x01, 0xF8, 0x26, 0xFF, 0x07,
            0x75, 0x0C, 0x95, 0x02, 0x81, 0x06, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xC0,
        ]);
        // Report ID 3: Consumer Control (media keys — ignored, must NOT interfere)
        desc.extend_from_slice(&[
            0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x03, 0x19, 0x00, 0x2A, 0x3C, 0x02, 0x15, 0x00, 0x26, 0x3C, 0x02, 0x75, 0x10, 0x95,
            0x01, 0x81, 0x00, 0xC0,
        ]);
        // Report ID 4: Secondary Pointer/Buttons (verifies per-Report-ID button isolation!)
        desc.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x04, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95,
            0x03, 0x81, 0x02, 0x75, 0x05, 0x95, 0x01, 0x81, 0x01, 0xC0,
        ]);

        let cmap = parse_report_descriptor(&desc).expect("composite multi-report-id");
        assert!(cmap.uses_report_ids);
        assert_eq!(cmap.kind(), Some(HidKind::Composite));
        assert_eq!(cmap.count, 3); // IDs 1, 2, 4 (all 10 vendor IDs + consumer ID compacted away)

        let mut cdec = HidDecoder::new(cmap);
        // Report ID 1: press LCtrl + 'A' (duplicate 'A' deduped).
        assert_eq!(
            decode(&mut cdec, &[0x01, 0x01, 0x04, 0x04, 0, 0, 0, 0]),
            vec![Event::Key { usage: 0xE0, down: true }, Event::Key { usage: 0x04, down: true }]
        );
        // Report ID 2: press BTN_BACK + rel(-1, 10) + wheel(-3).
        assert_eq!(
            decode(&mut cdec, &[0x02, 0x08, 0xFF, 0xAF, 0x00, (-3i8) as u8]),
            vec![b(BTN_BACK, true), Event::RelMotion { dx: -1, dy: 10 }, Event::Wheel { dx: 0, dy: -3 }]
        );
        // Report ID 3 (consumer) and unknown ID 0x99: ignored, zero events, held state intact!
        assert!(decode(&mut cdec, &[0x03, 0xE9, 0x00]).is_empty());
        assert!(decode(&mut cdec, &[0x10, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]).is_empty());
        assert!(decode(&mut cdec, &[0x99, 0x01, 0x02]).is_empty());
        // Report ID 4 (all buttons up): MUST NOT release Report ID 2's held BTN_BACK!
        assert!(decode(&mut cdec, &[0x04, 0x00]).is_empty());
        // Release all emits held keys from Report ID 1 and held BTN_BACK from Report ID 2.
        let mut rel = Vec::new();
        cdec.release_all(|e| rel.push(e));
        assert_eq!(rel, vec![Event::Key { usage: 0xE0, down: false }, Event::Key { usage: 0x04, down: false }, b(BTN_BACK, false),]);

        // NKRO 1-bit keyboard bitmap descriptor (Report ID 1: 8-bit mods + 104-bit key bitmap).
        let nkro_desc: &[u8] = &[
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95,
            0x08, 0x81, 0x02, 0x05, 0x07, 0x19, 0x00, 0x29, 0x67, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x68, 0x81, 0x02, 0xC0,
        ];
        let nmap = parse_report_descriptor(nkro_desc).expect("nkro");
        assert_eq!(nmap.kind(), Some(HidKind::Keyboard));
        let mut ndec = HidDecoder::new(nmap);
        let mut rep = [0u8; 15]; // 1B report ID + 1B mods + 13B (104 bits)
        rep[0] = 0x01;
        rep[1] = 0x02; // LShift
        rep[2] = (1 << 4) | (1 << 5); // usages 0x04 ('a') and 0x05 ('b')
        rep[3] = 1 << 0; // usage 0x08 ('e')
        assert_eq!(
            decode(&mut ndec, &rep),
            vec![
                Event::Key { usage: 0xE1, down: true },
                Event::Key { usage: 0x04, down: true },
                Event::Key { usage: 0x05, down: true },
                Event::Key { usage: 0x08, down: true },
            ]
        );
        let mut nrel = Vec::new();
        ndec.release_all(|e| nrel.push(e));
        assert_eq!(
            nrel,
            vec![
                Event::Key { usage: 0xE1, down: false },
                Event::Key { usage: 0x04, down: false },
                Event::Key { usage: 0x05, down: false },
                Event::Key { usage: 0x08, down: false },
            ]
        );
    }

    #[test]
    fn hid_mouse_wheel_tablet_bit_extraction_and_hostile() {
        let b = |code, down| Event::Button { code, down };
        let mouse: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95,
            0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81,
            0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0,
        ];
        let map = parse_report_descriptor(mouse).expect("mouse");
        assert_eq!(map.kind(), Some(HidKind::Pointer));
        let mut dec = HidDecoder::new(map);
        assert_eq!(
            decode(&mut dec, &[0x03, (-5i8) as u8, 12, 2]),
            vec![b(BTN_LEFT, true), b(BTN_RIGHT, true), Event::RelMotion { dx: -5, dy: 12 }, Event::Wheel { dx: 0, dy: 2 }]
        );
        assert_eq!(
            decode(&mut dec, &[0x06, 0, 0, (-1i8) as u8]),
            vec![b(BTN_LEFT, false), b(BTN_MIDDLE, true), Event::Wheel { dx: 0, dy: -1 }]
        );

        let tablet: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95,
            0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xFF,
            0x7F, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xC0, 0xC0,
        ];
        let mut tdec = HidDecoder::new(parse_report_descriptor(tablet).expect("tablet"));
        assert_eq!(decode(&mut tdec, &[0x01, 0x00, 0x40, 0xFF, 0x7F]), vec![b(BTN_LEFT, true), Event::AbsMotion { x: 16384, y: 32767 }]);

        assert_eq!(extract_i32(&[0xFF, 0xAF, 0x00], 0, 12), Some(-1));
        assert_eq!(extract_i32(&[0xFF, 0xAF, 0x00], 12, 12), Some(10));
        assert_eq!(extract_u32(&[0xFF], 0, 9), None);

        assert!(parse_report_descriptor(&[0x05, 0x01, 0x75, 0xFF, 0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0x81, 0x02, 0xFE, 0xFF]).is_none());
        let mut seed = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut buf = [0u8; 128];
        for len in 0..=128 {
            for byte in &mut buf[..len] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *byte = (seed >> 24) as u8;
            }
            let _ = parse_report_descriptor(&buf[..len]);
        }
    }

    #[test]
    fn boot_keyboard_error_rollover_postfail_undefined_and_badge_routing() {
        let k = |usage, down| Event::Key { usage, down };
        assert_eq!(HidMap::boot_fallback(HID_SUBCLASS_BOOT, HID_PROTO_KEYBOARD).and_then(|m| m.kind()), Some(HidKind::Keyboard));
        assert_eq!(HidMap::boot_fallback(HID_SUBCLASS_BOOT, HID_PROTO_MOUSE).and_then(|m| m.kind()), Some(HidKind::Pointer));
        assert_eq!(HidMap::boot_fallback(0, HID_PROTO_KEYBOARD), None);

        let mut dec = HidDecoder::new(HidMap::boot_keyboard());
        assert_eq!(decode(&mut dec, &[0x02, 0, 0x04, 0x05, 0, 0, 0, 0]), vec![k(0xE1, true), k(0x04, true), k(0x05, true)]);
        // ErrorRollOver (0x01), POSTFail (0x02), ErrorUndefined (0x03), and truncated reports
        // MUST preserve all currently held keys without emitting bogus releases or presses.
        assert!(
            decode(
                &mut dec,
                &[0x02, 0, KEY_ERR_ROLLOVER, KEY_ERR_ROLLOVER, KEY_ERR_ROLLOVER, KEY_ERR_ROLLOVER, KEY_ERR_ROLLOVER, KEY_ERR_ROLLOVER]
            )
            .is_empty()
        );
        assert!(
            decode(&mut dec, &[0x02, 0, KEY_POST_FAIL, KEY_POST_FAIL, KEY_POST_FAIL, KEY_POST_FAIL, KEY_POST_FAIL, KEY_POST_FAIL])
                .is_empty()
        );
        assert!(
            decode(
                &mut dec,
                &[
                    0x02,
                    0,
                    KEY_ERR_UNDEFINED,
                    KEY_ERR_UNDEFINED,
                    KEY_ERR_UNDEFINED,
                    KEY_ERR_UNDEFINED,
                    KEY_ERR_UNDEFINED,
                    KEY_ERR_UNDEFINED
                ]
            )
            .is_empty()
        );
        assert!(decode(&mut dec, &[0x02, 0, 0x04, KEY_ERR_ROLLOVER, 0, 0, 0, 0]).is_empty());
        assert!(decode(&mut dec, &[0x02, 0, 0x04]).is_empty());

        // Returning to a normal report releases only keys actually released (0xE1 & 0x04),
        // keeps 0x05 held, and presses 0x06.
        assert_eq!(decode(&mut dec, &[0x00, 0, 0x05, 0x06, 0, 0, 0, 0]), vec![k(0xE1, false), k(0x04, false), k(0x06, true)]);
        let mut rel = Vec::new();
        dec.release_all(|e| rel.push(e));
        assert_eq!(rel, vec![k(0x05, false), k(0x06, false)]);

        let mut r = BadgeRouter::new();
        assert_eq!(r.lookup(0), None);
        let bk = r.register(1, 0, HidKind::Keyboard).unwrap();
        let bm = r.register(2, 0, HidKind::Pointer).unwrap();
        let bt = r.register(3, 0, HidKind::Tablet).unwrap();
        let bc = r.register(3, 1, HidKind::Composite).unwrap();
        assert!(bk > 0 && bk < bm && bm < bt && bt < bc);
        assert_eq!(
            [HidKind::Keyboard, HidKind::Pointer, HidKind::Tablet, HidKind::Composite].map(|x| x.meta().0),
            ["usbkbd", "usbmouse", "usbtablet", "usbhid"]
        );
        assert_eq!(r.lookup(bk), Some(HidRoute { badge: bk, slot_id: 1, hid_idx: 0, kind: HidKind::Keyboard }));
        assert_eq!(r.unregister_slot(2), 1);
        assert_eq!(r.lookup(bm), None);
        assert_eq!(r.lookup(bk).unwrap().slot_id, 1);
        assert_eq!(r.count(), 3);
        let bm2 = r.register(2, 0, HidKind::Pointer).unwrap();
        assert!(bm2 > bc && r.lookup(bm).is_none() && r.lookup(bm2).unwrap().slot_id == 2);
        assert!(r.unregister_badge(bc).is_some() && r.lookup(bc).is_none() && r.lookup(bt).unwrap().kind == HidKind::Tablet);
    }

    #[test]
    fn isoch_trb_endpoint_context_and_periodic_bandwidth_scheduling() {
        // Isoch TRB encoding with SIA=true and explicit frame_id.
        let t_sia = Trb::isoch(0x8000_0000, 3072, 2, 0, true, true, None);
        assert_eq!(t_sia.trb_type(), TRB_ISOCH);
        assert_eq!(t_sia.status & 0x1_FFFF, 3072);
        assert_ne!(t_sia.control & TRB_FLAG_SIA, 0);
        assert_ne!(t_sia.control & TRB_FLAG_IOC, 0);
        assert_ne!(t_sia.control & TRB_FLAG_ISP, 0);
        assert_eq!((t_sia.control >> 7) & 3, 2);

        let t_fid = Trb::isoch(0x8000_1000, 1024, 0, 1, true, false, Some(0x3A5));
        assert_eq!(t_fid.control & TRB_FLAG_SIA, 0);
        assert_eq!((t_fid.control >> 20) & 0x7FF, 0x3A5);

        // Isochronous Endpoint Context MUST have CErr == 0 per xHCI 1.2 §6.2.3.1.
        let ep = encode_ep_ctx(EP_TYPE_ISOCH_IN, 1024, 2, xhci_isoch_interval(UsbSpeed::High, 1), 0x4000_0000, true, 3072);
        assert_eq!((ep[0] >> 16) & 0xFF, 0);
        assert_eq!((ep[1] >> 1) & 3, 0, "CErr must be 0 for Isochronous endpoints");
        assert_eq!((ep[1] >> 3) & 7, EP_TYPE_ISOCH_IN as u32);
        assert_eq!((ep[1] >> 8) & 0xFF, 2);
        assert_eq!(ep[1] >> 16, 1024);
        assert_eq!(ep[4] >> 16, 3072);
        assert_eq!(ep[4] & 0xFFFF, 3072);

        assert_eq!(xhci_isoch_interval(UsbSpeed::Full, 1), 3);
        assert_eq!(xhci_isoch_interval(UsbSpeed::High, 1), 0);
        assert_eq!(xhci_isoch_interval(UsbSpeed::Super, 4), 3);

        // Periodic bandwidth tracker enforces USB 2.0 HS microframe ceiling and releases cleanly.
        let mut bw = PeriodicBandwidthTracker::new();
        let c1 = bw.try_reserve(UsbSpeed::High, 3072, 0).expect("3072 B/uframe fits HS cap");
        assert_eq!(c1, 3072);
        assert!(bw.try_reserve(UsbSpeed::High, 3072, 0).is_none(), "second 3072 B/uframe exceeds HS periodic budget");
        bw.release(c1);
        assert_eq!(bw.reserved(), 0);
        assert!(bw.try_reserve(UsbSpeed::High, 3072, 0).is_some());
    }
}
