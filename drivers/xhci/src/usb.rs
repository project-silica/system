//! Total, panic-free USB 2.0/3.x Descriptor parser, UTF-16LE string decoder, and Setup builders.
#![forbid(unsafe_code)]

pub const MAX_HID_INTERFACES: usize = 4;

// Standard & Class-Specific USB Descriptor Types.
pub const DESC_DEVICE: u8 = 1;
pub const DESC_CONFIG: u8 = 2;
pub const DESC_STRING: u8 = 3;
pub const DESC_INTERFACE: u8 = 4;
pub const DESC_ENDPOINT: u8 = 5;
pub const DESC_HID: u8 = 0x21;
pub const DESC_HID_REPORT: u8 = 0x22;
pub const DESC_HUB_2: u8 = 0x29;
pub const DESC_HUB_3: u8 = 0x2A;
pub const DESC_SS_EP_COMPANION: u8 = 0x30;

// USB Interface / Device Classes & Protocols.
pub const CLASS_HID: u8 = 0x03;
pub const CLASS_HUB: u8 = 0x09;
pub const CLASS_VIDEO: u8 = 0x0E;
pub const HID_SUBCLASS_BOOT: u8 = 0x01;
pub const HID_PROTO_KEYBOARD: u8 = 0x01;
pub const HID_PROTO_MOUSE: u8 = 0x02;
pub const HUB_PROTO_HS_SINGLE_TT: u8 = 0x01;
pub const HUB_PROTO_HS_MULTI_TT: u8 = 0x02;
pub const EP_ATTR_ISOCH: u8 = 0x01;
pub const EP_ATTR_INTERRUPT: u8 = 0x03;

// Hub Class Port Feature Selectors (USB 2.0 §11.24.2 / USB 3.2 §10.16.2).
pub const HUB_FEAT_PORT_RESET: u16 = 4;
pub const HUB_FEAT_PORT_POWER: u16 = 8;
pub const HUB_FEAT_C_PORT_CONNECTION: u16 = 16;
pub const HUB_FEAT_C_PORT_ENABLE: u16 = 17;
pub const HUB_FEAT_C_PORT_SUSPEND: u16 = 18;
pub const HUB_FEAT_C_PORT_OVER_CURRENT: u16 = 19;
pub const HUB_FEAT_C_PORT_RESET: u16 = 20;
pub const HUB_FEAT_C_PORT_LINK_STATE: u16 = 25;
pub const HUB_FEAT_C_PORT_CONFIG_ERROR: u16 = 26;
pub const HUB_FEAT_C_BH_PORT_RESET: u16 = 29;

// Hub Port Status (`wPortStatus`) bits.
pub const HUB_PORT_STAT_CONNECTION: u16 = 1 << 0;
pub const HUB_PORT_STAT_ENABLE: u16 = 1 << 1;
pub const HUB_PORT_STAT_SUSPEND: u16 = 1 << 2;
pub const HUB_PORT_STAT_OVER_CURRENT: u16 = 1 << 3;
pub const HUB_PORT_STAT_RESET: u16 = 1 << 4;
pub const HUB_PORT_STAT_LOW_SPEED: u16 = 1 << 9;
pub const HUB_PORT_STAT_HIGH_SPEED: u16 = 1 << 10;

// Hub Port Change (`wPortChange`) bits.
pub const HUB_PORT_CHG_CONNECTION: u16 = 1 << 0;
pub const HUB_PORT_CHG_ENABLE: u16 = 1 << 1;
pub const HUB_PORT_CHG_SUSPEND: u16 = 1 << 2;
pub const HUB_PORT_CHG_OVER_CURRENT: u16 = 1 << 3;
pub const HUB_PORT_CHG_RESET: u16 = 1 << 4;
pub const HUB_PORT_CHG_BH_RESET: u16 = 1 << 5;
pub const HUB_PORT_CHG_LINK_STATE: u16 = 1 << 6;
pub const HUB_PORT_CHG_CONFIG_ERROR: u16 = 1 << 7;

// ---------------------------------------------------------------------------
// Control Transfer Setup Packet Builders
// ---------------------------------------------------------------------------

pub const fn setup_packet(bm_req: u8, req: u8, val: u16, idx: u16, len: u16) -> [u8; 8] {
    let [v0, v1] = val.to_le_bytes();
    let [i0, i1] = idx.to_le_bytes();
    let [l0, l1] = len.to_le_bytes();
    [bm_req, req, v0, v1, i0, i1, l0, l1]
}

pub const fn setup_get_descriptor(ty: u8, idx: u8, lang: u16, len: u16) -> [u8; 8] {
    setup_packet(0x80, 0x06, ((ty as u16) << 8) | (idx as u16), lang, len)
}

pub const fn setup_set_configuration(config_value: u8) -> [u8; 8] {
    setup_packet(0x00, 0x09, config_value as u16, 0, 0)
}

pub const fn setup_set_interface(interface_num: u8, alt_setting: u8) -> [u8; 8] {
    setup_packet(0x01, 0x0B, alt_setting as u16, interface_num as u16, 0)
}

/// Standard `CLEAR_FEATURE(ENDPOINT_HALT)` for recovering a STALLed non-EP0 endpoint.
pub const fn setup_clear_ep_halt(ep_addr: u8) -> [u8; 8] {
    setup_packet(0x02, 0x01, 0, ep_addr as u16, 0)
}

pub const fn setup_hid_set_idle(interface_num: u8, duration: u8, report_id: u8) -> [u8; 8] {
    setup_packet(0x21, 0x0A, ((duration as u16) << 8) | (report_id as u16), interface_num as u16, 0)
}

pub const fn setup_hid_set_protocol(interface_num: u8, report_protocol: bool) -> [u8; 8] {
    setup_packet(0x21, 0x0B, report_protocol as u16, interface_num as u16, 0)
}

pub const fn setup_hid_get_report_descriptor(interface_num: u8, len: u16) -> [u8; 8] {
    setup_packet(0x81, 0x06, (DESC_HID_REPORT as u16) << 8, interface_num as u16, len)
}

pub const fn setup_hub_get_descriptor(desc_type: u8, len: u16) -> [u8; 8] {
    setup_packet(0xA0, 0x06, (desc_type as u16) << 8, 0, len)
}

/// SuperSpeed Hub `SET_HUB_DEPTH` request (USB 3.2 §10.16.2.9).
pub const fn setup_hub_set_depth(hub_depth: u8) -> [u8; 8] {
    setup_packet(0x20, 0x0C, hub_depth as u16, 0, 0)
}

pub const fn setup_hub_get_port_status(port: u8) -> [u8; 8] {
    setup_packet(0xA3, 0x00, 0, port as u16, 4)
}

pub const fn setup_hub_port_feature(port: u8, feat: u16, set: bool) -> [u8; 8] {
    let req = if set { 0x03 } else { 0x01 };
    setup_packet(0x23, req, feat, port as u16, 0)
}

// ---------------------------------------------------------------------------
// USB Descriptor Parsers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub dev_class: u8,
    pub dev_protocol: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub i_product: u8,
}

impl DeviceDescriptor {
    pub fn parse_ep0_mps(buf: &[u8]) -> Option<u16> {
        if buf.len() < 8 || buf[0] < 8 || buf[1] != DESC_DEVICE {
            return None;
        }
        // USB 3.x encodes bMaxPacketSize0 as a power-of-two exponent (9 => 512 B).
        if buf[3] >= 3 { Some(1u16 << (buf[7] as u32).clamp(3, 9)) } else { matches!(buf[7], 8 | 16 | 32 | 64).then_some(buf[7] as u16) }
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 18 || buf[0] < 18 || buf[1] != DESC_DEVICE {
            return None;
        }
        Some(Self {
            dev_class: buf[4],
            dev_protocol: buf[6],
            vendor_id: u16::from_le_bytes([buf[8], buf[9]]),
            product_id: u16::from_le_bytes([buf[10], buf[11]]),
            i_product: buf[15],
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptInEndpoint {
    pub ep_addr: u8,
    pub max_packet_size: u16,
    pub max_burst: u8,
    pub interval: u8,
    pub bytes_per_interval: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidInterface {
    pub interface_num: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub report_desc_len: u16,
    pub ep_in: InterruptInEndpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigSummary {
    pub config_value: u8,
    pub total_length: u16,
    pub hid_count: usize,
    pub hids: [Option<HidInterface>; MAX_HID_INTERFACES],
    pub is_hub: bool,
    pub has_video: bool,
    pub hub_iface: Option<u8>,
    pub hub_ep: Option<InterruptInEndpoint>,
    pub hub_mtt_alt: Option<u8>,
    pub hub_mtt_ep: Option<InterruptInEndpoint>,
}

#[derive(Clone, Copy)]
struct ActiveHidParse {
    interface_num: u8,
    subclass: u8,
    protocol: u8,
    report_desc_len: u16,
    added: bool,
}

#[derive(Clone, Copy)]
enum CurrentIface {
    None,
    Hid(ActiveHidParse),
    HubDefault,
    HubMtt,
}

#[derive(Clone, Copy)]
enum LastEndpoint {
    None,
    Hid(usize),
    HubDefault,
    HubMtt,
}

impl ConfigSummary {
    pub fn parse_header(buf: &[u8]) -> Option<(u8, u16)> {
        if buf.len() < 9 || buf[0] < 9 || buf[1] != DESC_CONFIG {
            return None;
        }
        let total = u16::from_le_bytes([buf[2], buf[3]]);
        (total >= 9).then_some((buf[5], total))
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        let (config_value, total_length) = Self::parse_header(buf)?;
        let limit = buf.len().min(total_length as usize);

        let mut out = Self {
            config_value,
            total_length,
            hid_count: 0,
            hids: [None; MAX_HID_INTERFACES],
            is_hub: false,
            has_video: false,
            hub_iface: None,
            hub_ep: None,
            hub_mtt_alt: None,
            hub_mtt_ep: None,
        };

        let mut cur = CurrentIface::None;
        let mut last_ep = LastEndpoint::None;
        let mut pos = buf[0] as usize;
        let mut steps = 0usize;

        while pos + 2 <= limit && steps < 256 {
            steps += 1;
            let len = buf[pos] as usize;
            let ty = buf[pos + 1];
            if len < 2 || pos.checked_add(len).is_none_or(|end| end > limit) {
                break;
            }
            let d = &buf[pos..pos + len];
            match ty {
                DESC_INTERFACE if d.len() >= 9 => {
                    let iface_num = d[2];
                    let alt_setting = d[3];
                    let class = d[5];
                    let subclass = d[6];
                    let protocol = d[7];
                    last_ep = LastEndpoint::None;

                    if alt_setting == 0 && class == CLASS_HID {
                        cur = CurrentIface::Hid(ActiveHidParse {
                            interface_num: iface_num,
                            subclass,
                            protocol,
                            report_desc_len: 0,
                            added: false,
                        });
                    } else if class == CLASS_HUB {
                        out.is_hub = true;
                        out.hub_iface.get_or_insert(iface_num);
                        if protocol == HUB_PROTO_HS_MULTI_TT {
                            out.hub_mtt_alt.get_or_insert(alt_setting);
                            cur = CurrentIface::HubMtt;
                        } else if alt_setting == 0 {
                            cur = CurrentIface::HubDefault;
                        } else {
                            cur = CurrentIface::None;
                        }
                    } else if class == CLASS_VIDEO {
                        out.has_video = true;
                        cur = CurrentIface::None;
                    } else {
                        cur = CurrentIface::None;
                    }
                }
                DESC_HID if d.len() >= 9 => {
                    if let CurrentIface::Hid(hid) = &mut cur {
                        let num_desc = (d[5] as usize).min(8);
                        for i in 0..num_desc {
                            let off = 6 + i * 3;
                            if off + 3 <= d.len() && d[off] == DESC_HID_REPORT {
                                hid.report_desc_len = u16::from_le_bytes([d[off + 1], d[off + 2]]);
                                break;
                            }
                        }
                    }
                }
                DESC_ENDPOINT if d.len() >= 7 => {
                    let addr = d[2];
                    let attr = d[3];
                    let raw_mps = u16::from_le_bytes([d[4], d[5]]);
                    let interval = d[6];
                    let mps = raw_mps & 0x07FF;
                    let is_intr_in = (attr & 3) == EP_ATTR_INTERRUPT && (addr & 0x80) != 0 && (addr & 0x0F) != 0;

                    if is_intr_in && mps > 0 {
                        let ep = InterruptInEndpoint {
                            ep_addr: addr,
                            max_packet_size: mps,
                            max_burst: ((raw_mps >> 11) & 3) as u8,
                            interval,
                            bytes_per_interval: 0,
                        };
                        match &mut cur {
                            CurrentIface::Hid(hid) if !hid.added => {
                                if out.hid_count < MAX_HID_INTERFACES {
                                    let idx = out.hid_count;
                                    out.hids[idx] = Some(HidInterface {
                                        interface_num: hid.interface_num,
                                        subclass: hid.subclass,
                                        protocol: hid.protocol,
                                        report_desc_len: hid.report_desc_len,
                                        ep_in: ep,
                                    });
                                    out.hid_count += 1;
                                    last_ep = LastEndpoint::Hid(idx);
                                }
                                hid.added = true;
                            }
                            CurrentIface::HubDefault => {
                                if out.hub_ep.is_none() {
                                    out.hub_ep = Some(ep);
                                    last_ep = LastEndpoint::HubDefault;
                                }
                            }
                            CurrentIface::HubMtt => {
                                if out.hub_mtt_ep.is_none() {
                                    out.hub_mtt_ep = Some(ep);
                                    // Also populate hub_ep if alt 0 itself is the MTT interface.
                                    out.hub_ep.get_or_insert(ep);
                                    last_ep = LastEndpoint::HubMtt;
                                }
                            }
                            _ => {
                                last_ep = LastEndpoint::None;
                            }
                        }
                    } else {
                        last_ep = LastEndpoint::None;
                    }
                }
                DESC_SS_EP_COMPANION if d.len() >= 6 => {
                    let max_burst = d[2] & 0x0F;
                    let bpi = u16::from_le_bytes([d[4], d[5]]);
                    match last_ep {
                        LastEndpoint::Hid(idx) => {
                            if let Some(hid) = &mut out.hids[idx] {
                                hid.ep_in.max_burst = max_burst;
                                hid.ep_in.bytes_per_interval = bpi;
                            }
                        }
                        LastEndpoint::HubDefault => {
                            if let Some(ep) = &mut out.hub_ep {
                                ep.max_burst = max_burst;
                                ep.bytes_per_interval = bpi;
                            }
                        }
                        LastEndpoint::HubMtt => {
                            if let Some(ep) = &mut out.hub_mtt_ep {
                                ep.max_burst = max_burst;
                                ep.bytes_per_interval = bpi;
                            }
                        }
                        LastEndpoint::None => {}
                    }
                    last_ep = LastEndpoint::None;
                }
                _ => {}
            }
            pos += len;
        }

        Some(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubDescriptor {
    pub num_ports: u8,
    pub pwr_on_2_pwr_good_2ms: u8,
    pub tt_think_time: u8,
}

impl HubDescriptor {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 7 || buf[0] < 7 || (buf[1] != DESC_HUB_2 && buf[1] != DESC_HUB_3) {
            return None;
        }
        let num_ports = buf[2].min(15);
        if num_ports == 0 {
            return None;
        }
        let characteristics = u16::from_le_bytes([buf[3], buf[4]]);
        let tt_think_time = if buf[1] == DESC_HUB_2 { ((characteristics >> 5) & 3) as u8 } else { 0 };
        Some(Self { num_ports, pwr_on_2_pwr_good_2ms: buf[5], tt_think_time })
    }

    /// Power-on to power-good settling time in nanoseconds (`bPwrOn2PwrGood * 2 ms`).
    pub const fn power_good_ns(&self) -> u64 {
        (self.pwr_on_2_pwr_good_2ms as u64) * 2_000_000
    }
}

/// Decode a USB UTF-16LE String Descriptor into printable ASCII bytes in `out`.
pub fn decode_string_descriptor(buf: &[u8], out: &mut [u8]) -> usize {
    if buf.len() < 2 || buf[1] != DESC_STRING {
        return 0;
    }
    let declared = (buf[0] as usize).min(buf.len());
    let mut n = 0usize;
    let mut pos = 2usize;
    while pos + 2 <= declared && n < out.len() {
        let code = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
        if (0x20..=0x7E).contains(&code) {
            out[n] = code as u8;
            n += 1;
        }
        pos += 2;
    }
    while n > 0 && out[n - 1] == b' ' {
        n -= 1;
    }
    n
}
