#![no_std]

pub mod audio {
    include!(concat!(env!("OUT_DIR"), "/silica_audio_device.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_audio_mixer.rs"));
}

pub mod camera {
    include!(concat!(env!("OUT_DIR"), "/silica_camera_device.rs"));
}

pub mod gpu {
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_device.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_context.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_buffer.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_fence.rs"));
}

pub mod ui {
    include!(concat!(env!("OUT_DIR"), "/silica_ui_a11y.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_surface.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_screencast.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_compositor.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_notifications.rs"));
    pub mod events;

    pub const MAX_SURFACE_DIM: u32 = 8192;

    pub const MAX_APP_ID_LEN: usize = 32;

    pub fn valid_app_id(id: &str) -> bool {
        let b = id.as_bytes();
        !b.is_empty()
            && b.len() <= MAX_APP_ID_LEN
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
            && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    }
}

pub mod app {
    include!(concat!(env!("OUT_DIR"), "/silica_app_activation.rs"));
}

pub mod session {
    include!(concat!(env!("OUT_DIR"), "/silica_session_manager.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_session_picker.rs"));
}

pub mod device {
    include!(concat!(env!("OUT_DIR"), "/silica_device_manager.rs"));
    mod address;
    pub use address::PciAddress;
}

pub mod system {
    include!(concat!(env!("OUT_DIR"), "/silica_system_manager.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_system_slots.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_system_pressure.rs"));
}

pub mod power {
    include!(concat!(env!("OUT_DIR"), "/silica_power_manager.rs"));
}

pub mod input {
    include!(concat!(env!("OUT_DIR"), "/silica_input_device.rs"));
}

pub mod display {
    include!(concat!(env!("OUT_DIR"), "/silica_display_device.rs"));
}

pub mod console {
    include!(concat!(env!("OUT_DIR"), "/silica_console_terminal.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_console_port.rs"));
    mod output;
}

pub mod log {
    include!(concat!(env!("OUT_DIR"), "/silica_log_reader.rs"));
}

pub mod entropy {
    include!(concat!(env!("OUT_DIR"), "/silica_entropy_device.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_entropy_source.rs"));
}

pub mod watchdog {
    include!(concat!(env!("OUT_DIR"), "/silica_watchdog_device.rs"));
}

pub mod tpm {
    include!(concat!(env!("OUT_DIR"), "/silica_tpm_device.rs"));
}

pub mod fs {
    include!(concat!(env!("OUT_DIR"), "/silica_fs_directory.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_fs_file.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_fs_volumes.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_fs_seal.rs"));
}

pub mod media {
    include!(concat!(env!("OUT_DIR"), "/silica_media_session.rs"));
}

pub mod pkg {
    include!(concat!(env!("OUT_DIR"), "/silica_pkg_loader.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_pkg_store.rs"));
}

pub mod net {
    include!(concat!(env!("OUT_DIR"), "/silica_net_tcp.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_net_udp.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_net_dns.rs"));
}

pub mod remote {
    include!(concat!(env!("OUT_DIR"), "/silica_remote_session.rs"));
}

pub mod scope {
    pub const SHIFT: u32 = 40;
    const COUNT: u32 = 22;

    pub const fn of(badge: u64) -> u64 {
        (badge >> SHIFT) & ((1 << COUNT) - 1)
    }

    pub const fn has(badge: u64, want: u64) -> bool {
        of(badge) & want == want
    }

    pub const OWNER_SHIFT: u32 = 33;
    pub const MAX_OWNERS: u64 = (1 << (SHIFT - OWNER_SHIFT)) - 1;

    pub const fn owner(badge: u64) -> Option<u64> {
        match (badge >> OWNER_SHIFT) & MAX_OWNERS {
            0 => None,
            o => Some(o),
        }
    }

    pub const fn owner_bits(o: u64) -> u64 {
        (o & MAX_OWNERS) << OWNER_SHIFT
    }

    pub const SYSTEM_OBSERVE: u64 = 1 << 0;
    pub const SYSTEM_CONTROL: u64 = 1 << 1;
    pub const SYSTEM_UPDATE: u64 = 1 << 2;
    pub const SYSTEM_POWER: u64 = 1 << 3;
    pub const SYSTEM_LOGS: u64 = 1 << 4;

    pub const DEVICE_BLOCK: u64 = 1 << 0;
    pub const DEVICE_NETWORK: u64 = 1 << 1;
    pub const DEVICE_DISPLAY: u64 = 1 << 2;
    pub const DEVICE_PORT: u64 = 1 << 3;
    pub const DEVICE_INPUT: u64 = 1 << 4;
    pub const DEVICE_ENTROPY: u64 = 1 << 5;
    pub const DEVICE_CONTROL: u64 = 1 << 6;
    pub const DEVICE_WATCHDOG: u64 = 1 << 7;
    pub const DEVICE_LIST: u64 = 1 << 8;
    pub const DEVICE_DELEGATE: u64 = 1 << 9;
    pub const DEVICE_TPM: u64 = 1 << 10;
    pub const DEVICE_AUDIO: u64 = 1 << 11;
    pub const DEVICE_BUS: u64 = 1 << 12;
    pub const DEVICE_CAMERA: u64 = 1 << 13;
    pub const DEVICE_GPU: u64 = 1 << 14;

    pub const PARTITIONS_LIST: u64 = 1 << 0;
    pub const PARTITIONS_OPEN: u64 = 1 << 1;

    pub const FS_READ: u64 = 1 << 0;
    pub const FS_WRITE: u64 = 1 << 1;
    pub const FS_CREATE: u64 = 1 << 2;
    pub const FS_DELETE: u64 = 1 << 3;
    pub const FS_ADMIN: u64 = 1 << 4;

    pub const VOLUMES_LIST: u64 = 1 << 0;
    pub const VOLUMES_READ: u64 = 1 << 1;
    pub const VOLUMES_WRITE: u64 = 1 << 2;
    pub const VOLUMES_CLOSE: u64 = 1 << 3;

    pub const SEAL: u64 = 1 << 0;

    pub const PKG_READ: u64 = 1 << 0;
    pub const PKG_IMPORT: u64 = 1 << 1;
    pub const PKG_REMOVE: u64 = 1 << 2;

    pub const SLOTS_READ: u64 = 1 << 0;
    pub const SLOTS_UPDATE: u64 = 1 << 1;
    pub const SLOTS_INSTALL: u64 = 1 << 2;

    pub const PRESSURE_OBSERVE: u64 = 1 << 0;
    pub const PRESSURE_LEASE: u64 = 1 << 1;
    pub const PRESSURE_CONTROL: u64 = 1 << 2;

    pub const POWER_OBSERVE: u64 = 1 << 0;
    pub const POWER_WAKELOCK: u64 = 1 << 1;
    pub const POWER_CONTROL: u64 = 1 << 2;

    pub const TCP_CONNECT: u64 = 1 << 0;
    const TCP_PORT_SHIFT: u32 = 1;
    const TCP_PORT_IS_PEER: u64 = 1 << 17;
    pub const TCP_LOOPBACK_LISTEN: u64 = TCP_PORT_IS_PEER;
    pub const TCP_OBSERVE: u64 = 1 << 18;
    pub const TCP_UDP: u64 = 1 << 19;
    pub const TCP_DNS: u64 = 1 << 20;
    pub const TCP_CONTROL: u64 = 1 << 21;
    pub const DNS_LOOKUP: u64 = 1 << 0;

    pub const COMPOSITOR_SURFACE: u64 = 1 << 0;
    pub const COMPOSITOR_SHELL: u64 = 1 << 1;
    pub const COMPOSITOR_A11Y: u64 = 1 << 2;

    pub const NOTIFICATIONS_NOTIFY: u64 = 1 << 0;
    pub const NOTIFICATIONS_SHELL: u64 = 1 << 1;

    pub const MIXER_PLAY: u64 = 1 << 0;
    pub const MIXER_CAPTURE: u64 = 1 << 1;
    pub const MIXER_CONTROL: u64 = 1 << 2;

    pub const SESSION_OBSERVE: u64 = 1 << 0;
    pub const SESSION_CONTROL: u64 = 1 << 1;
    pub const SESSION_LAUNCH: u64 = 1 << 2;

    pub const PICKER_OPEN: u64 = 1 << 0;
    pub const PICKER_SAVE: u64 = 1 << 1;
    pub const PICKER_SCREENCAST: u64 = 1 << 2;

    pub const fn tcp_port(badge: u64) -> Option<u16> {
        match (of(badge) >> TCP_PORT_SHIFT) as u16 {
            0 => None,
            port => Some(port),
        }
    }

    pub const fn tcp_listen(badge: u64) -> Option<u16> {
        if of(badge) & TCP_PORT_IS_PEER != 0 { None } else { tcp_port(badge) }
    }

    pub const fn tcp_loopback_listen(badge: u64) -> bool {
        (of(badge) & TCP_LOOPBACK_LISTEN != 0) && tcp_port(badge).is_none()
    }

    pub const fn tcp_connect(badge: u64, port: u16) -> bool {
        has(badge, TCP_CONNECT) || (of(badge) & TCP_PORT_IS_PEER != 0 && matches!(tcp_port(badge), Some(p) if p == port))
    }

    pub const fn tcp_lends(badge: u64, want: u64) -> bool {
        let port = 0xffff << TCP_PORT_SHIFT | TCP_PORT_IS_PEER;
        want != 0 && want & !of(badge) == 0 && (want & port == 0 || want & port == of(badge) & port)
    }

    pub fn names(protocol: &str) -> Option<&'static [(&'static str, u64)]> {
        Some(match protocol {
            "silica.system.Manager" => &[
                ("observe", SYSTEM_OBSERVE),
                ("control", SYSTEM_CONTROL),
                ("update", SYSTEM_UPDATE),
                ("power", SYSTEM_POWER),
                ("logs", SYSTEM_LOGS),
            ],
            "silica.device.Manager" => &[
                ("block", DEVICE_BLOCK),
                ("network", DEVICE_NETWORK),
                ("display", DEVICE_DISPLAY),
                ("port", DEVICE_PORT),
                ("input", DEVICE_INPUT),
                ("entropy", DEVICE_ENTROPY),
                ("control", DEVICE_CONTROL),
                ("list", DEVICE_LIST),
                ("delegate", DEVICE_DELEGATE),
                ("tpm", DEVICE_TPM),
                ("audio", DEVICE_AUDIO),
                ("bus", DEVICE_BUS),
                ("camera", DEVICE_CAMERA),
                ("gpu", DEVICE_GPU),
            ],
            "silica.block.Partitions" => &[("list", PARTITIONS_LIST), ("open", PARTITIONS_OPEN)],
            "silica.fs.Directory" => {
                &[("read", FS_READ), ("write", FS_WRITE), ("create", FS_CREATE), ("delete", FS_DELETE), ("admin", FS_ADMIN)]
            }
            "silica.fs.Volumes" => &[("list", VOLUMES_LIST), ("read", VOLUMES_READ), ("write", VOLUMES_WRITE), ("close", VOLUMES_CLOSE)],
            "silica.fs.Seal" => &[("seal", SEAL)],
            "silica.pkg.Store" => &[("read", PKG_READ), ("import", PKG_IMPORT), ("remove", PKG_REMOVE)],
            "silica.system.Slots" => &[("read", SLOTS_READ), ("update", SLOTS_UPDATE), ("install", SLOTS_INSTALL)],
            "silica.system.Pressure" => &[("observe", PRESSURE_OBSERVE), ("lease", PRESSURE_LEASE), ("control", PRESSURE_CONTROL)],
            "silica.power.Manager" => &[("observe", POWER_OBSERVE), ("wakelock", POWER_WAKELOCK), ("control", POWER_CONTROL)],
            "silica.net.Tcp" => &[
                ("connect", TCP_CONNECT),
                ("observe", TCP_OBSERVE),
                ("udp", TCP_UDP),
                ("dns", TCP_DNS),
                ("control", TCP_CONTROL),
                ("loopback-listen", TCP_LOOPBACK_LISTEN),
            ],
            "silica.net.Dns" => &[("lookup", DNS_LOOKUP)],
            "silica.ui.Compositor" => &[("surface", COMPOSITOR_SURFACE), ("shell", COMPOSITOR_SHELL), ("a11y", COMPOSITOR_A11Y)],
            "silica.ui.Notifications" => &[("notify", NOTIFICATIONS_NOTIFY), ("shell", NOTIFICATIONS_SHELL)],
            "silica.audio.Mixer" => &[("play", MIXER_PLAY), ("capture", MIXER_CAPTURE), ("control", MIXER_CONTROL)],
            "silica.session.Manager" => &[("observe", SESSION_OBSERVE), ("control", SESSION_CONTROL), ("launch", SESSION_LAUNCH)],
            "silica.session.Picker" => &[("open", PICKER_OPEN), ("save", PICKER_SAVE), ("screencast", PICKER_SCREENCAST)],
            _ => return None,
        })
    }

    pub fn parse<'a>(protocol: &str, spec: &'a str) -> Result<u64, &'a str> {
        let known = names(protocol).unwrap_or(&[]);
        let mut bits = 0;
        for name in spec.split('+') {
            if protocol == "silica.net.Tcp" {
                let (port, peer) = match (name.strip_prefix("listen="), name.strip_prefix("connect=")) {
                    (Some(p), _) => (Some(p), false),
                    (_, Some(p)) => (Some(p), true),
                    _ => (None, false),
                };
                if let Some(port) = port {
                    let port = port.parse::<u16>().ok().filter(|p| *p != 0).ok_or(name)?;
                    if tcp_port(bits << SHIFT).is_some() || (bits & TCP_LOOPBACK_LISTEN != 0) {
                        return Err(name);
                    }
                    bits |= (port as u64) << TCP_PORT_SHIFT | if peer { TCP_PORT_IS_PEER } else { 0 };
                    continue;
                }
                if name == "loopback-listen" && tcp_port(bits << SHIFT).is_some() {
                    return Err(name);
                }
            }
            bits |= known.iter().find(|(n, _)| *n == name).ok_or(name)?.1;
        }
        Ok(bits)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_owner_field_leaves_the_consumer_and_its_scopes_alone() {
            let consumer = 1u64 << 32 | 7;
            let scopes = (SYSTEM_OBSERVE | SYSTEM_CONTROL) << SHIFT;
            for o in 1..=MAX_OWNERS {
                let b = consumer | scopes | owner_bits(o);
                assert_eq!(owner(b), Some(o));
                assert_eq!(of(b), SYSTEM_OBSERVE | SYSTEM_CONTROL);
                assert_eq!(b & 0xFFFF_FFFF, 7);
            }
            assert_eq!(owner(consumer | scopes), None);
            assert_eq!(MAX_OWNERS, 127);
        }

        #[test]
        fn a_tcp_capability_carries_one_port_and_connect_only_when_given() {
            let b = |spec| parse("silica.net.Tcp", spec).map(|s| s << SHIFT);
            assert_eq!(b("listen=22").map(tcp_listen), Ok(Some(22)));
            assert_eq!(b("listen=65535+connect").map(tcp_listen), Ok(Some(65535)));
            assert!(has(b("connect+listen=80").unwrap(), TCP_CONNECT));
            assert!(!has(b("listen=80").unwrap(), TCP_CONNECT));
            assert_eq!(b("connect").map(tcp_listen), Ok(None));
            for bad in ["listen=0", "listen=65536", "listen=", "listen=x", "listen=22+listen=80", "listen"] {
                assert!(parse("silica.net.Tcp", bad).is_err(), "{bad}");
            }
            assert!(parse("silica.system.Manager", "listen=22").is_err());
        }

        #[test]
        fn a_tcp_capability_can_connect_to_one_port_only() {
            let b = |spec| parse("silica.net.Tcp", spec).map(|s| s << SHIFT);
            let one = b("connect=443").expect("connect=443 is a scope");
            assert!(tcp_connect(one, 443));
            for other in [80, 444, 22, 1, 65535] {
                assert!(!tcp_connect(one, other), "connect=443 reached port {other}");
            }
            assert_eq!(tcp_listen(one), None, "a peer's port is not one to listen on");
            assert!(!has(one, TCP_CONNECT));
            let any = b("connect").unwrap();
            assert!(tcp_connect(any, 80) && tcp_connect(any, 443));
            let listener = b("listen=443").unwrap();
            assert!(!tcp_connect(listener, 443), "a port to listen on is not one to connect to");
            assert!(tcp_connect(b("connect+listen=22").unwrap(), 9));
            for bad in
                ["connect=0", "connect=65536", "connect=", "connect=443+connect=80", "listen=22+connect=443", "connect=443+listen=22"]
            {
                assert!(parse("silica.net.Tcp", bad).is_err(), "{bad}");
            }
        }

        #[test]
        fn what_is_lent_reaches_nothing_the_lender_does_not() {
            let b = |spec| parse("silica.net.Tcp", spec).map(|s| s << SHIFT);
            let (port, peer) = (443 << TCP_PORT_SHIFT, TCP_PORT_IS_PEER);
            for held in ["connect=443", "listen=443", "loopback-listen", "connect+listen=443", "connect+udp+dns", "connect=443+udp"] {
                let badge = b(held).unwrap();
                let all = of(badge);
                assert!(tcp_lends(badge, all) && !tcp_lends(badge, 0), "{held}");
                let mut want = all;
                while want != 0 {
                    if tcp_lends(badge, want) {
                        let lent = want << SHIFT;
                        assert!(
                            tcp_listen(lent).is_none() || tcp_listen(lent) == tcp_listen(badge),
                            "{held} lends a port to listen on: {want:x}"
                        );
                        assert!(!tcp_loopback_listen(lent) || tcp_loopback_listen(badge), "{held} lends any loopback port: {want:x}");
                        for to in [1, 80, 443] {
                            assert!(!tcp_connect(lent, to) || tcp_connect(badge, to), "{held} lends a way to port {to}: {want:x}");
                        }
                        assert_eq!(want & !all, 0);
                    }
                    want = (want - 1) & all;
                }
                assert!(!tcp_lends(badge, all | TCP_CONTROL) && !tcp_lends(badge, all ^ port ^ peer | TCP_OBSERVE), "{held}");
            }
            assert!(tcp_lends(b("connect=443+udp").unwrap(), TCP_UDP));
            assert!(tcp_lends(b("connect+listen=443").unwrap(), TCP_CONNECT));
        }

        #[test]
        fn loopback_listen_combines_without_granting_lan_or_connect() {
            let b = |spec| parse("silica.net.Tcp", spec).map(|s| s << SHIFT);
            let lb = b("loopback-listen").expect("loopback-listen parses");
            assert!(tcp_loopback_listen(lb));
            assert_eq!(tcp_listen(lb), None, "loopback-listen must not grant LAN listen");
            assert!(!tcp_connect(lb, 80), "loopback-listen must not grant connect");
            let combo = b("connect+udp+dns+loopback-listen+observe+control").expect("combined scopes");
            assert!(tcp_loopback_listen(combo));
            assert!(tcp_connect(combo, 443));
            assert!(has(combo, TCP_UDP | TCP_DNS | TCP_OBSERVE | TCP_CONTROL));
            assert_eq!(tcp_listen(combo), None);
            assert!(parse("silica.net.Tcp", "loopback-listen+listen=80").is_err());
            assert!(parse("silica.net.Tcp", "listen=80+loopback-listen").is_err());
            assert!(parse("silica.net.Tcp", "loopback-listen+connect=443").is_err());
            assert!(parse("silica.net.Tcp", "connect=443+loopback-listen").is_err());
        }
    }
}

pub mod driver_badge {
    pub const BLOCK_PROGRAMS: usize = 8;

    pub const OPENS: u64 = 1 << 46;
    pub const DELEGATED: u64 = 1 << 62;
    pub const MOST: u64 = 0xFFFF;

    pub const fn of(consumer: u64, open: u64) -> u64 {
        (consumer & MOST) << 46 | (open & (OPENS - 1))
    }

    pub const fn delegated(delegator: u64, client: u64) -> u64 {
        DELEGATED | (delegator & MOST) << 46 | (client & MOST) << 30
    }

    pub const fn holder(badge: u64) -> u64 {
        if badge & DELEGATED != 0 { badge } else { badge & !(OPENS - 1) }
    }

    pub const fn share(badge: u64) -> u64 {
        badge >> 46 & MOST
    }

    pub const fn is_delegated(badge: u64) -> bool {
        badge & DELEGATED != 0
    }

    pub const fn consumer_of_caller(caller: u64) -> Option<u64> {
        let n = caller & 0xFFFF_FFFF;
        if n <= MOST { Some(n) } else { None }
    }
}

pub mod paging {
    pub const PART_BYTES: usize = 3200;

    pub fn part<T>(items: impl IntoIterator<Item = T>, from: u32, size: impl Fn(&T) -> usize, mut push: impl FnMut(T)) -> u32 {
        let mut used = 0;
        for (i, item) in items.into_iter().enumerate().skip(from as usize) {
            let n = size(&item);
            if used > 0 && used + n > PART_BYTES {
                return i as u32;
            }
            used += n;
            push(item);
        }
        0
    }

    pub const fn text(len: usize) -> usize {
        4 + len
    }

    pub const fn record(fields: usize) -> usize {
        4 + fields
    }

    #[cfg(test)]
    mod tests {
        extern crate std;
        use super::*;
        use std::vec::Vec;

        #[test]
        fn parts_cover_a_long_list_once_in_order() {
            let items: Vec<usize> = (0..1000).collect();
            let (mut seen, mut from) = (Vec::new(), 0);
            loop {
                let mut this = Vec::new();
                let next = part(items.iter().copied(), from, |_| 100, |i| this.push(i));
                assert!(!this.is_empty() && this.len() * 100 <= PART_BYTES);
                seen.extend(this);
                if next == 0 {
                    break;
                }
                assert_eq!(next as usize, seen.len());
                from = next;
            }
            assert_eq!(seen, items);
            let mut none = Vec::new();
            assert_eq!(part(items.iter().copied(), 5000, |_| 1, |i| none.push(i)), 0);
            assert!(none.is_empty());
            let mut big = Vec::new();
            assert_eq!(part([1, 2], 0, |_| 5000, |i| big.push(i)), 1);
            assert_eq!(big, [1]);
        }
    }
}
