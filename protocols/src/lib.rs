//! The system's own protocols, generated from `idl/protocols/silica`:
//!
//! - [`device::manager`]: `silica.device.Manager`, how a program finds the
//!   devices of a class that have a running driver and opens one's driver;
//! - [`system::manager`]: `silica.system.Manager`, the services of the
//!   system and the machine's power, provided by the service manager;
//! - [`system::slots`]: `silica.system.Slots`, the system as it is
//!   installed on a disk: its two slots, updates and installing;
//! - [`input::device`]: `silica.input.Device`, the input device class;
//! - [`display::device`]: `silica.display.Device`, the display device
//!   class;
//! - [`console::terminal`]: `silica.console.Terminal`, the local console;
//! - [`console::port`]: `silica.console.Port`, the class of console ports;
//! - [`log::reader`]: `silica.log.Reader`, the system's log, read;
//! - [`entropy::device`]: `silica.entropy.Device`, the class of devices
//!   that produce random bits;
//! - [`entropy::source`]: `silica.entropy.Source`, the entropy service;
//! - [`net::tcp`]: `silica.net.Tcp`, TCP connections, provided by the
//!   network stack;
//! - [`remote::session`]: `silica.remote.Session`, the remote management
//!   session, which carries the others to another machine.
//!
//! Each module's reference page is `silica-idlc docs`'s page for the
//! protocol. A program wraps a capability it was granted to a provider as
//! `manager::Client::<Channel, Handle>::from(Channel::new(cap))`.
#![no_std]

/// `silica.audio.Device` and `silica.audio.Mixer`.
pub mod audio {
    include!(concat!(env!("OUT_DIR"), "/silica_audio_device.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_audio_mixer.rs"));
}

/// `silica.camera.Device`.
pub mod camera {
    include!(concat!(env!("OUT_DIR"), "/silica_camera_device.rs"));
}

/// `silica.gpu.Device`, `silica.gpu.Context`, `silica.gpu.Buffer`, and `silica.gpu.Fence`.
pub mod gpu {
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_device.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_context.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_buffer.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_gpu_fence.rs"));
}

/// `silica.ui.A11y`, `silica.ui.Surface`, `silica.ui.Compositor`, `silica.ui.Notifications`, and shared UI event ring records.
pub mod ui {
    include!(concat!(env!("OUT_DIR"), "/silica_ui_a11y.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_surface.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_screencast.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_compositor.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_ui_notifications.rs"));
    pub mod events;

    /// Largest surface width or height the compositor configures or accepts
    /// in `silica.ui.Surface::attach`, in pixels: one bound shared by both ends.
    pub const MAX_SURFACE_DIM: u32 = 8192;

    /// Longest application identifier, in bytes.
    pub const MAX_APP_ID_LEN: usize = 32;

    /// Whether `id` is an application identifier: 1 to [`MAX_APP_ID_LEN`]
    /// bytes of `a-z`, `0-9` and `-`, not starting or ending with `-`. One
    /// rule for every party that names an application: package manifests,
    /// `silica.ui.Compositor::app_grant` and `silica.session.Manager`.
    pub fn valid_app_id(id: &str) -> bool {
        let b = id.as_bytes();
        !b.is_empty()
            && b.len() <= MAX_APP_ID_LEN
            && b[0] != b'-'
            && b[b.len() - 1] != b'-'
            && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    }
}

/// `silica.app.Activation`.
pub mod app {
    include!(concat!(env!("OUT_DIR"), "/silica_app_activation.rs"));
}

/// `silica.session.Manager` and `silica.session.Picker`.
pub mod session {
    include!(concat!(env!("OUT_DIR"), "/silica_session_manager.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_session_picker.rs"));
}

/// `silica.device.Manager`.
pub mod device {
    include!(concat!(env!("OUT_DIR"), "/silica_device_manager.rs"));
    mod address;
    pub use address::PciAddress;
}

/// `silica.system.Manager`, `silica.system.Slots`, and `silica.system.Pressure`.
pub mod system {
    include!(concat!(env!("OUT_DIR"), "/silica_system_manager.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_system_slots.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_system_pressure.rs"));
}

/// `silica.power.Manager`.
pub mod power {
    include!(concat!(env!("OUT_DIR"), "/silica_power_manager.rs"));
}

/// `silica.input.Device`.
pub mod input {
    include!(concat!(env!("OUT_DIR"), "/silica_input_device.rs"));
}

/// `silica.display.Device`.
pub mod display {
    include!(concat!(env!("OUT_DIR"), "/silica_display_device.rs"));
}

/// `silica.console.Terminal` and `silica.console.Port`.
pub mod console {
    include!(concat!(env!("OUT_DIR"), "/silica_console_terminal.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_console_port.rs"));
    mod output;
}

/// `silica.log.Reader`.
pub mod log {
    include!(concat!(env!("OUT_DIR"), "/silica_log_reader.rs"));
}

/// `silica.entropy.Device` and `silica.entropy.Source`.
pub mod entropy {
    include!(concat!(env!("OUT_DIR"), "/silica_entropy_device.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_entropy_source.rs"));
}

/// The machine's hardware watchdog, petted by the service manager.
pub mod watchdog {
    include!(concat!(env!("OUT_DIR"), "/silica_watchdog_device.rs"));
}

/// `silica.tpm.Device`.
pub mod tpm {
    include!(concat!(env!("OUT_DIR"), "/silica_tpm_device.rs"));
}

/// `silica.fs.Directory`, `silica.fs.File`, `silica.fs.Volumes` and
/// `silica.fs.Seal`.
pub mod fs {
    include!(concat!(env!("OUT_DIR"), "/silica_fs_directory.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_fs_file.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_fs_volumes.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_fs_seal.rs"));
}

/// `silica.media.Session`.
pub mod media {
    include!(concat!(env!("OUT_DIR"), "/silica_media_session.rs"));
}

/// `silica.pkg.Loader` and `silica.pkg.Store`.
pub mod pkg {
    include!(concat!(env!("OUT_DIR"), "/silica_pkg_loader.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_pkg_store.rs"));
}

/// `silica.net.Tcp`, `silica.net.Udp`, and `silica.net.Dns`.
pub mod net {
    include!(concat!(env!("OUT_DIR"), "/silica_net_tcp.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_net_udp.rs"));
    include!(concat!(env!("OUT_DIR"), "/silica_net_dns.rs"));
}

/// `silica.remote.Session`.
pub mod remote {
    include!(concat!(env!("OUT_DIR"), "/silica_remote_session.rs"));
}

/// What a service's capability to a provider lets it do. A declaration
/// says it for each protocol it needs, `needs=<protocol>:<scope>+<scope>`
/// (a protocol listed below must be given at least one), and the service
/// manager puts those bits in the badge of the capability it hands out
/// (from [`scope::SHIFT`] up, beside the consumer's number). The provider
/// reads them from the badge of each call and refuses a method the
/// caller's capability was not given for: the endpoint is the protocol,
/// the scope is how much of it. (Before, every holder of an endpoint could
/// call every method: the device manager, which parses hostile device
/// data, could replace any service's program.)
pub mod scope {
    /// The scopes' first bit in a consumer's badge, and how many there are.
    pub const SHIFT: u32 = 40;
    const COUNT: u32 = 22;

    /// The scopes in a caller's `badge`.
    pub const fn of(badge: u64) -> u64 {
        (badge >> SHIFT) & ((1 << COUNT) - 1)
    }

    /// Whether `badge` carries every scope in `want`.
    pub const fn has(badge: u64, want: u64) -> bool {
        of(badge) & want == want
    }

    /// The owner field of a consumer's badge, between the consumer's number
    /// (below bit 32, then the consumer bit) and the scopes: a capability the
    /// service manager minted for one owner of `remote.owners` (from 1) and
    /// gave to the service that serves the owners (`owners=`), so each
    /// provider holds each owner to that owner's line, whatever that service
    /// does. 0: a service's own capability.
    pub const OWNER_SHIFT: u32 = 33;
    /// The most owners a badge can name.
    pub const MAX_OWNERS: u64 = (1 << (SHIFT - OWNER_SHIFT)) - 1;

    /// The owner `badge` was minted for (from 1), if any.
    pub const fn owner(badge: u64) -> Option<u64> {
        match (badge >> OWNER_SHIFT) & MAX_OWNERS {
            0 => None,
            o => Some(o),
        }
    }

    /// The bits of a badge that name the owner `o` (from 1).
    pub const fn owner_bits(o: u64) -> u64 {
        (o & MAX_OWNERS) << OWNER_SHIFT
    }

    /// `silica.system.Manager`: `list`, `describe` and `memory`.
    pub const SYSTEM_OBSERVE: u64 = 1 << 0;
    /// `silica.system.Manager`: `start`, `stop` and `restart`.
    pub const SYSTEM_CONTROL: u64 = 1 << 1;
    /// `silica.system.Manager`: `stage`, `update` and `revert`.
    pub const SYSTEM_UPDATE: u64 = 1 << 2;
    /// `silica.system.Manager`: `shutdown`.
    pub const SYSTEM_POWER: u64 = 1 << 3;
    /// `silica.system.Manager`: `add_log`.
    pub const SYSTEM_LOGS: u64 = 1 << 4;

    /// `silica.device.Manager`: `list`, `open` and `watch` of one class.
    pub const DEVICE_BLOCK: u64 = 1 << 0;
    pub const DEVICE_NETWORK: u64 = 1 << 1;
    pub const DEVICE_DISPLAY: u64 = 1 << 2;
    pub const DEVICE_PORT: u64 = 1 << 3;
    pub const DEVICE_INPUT: u64 = 1 << 4;
    pub const DEVICE_ENTROPY: u64 = 1 << 5;
    /// `silica.device.Manager`: `restart` and `describe` of any device.
    pub const DEVICE_CONTROL: u64 = 1 << 6;
    /// `silica.device.Manager`: `list`, `open` and `watch` of the watchdog.
    /// No declaration can name it: the service manager alone holds it, so
    /// nothing else can pet the watchdog of a hung machine.
    pub const DEVICE_WATCHDOG: u64 = 1 << 7;
    /// `silica.device.Manager`: `list` and `watch` of every class but the
    /// watchdog, and no `open`: what a program that shows or waits for
    /// devices needs (the shell's `devices`).
    pub const DEVICE_LIST: u64 = 1 << 8;
    /// `silica.device.Manager`: `open_for`, a driver of a class it may open
    /// charged to another consumer: the block server's, which opens
    /// partitions for its clients so each client's use of a disk is its
    /// own at the driver, not the block server's for all of them together.
    pub const DEVICE_DELEGATE: u64 = 1 << 9;
    /// `silica.device.Manager`: `list`, `open` and `watch` of TPM 2.0 devices.
    pub const DEVICE_TPM: u64 = 1 << 10;
    /// `silica.device.Manager`: `list`, `open` and `watch` of audio devices.
    pub const DEVICE_AUDIO: u64 = 1 << 11;
    /// `silica.device.Manager`: `publish` and `unpublish` hotplugged child
    /// devices (granted only to bus host drivers such as `xhci`).
    pub const DEVICE_BUS: u64 = 1 << 12;
    /// `silica.device.Manager`: `list`, `open` and `watch` of camera devices.
    pub const DEVICE_CAMERA: u64 = 1 << 13;
    /// `silica.device.Manager`: `list`, `open` and `watch` of 3D/compute GPU devices.
    pub const DEVICE_GPU: u64 = 1 << 14;

    /// `silica.block.Partitions`: `list`.
    pub const PARTITIONS_LIST: u64 = 1 << 0;
    /// `silica.block.Partitions`: `open`, of any partition of any disk (a
    /// program that needs one partition is given the block capability
    /// `open` returns, not this).
    pub const PARTITIONS_OPEN: u64 = 1 << 1;

    /// `silica.fs.Directory`: its scopes, as the protocol numbers them.
    pub const FS_READ: u64 = 1 << 0;
    /// `silica.fs.Directory`: change files and sync.
    pub const FS_WRITE: u64 = 1 << 1;
    /// `silica.fs.Directory`: make files and directories.
    pub const FS_CREATE: u64 = 1 << 2;
    /// `silica.fs.Directory`: remove and rename.
    pub const FS_DELETE: u64 = 1 << 3;
    /// `silica.fs.Directory`: maintain the volume.
    pub const FS_ADMIN: u64 = 1 << 4;

    /// `silica.fs.Volumes`: its scopes, as the protocol numbers them: `list`.
    pub const VOLUMES_LIST: u64 = 1 << 0;
    /// `silica.fs.Volumes`: `open`, for directories that read.
    pub const VOLUMES_READ: u64 = 1 << 1;
    /// `silica.fs.Volumes`: `open` with any rights.
    pub const VOLUMES_WRITE: u64 = 1 << 2;
    /// `silica.fs.Volumes`: `close`.
    pub const VOLUMES_CLOSE: u64 = 1 << 3;

    /// `silica.fs.Seal`: its one scope, every method (the filesystem
    /// service's alone).
    pub const SEAL: u64 = 1 << 0;

    /// `silica.pkg.Store`: its scopes, as the protocol numbers them: `list`,
    /// `open` and `verify`.
    pub const PKG_READ: u64 = 1 << 0;
    /// `silica.pkg.Store`: take a bundle in.
    pub const PKG_IMPORT: u64 = 1 << 1;
    /// `silica.pkg.Store`: `remove` and `collect`.
    pub const PKG_REMOVE: u64 = 1 << 2;

    /// `silica.system.Slots`: its scopes, as the protocol numbers them:
    /// `status`.
    pub const SLOTS_READ: u64 = 1 << 0;
    /// `silica.system.Slots`: write an update into the slot that does not
    /// run, and put it on trial; `revert`.
    pub const SLOTS_UPDATE: u64 = 1 << 1;
    /// `silica.system.Slots`: make another disk an installed disk.
    pub const SLOTS_INSTALL: u64 = 1 << 2;

    /// `silica.system.Pressure`: observe pressure level and subscribe.
    pub const PRESSURE_OBSERVE: u64 = 1 << 0;
    /// `silica.system.Pressure`: acquire and release revocable memory leases.
    pub const PRESSURE_LEASE: u64 = 1 << 1;
    /// `silica.system.Pressure`: set explicit pressure floor (supervisor/test).
    pub const PRESSURE_CONTROL: u64 = 1 << 2;

    /// `silica.power.Manager`: observe battery/AC/thermal status and watch changes.
    pub const POWER_OBSERVE: u64 = 1 << 0;
    /// `silica.power.Manager`: acquire `CapNotice`-bound wake-locks.
    pub const POWER_WAKELOCK: u64 = 1 << 1;
    /// `silica.power.Manager`: update telemetry / control suspend.
    pub const POWER_CONTROL: u64 = 1 << 2;

    /// `silica.net.Tcp`: `connect`, to any address and port.
    pub const TCP_CONNECT: u64 = 1 << 0;
    /// `silica.net.Tcp`: the one port a capability names, in these 16 bits
    /// (0: none): the port it may `listen` on (`listen=<port>` in a
    /// declaration), or with [`TCP_PORT_IS_PEER`] the one port of a peer it
    /// may `connect` to (`connect=<port>`). A port is the owner's to give,
    /// never the first claimant's: no holder listens on a port its
    /// capability does not carry, nor connects, without `connect`, to one
    /// it does not.
    const TCP_PORT_SHIFT: u32 = 1;
    /// `silica.net.Tcp`: the port a capability names is a peer's to connect
    /// to, not its own to listen on. When combined with port 0 (`bits 1..16 == 0`),
    /// grants [`TCP_LOOPBACK_LISTEN`] (binding `127.0.0.1` / `::1` only, never LAN).
    const TCP_PORT_IS_PEER: u64 = 1 << 17;
    /// `silica.net.Tcp`: listen on loopback (`127.0.0.1` / `::1`) only, never
    /// LAN/wildcard interfaces. Encoded in `TCP_PORT_IS_PEER` with port `0` so
    /// it combines freely with `connect`, `udp`, `dns`, `observe`, `control`
    /// while remaining structurally disjoint from `listen=<port>` and `connect=<port>`.
    pub const TCP_LOOPBACK_LISTEN: u64 = TCP_PORT_IS_PEER;
    /// `silica.net.Tcp`: read-only `inspect` snapshot of stack state.
    pub const TCP_OBSERVE: u64 = 1 << 18;
    /// `silica.net.Tcp`: `open_udp`, minting a capability-scoped `silica.net.Udp` socket.
    pub const TCP_UDP: u64 = 1 << 19;
    /// `silica.net.Tcp`: `open_dns`, minting a capability-scoped `silica.net.Dns` resolver.
    pub const TCP_DNS: u64 = 1 << 20;
    /// `silica.net.Tcp`: `set_config` persistent IPv4/DNS configuration.
    pub const TCP_CONTROL: u64 = 1 << 21;
    /// `silica.net.Dns`: hostname `query`, `poll`, and `cancel`.
    pub const DNS_LOOKUP: u64 = 1 << 0;

    /// `silica.ui.Compositor`: create application surfaces.
    pub const COMPOSITOR_SURFACE: u64 = 1 << 0;
    /// `silica.ui.Compositor`: drive shell chrome, theme, telemetry, lock, and capture.
    pub const COMPOSITOR_SHELL: u64 = 1 << 1;
    /// `silica.ui.Compositor`: read and invoke actions on the desktop accessibility tree.
    pub const COMPOSITOR_A11Y: u64 = 1 << 2;

    /// `silica.ui.Notifications`: post and dismiss own notifications.
    pub const NOTIFICATIONS_NOTIFY: u64 = 1 << 0;
    /// `silica.ui.Notifications`: list, watch, respond, dismiss any, toggle DND.
    pub const NOTIFICATIONS_SHELL: u64 = 1 << 1;

    /// `silica.audio.Mixer`: playback streams.
    pub const MIXER_PLAY: u64 = 1 << 0;
    /// `silica.audio.Mixer`: capture streams.
    pub const MIXER_CAPTURE: u64 = 1 << 1;
    /// `silica.audio.Mixer`: hardware output selection and master volume/mute.
    pub const MIXER_CONTROL: u64 = 1 << 2;

    /// `silica.session.Manager`: observe session state and active grants.
    pub const SESSION_OBSERVE: u64 = 1 << 0;
    /// `silica.session.Manager`: login, lock, launch, theme, and grant revocation.
    pub const SESSION_CONTROL: u64 = 1 << 1;
    /// `silica.session.Manager`: launch apps and open documents without session control.
    pub const SESSION_LAUNCH: u64 = 1 << 2;

    /// `silica.session.Picker`: trusted Open File dialog.
    pub const PICKER_OPEN: u64 = 1 << 0;
    /// `silica.session.Picker`: trusted Save File dialog.
    pub const PICKER_SAVE: u64 = 1 << 1;
    /// `silica.session.Picker`: trusted user-consented screen/window share (`silica.ui.Screencast`).
    pub const PICKER_SCREENCAST: u64 = 1 << 2;

    /// The port `badge`'s `silica.net.Tcp` capability names, whichever use.
    pub const fn tcp_port(badge: u64) -> Option<u16> {
        match (of(badge) >> TCP_PORT_SHIFT) as u16 {
            0 => None,
            port => Some(port),
        }
    }

    /// The port `badge`'s `silica.net.Tcp` capability may listen on.
    pub const fn tcp_listen(badge: u64) -> Option<u16> {
        if of(badge) & TCP_PORT_IS_PEER != 0 { None } else { tcp_port(badge) }
    }

    /// Whether `badge`'s `silica.net.Tcp` capability may bind loopback
    /// (`127.0.0.1` / `::1`) ports (`loopback-listen` scope). Always false for
    /// `connect=<port>` and `listen=<port>` capabilities.
    pub const fn tcp_loopback_listen(badge: u64) -> bool {
        (of(badge) & TCP_LOOPBACK_LISTEN != 0) && tcp_port(badge).is_none()
    }

    /// Whether `badge`'s `silica.net.Tcp` capability may connect to a peer's
    /// `port`: any port with `connect`, else only the one `connect=<port>`
    /// names. (Before, `connect` was the only way to connect at all, to any
    /// address and port: a program that needed one service elsewhere
    /// could reach every one; the audit of 2026-11-27, M8.)
    pub const fn tcp_connect(badge: u64, port: u16) -> bool {
        has(badge, TCP_CONNECT) || (of(badge) & TCP_PORT_IS_PEER != 0 && matches!(tcp_port(badge), Some(p) if p == port))
    }

    /// The scopes protocol `protocol` defines, by the names declarations
    /// use; `None` for a protocol without scopes (a capability to it
    /// allows all of it). `silica.net.Tcp` also takes `listen=<port>` or
    /// `connect=<port>`, one port a capability ([`parse`]).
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

    /// The bits of `spec`, a `+`-separated list of scope names of
    /// `protocol`, or the first name it does not define (for
    /// `silica.net.Tcp`, also a `listen=<port>` or `connect=<port>` that is
    /// not one port from 1 to 65535, or a second port of either kind: a
    /// capability names one port).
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

        /// The owner field sits between the consumer's number and the scopes
        /// and disturbs neither: a provider that reads a caller's number
        /// (the low 32 bits) or scopes reads the same with or without it.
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
            // Not a port, or a second one: refused by name.
            for bad in ["listen=0", "listen=65536", "listen=", "listen=x", "listen=22+listen=80", "listen"] {
                assert!(parse("silica.net.Tcp", bad).is_err(), "{bad}");
            }
            // The other protocols take no port.
            assert!(parse("silica.system.Manager", "listen=22").is_err());
        }

        /// A capability to connect can name the one peer port it may reach
        /// (`connect=<port>`); it reaches no other, listens on none, and is
        /// one port, not two; `connect` alone still reaches any.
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
            // Mutually exclusive with specific port bindings.
            assert!(parse("silica.net.Tcp", "loopback-listen+listen=80").is_err());
            assert!(parse("silica.net.Tcp", "listen=80+loopback-listen").is_err());
            assert!(parse("silica.net.Tcp", "loopback-listen+connect=443").is_err());
            assert!(parse("silica.net.Tcp", "connect=443+loopback-listen").is_err());
        }
    }
}

/// The badge of a capability to a driver the device manager hands out
/// (`silica.device.Manager`'s `open` and `open_for`). Bit 63 is never set:
/// a driver's own badges (a block driver's windows) are from there up.
///
/// - From `open`: bit 62 clear, the consumer that opened in bits 46 to 61
///   (its number in its own badge to the device manager, the bits below
///   [`scope::SHIFT`]), and which of that driver's opens it was in the low
///   46 bits, counted for each running driver and never reused while it
///   runs (a million opens a second for two years).
/// - From `open_for`: bit 62 set, the delegator (the consumer that called)
///   in bits 46 to 61 and its client, a number of the delegator's own, in
///   bits 30 to 45. Not counted: the delegator narrows through it, and its
///   clients connect through what it narrows.
///
/// A driver keeps state for each capability (a connection, a window) and
/// charges it to its holder ([`driver_badge::holder`]: the consumer, or the delegator's
/// client) within a share of the consumer's ([`driver_badge::share`]: the consumer, or
/// the delegator): a delegator divides its own share among its clients,
/// and can neither make shares of its own nor charge another program's.
pub mod driver_badge {
    /// Programs an image may let reach a block driver (with the `block` scope
    /// of `silica.device.Manager`): what a block driver's share of each is
    /// sized for (`silica_block::service::SHARE`). The service manager
    /// refuses a list of services with more, and so does the image build.
    pub const BLOCK_PROGRAMS: usize = 8;

    /// Opens of one running driver a badge from `open` can tell apart.
    pub const OPENS: u64 = 1 << 46;
    /// The bit of a badge from `open_for`.
    pub const DELEGATED: u64 = 1 << 62;
    /// The largest consumer or client number a badge holds.
    pub const MOST: u64 = 0xFFFF;

    /// The badge of a consumer's capability from a driver's `open`-th open
    /// (`consumer` at most [`MOST`], `open` below [`OPENS`]).
    pub const fn of(consumer: u64, open: u64) -> u64 {
        (consumer & MOST) << 46 | (open & (OPENS - 1))
    }

    /// The badge of a capability `delegator` opened for its `client` (each
    /// at most [`MOST`]).
    pub const fn delegated(delegator: u64, client: u64) -> u64 {
        DELEGATED | (delegator & MOST) << 46 | (client & MOST) << 30
    }

    /// Whom a driver charges what it keeps for a capability with `badge`:
    /// equal for every capability of one consumer from `open`, and for
    /// every one a delegator opened for one client, and else different.
    pub const fn holder(badge: u64) -> u64 {
        if badge & DELEGATED != 0 { badge } else { badge & !(OPENS - 1) }
    }

    /// Whose share a holder ([`holder`]) or a badge is charged within: the
    /// consumer's, or for a delegator's client the delegator's.
    pub const fn share(badge: u64) -> u64 {
        badge >> 46 & MOST
    }

    /// Whether a holder ([`holder`]) or a badge is a delegator's client.
    pub const fn is_delegated(badge: u64) -> bool {
        badge & DELEGATED != 0
    }

    /// The consumer's number in its badge to the device manager, if a badge
    /// can hold it.
    pub const fn consumer_of_caller(caller: u64) -> Option<u64> {
        let n = caller & 0xFFFF_FFFF;
        if n <= MOST { Some(n) } else { None }
    }
}

/// Lists answered a part at a time (`from` in, `next` out), so a list
/// longer than a message is never refused (`reply_too_large`) to every
/// caller: the service manager's services, the device manager's devices,
/// the block server's partitions and the log's sources (the 2026-11-24
/// audit: one full GPT, some 40 services or 70 log sources were enough). A
/// list that changes between parts may show an item twice or not at all;
/// the next call from 0 sees it as it is.
pub mod paging {
    /// The bytes of items one part holds at most: well under a reply's 8000
    /// bytes less its header, the array's length and `next`, so an estimate
    /// a few bytes short still fits.
    pub const PART_BYTES: usize = 3200;

    /// Give `push` the items from the `from`th on whose encoded sizes, as
    /// `size` estimates them, total no more than [`PART_BYTES`] (always at
    /// least one); returns `next`, the index of the first not given, or 0
    /// when none is left.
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

    /// The encoded size of a `string` or `bytes` field of `len` bytes.
    pub const fn text(len: usize) -> usize {
        4 + len
    }

    /// The encoded size of a struct whose fields take `fields` bytes.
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
            // Past the end: nothing, and done. One item larger than a part
            // is still given.
            let mut none = Vec::new();
            assert_eq!(part(items.iter().copied(), 5000, |_| 1, |i| none.push(i)), 0);
            assert!(none.is_empty());
            let mut big = Vec::new();
            assert_eq!(part([1, 2], 0, |_| 5000, |i| big.push(i)), 1);
            assert_eq!(big, [1]);
        }
    }
}
