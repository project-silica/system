use alloc::string::String;
use alloc::vec::Vec;
use silica_idl_rt::{CallError, TransportError};
use silica_pkg::app::{AppCap, AppManifest, MAX_CAPS};
pub use silica_pkg::app::{
    SLOT_ACTIVATION, SLOT_AUDIO, SLOT_AUDIO_CAPTURE, SLOT_BUNDLE, SLOT_CAMERA, SLOT_CERTS, SLOT_COMPOSITOR, SLOT_DEVICES, SLOT_DNS,
    SLOT_FIRST_DIR, SLOT_FONTS, SLOT_GPU, SLOT_HOME, SLOT_LOADER, SLOT_NOTIFY, SLOT_PICKER, SLOT_PRESSURE, SLOT_SESSION, SLOT_SLOTS,
    SLOT_SYSTEM, SLOT_TCP, SLOT_VOLUMES,
};
use silica_protocols::audio::mixer;
use silica_protocols::camera::device as camera_dev;
use silica_protocols::fs::directory;
use silica_protocols::gpu::device as gpu_dev;
use silica_protocols::net::{dns, tcp};
use silica_protocols::session::{manager as session_mgr, picker};
use silica_protocols::ui::{compositor, notifications};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::{self, Cap, ObjectType};
use silica_rt::{ProcessInfo, slots};

pub const MAX_DIR_GRANTS: usize = MAX_CAPS;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grants {
    compositor: Option<Cap>,
    session: Option<Cap>,
    audio: Option<Cap>,
    audio_capture: Option<Cap>,
    camera: Option<Cap>,
    gpu: Option<Cap>,
    dns: Option<Cap>,
    tcp: Option<Cap>,
    bundle: Option<Cap>,
    fonts: Option<Cap>,
    pressure: Option<Cap>,
    certs: Option<Cap>,
    notify: Option<Cap>,
    picker: Option<Cap>,
    activation: Option<Cap>,
    dirs: Vec<(String, Option<Cap>)>,
}

impl Grants {
    pub fn current() -> Self {
        Self::discover(MAX_DIR_GRANTS, silica_rt::option("dirs"))
    }

    pub fn from_process(info: &ProcessInfo) -> Self {
        let max_dirs = (info.grants as usize).saturating_sub(SLOT_FIRST_DIR as usize).min(MAX_DIR_GRANTS);
        Self::discover(max_dirs, silica_rt::option("dirs"))
    }

    pub fn from_manifest(manifest: &AppManifest) -> Self {
        let slot_cap = |offset: u64| Cap(slots::FIRST_GRANT + offset);
        let compositor = manifest.has_cap(&AppCap::Ui).then_some(slot_cap(SLOT_COMPOSITOR));
        let session = (manifest.has_cap(&AppCap::SessionObserve)
            || manifest.has_cap(&AppCap::SessionControl)
            || manifest.has_cap(&AppCap::SessionLaunch))
        .then_some(slot_cap(SLOT_SESSION));
        let audio = (manifest.has_cap(&AppCap::AudioPlay) || manifest.has_cap(&AppCap::AudioControl)).then_some(slot_cap(SLOT_AUDIO));
        let audio_capture = manifest.has_cap(&AppCap::AudioCapture).then_some(slot_cap(SLOT_AUDIO_CAPTURE));
        let camera = manifest.has_cap(&AppCap::Camera).then_some(slot_cap(SLOT_CAMERA));
        let gpu = manifest.has_cap(&AppCap::GpuRender).then_some(slot_cap(SLOT_GPU));
        let dns = manifest.has_cap(&AppCap::NetDns).then_some(slot_cap(SLOT_DNS));
        let tcp = (manifest.has_cap(&AppCap::NetTcp)
            || manifest.has_cap(&AppCap::NetUdp)
            || manifest.has_cap(&AppCap::NetLoopbackListen)
            || manifest.has_cap(&AppCap::NetObserve)
            || manifest.has_cap(&AppCap::NetControl))
        .then_some(slot_cap(SLOT_TCP));
        let bundle = manifest.has_cap(&AppCap::BundleRo).then_some(slot_cap(SLOT_BUNDLE));
        let fonts = manifest.has_cap(&AppCap::Fonts).then_some(slot_cap(SLOT_FONTS));
        let pressure = manifest.has_cap(&AppCap::Pressure).then_some(slot_cap(SLOT_PRESSURE));
        let certs = manifest.has_cap(&AppCap::Certs).then_some(slot_cap(SLOT_CERTS));
        let notify = manifest.has_cap(&AppCap::Notify).then_some(slot_cap(SLOT_NOTIFY));
        let picker = (manifest.has_cap(&AppCap::Picker) || manifest.has_cap(&AppCap::Screencast)).then_some(slot_cap(SLOT_PICKER));
        let activation = manifest.single_instance.then_some(slot_cap(SLOT_ACTIVATION));
        let mut dirs = Vec::new();
        for (i, (name, _write)) in manifest.dir_caps().enumerate() {
            dirs.push((String::from(name), Some(slot_cap(SLOT_FIRST_DIR + i as u64))));
        }
        Self {
            compositor,
            session,
            audio,
            audio_capture,
            camera,
            gpu,
            dns,
            tcp,
            bundle,
            fonts,
            pressure,
            certs,
            notify,
            picker,
            activation,
            dirs,
        }
    }

    fn discover(max_dirs: usize, dir_names_opt: Option<&str>) -> Self {
        let probe = |offset: u64| -> Option<Cap> {
            let cap = Cap(slots::FIRST_GRANT + offset);
            Self::is_alive(cap).then_some(cap)
        };
        let compositor = probe(SLOT_COMPOSITOR);
        let session = probe(SLOT_SESSION);
        let audio = probe(SLOT_AUDIO);
        let audio_capture = probe(SLOT_AUDIO_CAPTURE);
        let camera = probe(SLOT_CAMERA);
        let gpu = probe(SLOT_GPU);
        let dns = probe(SLOT_DNS);
        let tcp = probe(SLOT_TCP);
        let bundle = probe(SLOT_BUNDLE);
        let fonts = probe(SLOT_FONTS);
        let pressure = probe(SLOT_PRESSURE);
        let certs = probe(SLOT_CERTS);
        let notify = probe(SLOT_NOTIFY);
        let picker = probe(SLOT_PICKER);
        let activation = probe(SLOT_ACTIVATION);

        let mut dirs = Vec::new();
        if let Some(names) = dir_names_opt
            && !names.is_empty()
        {
            for (i, item) in names.split(',').take(MAX_DIR_GRANTS).enumerate() {
                if item.is_empty() {
                    continue;
                }
                let (name, offset) = match item.split_once(':') {
                    Some((n, s)) if !n.is_empty() => match s.parse::<u64>() {
                        Ok(slot) => (n, slot),
                        Err(_) => (item, SLOT_FIRST_DIR + i as u64),
                    },
                    _ => (item, SLOT_FIRST_DIR + i as u64),
                };
                dirs.push((String::from(name), probe(offset)));
            }
        } else {
            for i in 0..max_dirs {
                if let Some(cap) = probe(SLOT_FIRST_DIR + i as u64) {
                    dirs.push((String::new(), Some(cap)));
                }
            }
        }

        Self {
            compositor,
            session,
            audio,
            audio_capture,
            camera,
            gpu,
            dns,
            tcp,
            bundle,
            fonts,
            pressure,
            certs,
            notify,
            picker,
            activation,
            dirs,
        }
    }

    pub const fn compositor(&self) -> Option<Cap> {
        self.compositor
    }

    pub const fn session(&self) -> Option<Cap> {
        self.session
    }

    pub const fn audio(&self) -> Option<Cap> {
        self.audio
    }

    pub const fn audio_capture(&self) -> Option<Cap> {
        self.audio_capture
    }

    pub const fn camera(&self) -> Option<Cap> {
        self.camera
    }

    pub const fn gpu(&self) -> Option<Cap> {
        self.gpu
    }

    pub const fn dns(&self) -> Option<Cap> {
        self.dns
    }

    pub const fn tcp(&self) -> Option<Cap> {
        self.tcp
    }

    pub const fn bundle(&self) -> Option<Cap> {
        self.bundle
    }

    pub fn grow_heap(&self) {
        if let Some(cap) = self.pressure
            && let Err(e) = crate::lease::grow_heap_from(cap)
        {
            silica_rt::println!("the heap keeps to the program's own memory: {e:?}");
        }
    }

    pub fn pressure_client(&self) -> Option<crate::lease::Broker> {
        self.pressure.map(|cap| crate::lease::Broker::from(Channel::new(cap)))
    }

    pub const fn fonts(&self) -> Option<Cap> {
        self.fonts
    }

    pub const fn certs(&self) -> Option<Cap> {
        self.certs
    }

    pub const fn notifications(&self) -> Option<Cap> {
        self.notify
    }

    pub const fn picker(&self) -> Option<Cap> {
        self.picker
    }

    pub const fn activation(&self) -> Option<Cap> {
        self.activation
    }

    pub fn dir(&self, index: usize) -> Option<Cap> {
        self.dirs.get(index).and_then(|(_, cap)| *cap)
    }

    pub fn dir_by_name(&self, name: &str) -> Option<Cap> {
        self.dirs.iter().find(|(n, _)| n == name).and_then(|(_, cap)| *cap)
    }

    pub fn dir_count(&self) -> usize {
        self.dirs.len()
    }

    pub fn dir_name(&self, index: usize) -> Option<&str> {
        self.dirs.get(index).map(|(name, _)| name.as_str()).filter(|n| !n.is_empty())
    }

    pub fn compositor_client(&self) -> Option<compositor::Client<Channel, Handle>> {
        self.compositor.map(|cap| compositor::Client::from(Channel::new(cap)))
    }

    pub fn session_client(&self) -> Option<session_mgr::Client<Channel, Handle>> {
        self.session.map(|cap| session_mgr::Client::from(Channel::new(cap)))
    }

    pub fn audio_client(&self) -> Option<mixer::Client<Channel, Handle>> {
        self.audio.map(|cap| mixer::Client::from(Channel::new(cap)))
    }

    pub fn audio_capture_client(&self) -> Option<mixer::Client<Channel, Handle>> {
        self.audio_capture.map(|cap| mixer::Client::from(Channel::new(cap)))
    }

    pub fn camera_client(&self) -> Option<camera_dev::Client<Channel, Handle>> {
        self.camera.map(|cap| camera_dev::Client::from(Channel::new(cap)))
    }

    pub fn gpu_client(&self) -> Option<gpu_dev::Client<Channel, Handle>> {
        self.gpu.map(|cap| gpu_dev::Client::from(Channel::new(cap)))
    }

    pub fn dns_client(&self) -> Option<dns::Client<Channel, Handle>> {
        self.dns.map(|cap| dns::Client::from(Channel::new(cap)))
    }

    pub fn tcp_client(&self) -> Option<tcp::Client<Channel, Handle>> {
        self.tcp.map(|cap| tcp::Client::from(Channel::new(cap)))
    }

    pub fn bundle_client(&self) -> Option<directory::Client<Channel, Handle>> {
        self.bundle.map(|cap| directory::Client::from(Channel::new(cap)))
    }

    pub fn fonts_client(&self) -> Option<directory::Client<Channel, Handle>> {
        self.fonts.map(|cap| directory::Client::from(Channel::new(cap)))
    }

    pub fn certs_client(&self) -> Option<directory::Client<Channel, Handle>> {
        self.certs.map(|cap| directory::Client::from(Channel::new(cap)))
    }

    pub fn notifications_client(&self) -> Option<notifications::Client<Channel, Handle>> {
        self.notify.map(|cap| notifications::Client::from(Channel::new(cap)))
    }

    pub fn picker_client(&self) -> Option<picker::Client<Channel, Handle>> {
        self.picker.map(|cap| picker::Client::from(Channel::new(cap)))
    }

    pub fn dir_client(&self, index: usize) -> Option<directory::Client<Channel, Handle>> {
        self.dir(index).map(|cap| directory::Client::from(Channel::new(cap)))
    }

    pub fn dir_client_by_name(&self, name: &str) -> Option<directory::Client<Channel, Handle>> {
        self.dir_by_name(name).map(|cap| directory::Client::from(Channel::new(cap)))
    }

    pub fn mint_signal(app_bit: u8) -> Option<Handle> {
        let badge = crate::surface::app_signal_bit(app_bit)?;
        crate::platform::rt::derive_handle(slots::EVENTS, sys::Rights::WRITE, badge)
    }

    pub fn is_alive(cap: Cap) -> bool {
        matches!(sys::inspect_slot(slots::SPACE, cap.0), Ok(Some(info)) if info.ty == ObjectType::Endpoint)
    }

    pub fn is_revoked<E>(err: &CallError<E>) -> bool {
        matches!(err, CallError::Transport(TransportError::Revoked | TransportError::PermissionDenied))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_maps_to_exact_canonical_grant_slots() {
        let toml = r#"
[app]
id = "calc"
name = "Calculator"
version = "0.1.0"
bin = "bin/calc"
caps = ["ui", "system:pressure", "audio:play", "net:tcp", "bundle:ro", "fonts:ro", "certs:ro", "dir:history:rw", "dir:presets:r"]
"#;
        let manifest = AppManifest::parse(toml).expect("valid manifest");
        let grants = Grants::from_manifest(&manifest);

        assert_eq!(grants.compositor(), Some(Cap(slots::FIRST_GRANT + SLOT_COMPOSITOR)));
        assert_eq!(grants.session(), None);
        assert_eq!(grants.audio(), Some(Cap(slots::FIRST_GRANT + SLOT_AUDIO)));
        assert_eq!(grants.dns(), None);
        assert_eq!(grants.tcp(), Some(Cap(slots::FIRST_GRANT + SLOT_TCP)));
        assert_eq!(grants.bundle(), Some(Cap(slots::FIRST_GRANT + SLOT_BUNDLE)));
        assert_eq!(grants.fonts(), Some(Cap(slots::FIRST_GRANT + SLOT_FONTS)));
        assert_eq!(grants.pressure, Some(Cap(slots::FIRST_GRANT + SLOT_PRESSURE)));
        assert_eq!(grants.certs(), Some(Cap(slots::FIRST_GRANT + SLOT_CERTS)));
        assert_eq!(grants.dir_count(), 2);
        assert_eq!(grants.dir(0), Some(Cap(slots::FIRST_GRANT + SLOT_FIRST_DIR)));
        assert_eq!(grants.dir(1), Some(Cap(slots::FIRST_GRANT + SLOT_FIRST_DIR + 1)));
        assert_eq!(grants.dir(2), None);
        assert_eq!(grants.dir_by_name("history"), Some(Cap(slots::FIRST_GRANT + SLOT_FIRST_DIR)));
        assert_eq!(grants.dir_by_name("presets"), Some(Cap(slots::FIRST_GRANT + SLOT_FIRST_DIR + 1)));
        assert_eq!(grants.dir_by_name("other"), None);
        assert_eq!(grants.dir_name(0), Some("history"));
        assert_eq!(grants.dir_name(1), Some("presets"));
        assert_eq!(grants.dir_name(2), None);
    }

    #[test]
    fn empty_caps_manifest_grants_zero_capabilities() {
        let toml = "id = \"quiet\"\nname = \"Quiet\"\nversion = \"1.0\"\nbin = \"quiet\"\n";
        let manifest = AppManifest::parse(toml).expect("valid manifest");
        let grants = Grants::from_manifest(&manifest);

        assert_eq!(grants.compositor(), None);
        assert_eq!(grants.session(), None);
        assert_eq!(grants.audio(), None);
        assert_eq!(grants.dns(), None);
        assert_eq!(grants.dir_count(), 0);
        assert_eq!(grants.dir(0), None);
    }

    #[test]
    fn sdk_clients_carry_no_call_time_limit() {
        let needles = [concat!("Channel::", "within("), concat!("Channel::", "owned_within(")];
        for (file, src) in [
            ("grants.rs", include_str!("grants.rs")),
            ("surface.rs", include_str!("surface.rs")),
            ("window.rs", include_str!("window.rs")),
            ("lib.rs", include_str!("lib.rs")),
        ] {
            for needle in needles {
                assert!(!src.contains(needle), "{file} builds a time-limited channel ({needle})");
            }
        }
    }

    #[test]
    fn app_signal_bits_stay_above_reserved_range() {
        use crate::surface::{SIG_COMPOSITOR_RESTART, SIG_FRAME_DONE, SIG_SURFACE_EVENTS, app_signal_bit};
        let reserved = SIG_COMPOSITOR_RESTART | SIG_SURFACE_EVENTS | SIG_FRAME_DONE;
        assert_eq!(app_signal_bit(0), Some(1u64 << 32));
        assert_eq!(app_signal_bit(31), Some(1u64 << 63));
        assert_eq!(app_signal_bit(32), None);
        for bit in 0..32 {
            let mask = app_signal_bit(bit).unwrap();
            assert_eq!(mask & reserved, 0, "app signal bit {bit} collides with reserved SDK bits");
        }
    }

    #[test]
    fn is_revoked_classifies_transport_errors() {
        let revoked: CallError<()> = CallError::Transport(TransportError::Revoked);
        let denied: CallError<()> = CallError::Transport(TransportError::PermissionDenied);
        let gone: CallError<()> = CallError::Transport(TransportError::PeerGone);
        let app_err: CallError<()> = CallError::Error(());

        assert!(Grants::is_revoked(&revoked));
        assert!(Grants::is_revoked(&denied));
        assert!(!Grants::is_revoked(&gone));
        assert!(!Grants::is_revoked(&app_err));
    }
}
