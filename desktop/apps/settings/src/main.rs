//! Silica OS M6 desktop **Settings** application binary (`#![no_std]`, `#![no_main]`,
//! `#![forbid(unsafe_code)]`).
//!
//! Spawned by `sessiond` from the boot archive with strictly capability-scoped grants:
//! - `FIRST_GRANT + 0`: `silica.ui.Compositor` (`surface`)
//! - `FIRST_GRANT + 1`: `silica.device.Manager` (`list`)
//! - `FIRST_GRANT + 2`: `silica.audio.Mixer` (`control`)
//! - `FIRST_GRANT + 3`: `silica.net.Tcp` (`observe`)
//! - `FIRST_GRANT + 4`: `silica.system.Manager` (`observe`)
//! - `FIRST_GRANT + 5`: `silica.system.Slots` (`read`)
//! - `FIRST_GRANT + 6`: `silica.session.Manager` (`observe+control`)
//! - `slots::EVENTS`: bit 0 signalled on compositor restart, bit 31 (`silica_rt::END`) on shutdown.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use settings::{
    AudioOutputItem, AudioSnapshot, DEFAULT_ETH_MTU, DEFAULT_HEIGHT, DEFAULT_WIDTH, DeviceItem, DeviceKind, DisplayItem, HEADER_HEIGHT,
    SettingsAction, SettingsApp, SettingsSnapshot, SettingsTab, SlotEntry, SlotsState,
};
use silica_idl_rt::{Array, CallError, CapList, ReplyBuf, TransportError};
use silica_protocols::app::activation;
use silica_protocols::audio::mixer;
use silica_protocols::device::manager as dev_mgr;
use silica_protocols::fs::directory;
use silica_protocols::net::tcp;
use silica_protocols::session::manager as session_mgr;
use silica_protocols::system::manager as sys_mgr;
use silica_protocols::system::slots as sys_slots;
use silica_protocols::ui::compositor::{SurfaceRole, Theme as WireTheme};
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_rt::ipc::{Channel, Handle, free_slot, release_slot};
use silica_rt::ipc::{Events, serve_events_until};
use silica_rt::sys::{self, Cap, Rights};
use silica_rt::{ProcessInfo, slots};
use silica_sdk::surface::{SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec, app_signal_bit};
use silica_sdk::{HeaderControl, SLOT_AUDIO, SLOT_COMPOSITOR, SLOT_DEVICES, SLOT_SESSION, SLOT_SLOTS, SLOT_SYSTEM, SLOT_TCP, Surface};
use silica_ui::kit::preferences::OwnedPrefs;

const SIG_DEVICES_CHANGED: u64 = match app_signal_bit(0) {
    Some(b) => b,
    None => unreachable!(),
};
const SIG_SESSION_CHANGED: u64 = match app_signal_bit(1) {
    Some(b) => b,
    None => unreachable!(),
};

silica_rt::main!(main);

/// Canonical SDK capability grants received from `sessiond` (`silica-app.toml`).
/// Every provider is more trusted than this app, so no call carries a time
/// limit: a provider that exits or is revoked ends the call from the kernel.
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT + SLOT_COMPOSITOR);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + SLOT_DEVICES);
const MIXER: Cap = Cap(slots::FIRST_GRANT + SLOT_AUDIO);
const NET_TCP: Cap = Cap(slots::FIRST_GRANT + SLOT_TCP);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + SLOT_SYSTEM);
const SLOTS: Cap = Cap(slots::FIRST_GRANT + SLOT_SLOTS);
const SESSION: Cap = Cap(slots::FIRST_GRANT + SLOT_SESSION);

/// Smallest size the settings layout supports.
const MIN_WIDTH: u32 = 360;
const MIN_HEIGHT: u32 = 300;

const fn is_maximized_or_tiled(tile: Tile) -> bool {
    matches!(tile, Tile::Left | Tile::Right | Tile::Maximized)
}

/// Live runtime state of the `settings` application.
struct SettingsRuntime {
    ui: SettingsApp,
    surface: Surface,
    devices: dev_mgr::Client<Channel, Handle>,
    mixer: mixer::Client<Channel, Handle>,
    net: tcp::Client<Channel, Handle>,
    system: sys_mgr::Client<Channel, Handle>,
    slots_client: sys_slots::Client<Channel, Handle>,
    session: session_mgr::Client<Channel, Handle>,
    should_exit: bool,
}

impl SettingsRuntime {
    fn new(initial_dark: bool, initial_tab: Option<SettingsTab>) -> Self {
        let mut ui = SettingsApp::new(initial_dark, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        ui.set_tab(initial_tab.unwrap_or(SettingsTab::Appearance));
        let spec = SurfaceSpec {
            title: String::from("Settings"),
            role: SurfaceRole::Normal,
            min_width: MIN_WIDTH,
            min_height: MIN_HEIGHT,
            glass_height: HEADER_HEIGHT,
        };
        let mut surface = Surface::on(COMPOSITOR, spec, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        surface.set_initial_dark_theme(initial_dark);
        Self {
            ui,
            surface,
            devices: dev_mgr::Client::from(Channel::new(DEVICES)),
            mixer: mixer::Client::from(Channel::new(MIXER)),
            net: tcp::Client::from(Channel::new(NET_TCP)),
            system: sys_mgr::Client::from(Channel::new(SYSTEM)),
            slots_client: sys_slots::Client::from(Channel::new(SLOTS)),
            session: session_mgr::Client::from(Channel::new(SESSION)),
            should_exit: false,
        }
    }

    fn derive_event_note(bit: u64) -> Option<Handle> {
        let slot = free_slot()?;
        if sys::cap_derive(slots::SPACE, slot, slots::EVENTS, Rights::WRITE, bit).is_ok() {
            Some(Handle::new(Cap(slot)))
        } else {
            release_slot(slot);
            None
        }
    }

    /// Register persistent event-driven device-class watches (`silica.device.Manager::watch`)
    /// so hot-plugging USB/input/display/audio/network hardware updates Settings live with 0 polling.
    fn register_device_watches(&mut self) {
        for class in [
            dev_mgr::Class::Display,
            dev_mgr::Class::Input,
            dev_mgr::Class::Usb,
            dev_mgr::Class::Network,
            dev_mgr::Class::Audio,
            dev_mgr::Class::Tpm,
        ] {
            if let Some(note) = Self::derive_event_note(SIG_DEVICES_CHANGED) {
                let _ = self.devices.watch(class, note);
            }
        }
    }

    /// Arm one-shot session preference/state watch (`silica.session.Manager::watch_preferences`)
    /// so theme, accent, grants, and compositor restarts update Settings live with 0 polling.
    fn register_session_watch(&mut self) {
        if let Some(note) = Self::derive_event_note(SIG_SESSION_CHANGED) {
            let _ = self.session.watch_preferences(note);
        }
    }

    /// Connect (or reconnect after a compositor restart) and lay out for the configured size.
    fn connect_surface(&mut self) -> bool {
        if !self.surface.connect() {
            return false;
        }
        self.ui.set_focused(self.surface.focused());
        self.ui.set_dark_theme(self.surface.dark_theme());
        self.ui.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
        self.ui.resize(self.surface.width(), self.surface.height());
        true
    }

    /// Push cursor shape update to compositor only when it changed.
    fn sync_cursor(&mut self) {
        let desired = self.ui.desired_cursor();
        self.surface.set_cursor(desired);
    }

    /// Query every live IPC backend truthfully, degrading gracefully if any capability is unavailable/revoked.
    fn refresh_snapshot(&mut self) {
        let mut snap = SettingsSnapshot::default();

        // 1. Compositor displays & theme
        if let Ok(rep) = self.surface.compositor().displays() {
            snap.displays_available = true;
            for d in rep.displays.iter() {
                snap.displays.push(DisplayItem {
                    id: d.id,
                    x: d.x,
                    y: d.y,
                    width: d.width,
                    height: d.height,
                    refresh_mhz: d.refresh_mhz,
                    primary: d.primary,
                });
            }
            self.ui.set_dark_theme(rep.theme == WireTheme::DarkPrism);
        }

        self.ui.extra.variable_outputs = snap
            .displays
            .iter()
            .filter_map(|d| self.surface.compositor().variable_mode(d.id).is_ok_and(|r| r.supported).then_some(d.id))
            .collect();

        // 2. Device manager: Input, USB, Network, TPM2
        let mut dev_any_ok = false;
        for (class, kind) in [(dev_mgr::Class::Input, DeviceKind::Input), (dev_mgr::Class::Usb, DeviceKind::Usb)] {
            let (ok, list) = list_devices_by_class(&mut self.devices, class, kind);
            dev_any_ok |= ok;
            snap.input_devices.extend(list);
        }
        let (net_dev_ok, net_adapters) = list_devices_by_class(&mut self.devices, dev_mgr::Class::Network, DeviceKind::Network);
        dev_any_ok |= net_dev_ok;
        snap.network.adapters = net_adapters;
        snap.network.mtu = DEFAULT_ETH_MTU;

        let (tpm_ok, tpm_devs) = list_devices_by_class(&mut self.devices, dev_mgr::Class::Tpm, DeviceKind::Tpm);
        dev_any_ok |= tpm_ok;
        if let Some(first) = tpm_devs.first() {
            snap.system.tpm_driver = Some(first.driver.clone());
        }
        snap.devices_available = dev_any_ok;

        // 3. Audio mixer outputs & telemetry
        let mut audio = AudioSnapshot::default();
        if let Ok(rep) = self.mixer.list_outputs() {
            audio.available = true;
            audio.control_available = true;
            audio.master_volume_pct = rep.master_volume_pct.min(100);
            audio.muted = rep.muted;
            for o in rep.outputs.iter() {
                audio.outputs.push(AudioOutputItem {
                    id: o.id,
                    name: String::from(o.name),
                    sample_rate_hz: o.sample_rate_hz,
                    channels: o.channels,
                    active: o.active,
                });
            }
        }
        if let Ok(rep) = self.mixer.stats() {
            audio.available = true;
            audio.frames_mixed = rep.stats.frames_mixed;
            audio.underruns = rep.stats.underruns;
            audio.active_streams = rep.stats.active_streams;
            audio.device_restarts = rep.stats.device_restarts;
            if audio.outputs.is_empty() {
                audio.master_volume_pct = rep.stats.master_volume_pct.min(100);
                audio.muted = rep.stats.muted;
            }
        }
        snap.audio = audio;

        // 4. Network stack (`silica.net.Tcp::inspect`)
        if let Ok(rep) = self.net.inspect() {
            snap.network.available = true;
            snap.network.ipv4 = rep.ipv4;
            snap.network.prefix = rep.prefix;
            snap.network.router = rep.router;
            snap.network.rx_dropped = rep.rx_dropped;
            snap.network.active_conns = rep.active_conns;
            snap.network.time_wait_conns = rep.time_wait_conns;
            snap.network.listeners = rep.listeners;
        }

        // 5. System manager (`list` + `memory`)
        let mut from = 0u32;
        for _ in 0..32 {
            match self.system.list(from) {
                Ok(rep) => {
                    snap.system.services_available = true;
                    for svc in rep.services.iter() {
                        snap.system.services_total = snap.system.services_total.saturating_add(1);
                        match svc.state {
                            sys_mgr::State::Running => snap.system.services_running = snap.system.services_running.saturating_add(1),
                            sys_mgr::State::Failed => snap.system.services_failed = snap.system.services_failed.saturating_add(1),
                            sys_mgr::State::Stopped | sys_mgr::State::Unknown(_) => {}
                        }
                    }
                    if rep.next == 0 || rep.next <= from {
                        break;
                    }
                    from = rep.next;
                }
                Err(_) => break,
            }
        }
        if let Ok(mem_rep) = self.system.memory() {
            snap.system.mem_free_bytes = mem_rep.free;
            snap.system.mem_held_bytes = mem_rep.held;
        }

        // 6. A/B System Slots (`silica.system.Slots::status`)
        snap.system.slots = match self.slots_client.status() {
            Ok(rep) => {
                let mut entries = Vec::new();
                for s in rep.slots.iter() {
                    entries.push(SlotEntry { system: s.system, epoch: s.epoch, bytes: s.bytes, size: s.size });
                }
                SlotsState::Installed { running: rep.running, active: rep.active, trial: rep.trial, tries: rep.tries, slots: entries }
            }
            Err(CallError::Error(sys_slots::Error::NotInstalled)) => SlotsState::Live,
            Err(_) => SlotsState::Unavailable,
        };

        // 7. Session manager (`status`)
        if let Ok(rep) = self.session.status() {
            let st = rep.status;
            snap.system.session_user = String::from(st.user);
            snap.system.compositor_restarts = st.compositor_restarts;
            snap.system.tpm_verified = st.tpm_verified;
            self.ui.set_dark_theme(st.dark_theme);
        }

        let page = self.ui.tab();
        let x = &mut self.ui.extra;
        if let Ok(r) = self.session.get_preferences() {
            x.prefs = OwnedPrefs::from_wire(&r.prefs);
        }
        match page {
            SettingsTab::Appearance | SettingsTab::Storage => {
                x.storage.clear();
                x.pictures.clear();
                if let Ok(r) = self.session.open_home() {
                    let mut home = directory::Client::<Channel, Handle>::from(Channel::owned(r.home));
                    if let Ok(st) = home.stats() {
                        for (label, n) in [
                            ("Capacity", st.total_blocks),
                            ("Used", st.total_blocks.saturating_sub(st.free_blocks)),
                            ("Available", st.free_blocks),
                        ] {
                            x.storage.push((label.into(), alloc::format!("{} MiB", n / 256)));
                        }
                    }
                    if let Ok(r) = home.open_dir("Pictures", 1) {
                        let mut dir = directory::Client::<Channel, Handle>::from(Channel::owned(r.dir));
                        let mut cursor = 0;
                        while let Ok(page) = dir.entries(cursor) {
                            for e in page.entries.iter() {
                                if e.kind == directory::EntryKind::File
                                    && e.name.len() <= 119
                                    && e.name.to_ascii_lowercase().ends_with(".png")
                                {
                                    x.pictures.push(alloc::format!("Pictures/{}", e.name));
                                }
                            }
                            if page.next <= cursor || x.pictures.len() >= 128 {
                                break;
                            }
                            cursor = page.next;
                        }
                        x.pictures.sort();
                    }
                }
            }
            SettingsTab::Dock => {
                x.apps.clear();
                if let Ok(r) = self.session.apps() {
                    x.apps = r.apps.iter().map(|a| (a.app_id.into(), a.name.into())).collect();
                }
            }
            SettingsTab::Network => {
                x.network.available = false;
                if let Ok(r) = self.net.get_config() {
                    x.network.load(r.config);
                }
            }
            SettingsTab::Privacy => {
                x.grants.clear();
                if let Ok(r) = self.session.list_grants() {
                    x.grants =
                        r.grants.iter().filter(|g| g.active).map(|g| (g.grant_id, g.app_name.into(), g.scope_label.into())).collect();
                }
            }
            SettingsTab::Notifications => {
                x.notifications.clear();
                if let Ok(r) = self.session.open_notifications() {
                    let mut nc = silica_protocols::ui::notifications::Client::<Channel, Handle>::from(Channel::owned(r.notifications));
                    if let Ok(r) = nc.list() {
                        x.notifications = r.items.iter().map(|n| (n.id, n.app_id.into(), n.title.into())).collect();
                    }
                }
            }
            _ => {}
        }
        self.ui.update_snapshot(snap);
    }

    /// Render the current UI frame into the buffer the compositor is not showing, and present it.
    /// A lost compositor drops the surface; `SIG_COMPOSITOR_RESTART` reconnects.
    fn render_and_present(&mut self) {
        self.ui.resize(self.surface.width(), self.surface.height());
        let Some(canvas) = self.surface.canvas() else { return };
        self.ui.render(canvas.pixels);
        let _ = self.surface.push_a11y_tree(self.ui.a11y_tree());
        self.surface.set_window_header(self.ui.header_hits());
        self.surface.present(&[]);
    }

    /// Execute a semantic [`SettingsAction`] with truthful rollback on IPC error or revocation.
    fn execute_action(&mut self, action: SettingsAction) {
        match action {
            SettingsAction::SelectMode(id, width, height) => {
                if self.session.select_mode(id, width, height).is_err() {
                    self.ui.set_status_note(Some("This display couldn’t switch to that resolution.".into()));
                }
                self.refresh_snapshot();
            }
            SettingsAction::SavePreferences => {
                let ok = self.ui.extra.prefs.with_wire(|p| self.session.set_preferences(p).is_ok());
                if !ok {
                    self.ui.set_status_note(Some("Couldn’t save preferences.".into()));
                }
                self.refresh_snapshot();
            }
            SettingsAction::ResetNetwork => self.refresh_snapshot(),
            SettingsAction::SaveNetwork => {
                if let Some(config) = self.ui.extra.network.config() {
                    if self.net.set_config(config).is_ok() {
                        self.ui.extra.network.dirty = false;
                        self.refresh_snapshot();
                    } else {
                        self.ui.set_status_note(Some("The network service declined this configuration.".into()));
                    }
                } else {
                    self.ui.set_status_note(Some("Check the IPv4 addresses and prefix length.".into()));
                }
            }
            SettingsAction::ChangePassphrase => {
                let [old, new, _] = &self.ui.extra.passwords;
                let ok = self.session.set_credentials(&self.ui.snapshot().system.session_user, old, new).is_ok();
                self.ui.extra.cancel_entry();
                self.ui.set_status_note(Some(if ok { "Passphrase updated." } else { "Couldn’t change the passphrase." }.into()));
            }
            SettingsAction::Revoke(id) => {
                if self.session.revoke_grant(id).is_err() {
                    self.ui.set_status_note(Some("Couldn’t revoke this permission.".into()));
                }
                self.refresh_snapshot();
            }
            SettingsAction::Dismiss(id) => {
                if let Ok(r) = self.session.open_notifications() {
                    let mut nc = silica_protocols::ui::notifications::Client::<Channel, Handle>::from(Channel::owned(r.notifications));
                    let _ = nc.dismiss(id);
                }
                self.refresh_snapshot();
            }
            SettingsAction::SetTheme(dark) => match self.session.set_theme(dark) {
                Ok(_) => {
                    self.ui.set_theme_control_available(true);
                    self.ui.confirm_theme(dark);
                    self.ui.set_status_note(None);
                }
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.ui.set_theme_control_available(false);
                    self.ui.rollback_theme(Some(String::from("Session theme control revoked")));
                }
                Err(_) => {
                    self.ui.rollback_theme(Some(String::from("Theme update failed")));
                }
            },
            SettingsAction::SelectOutput(id) => match self.mixer.select_output(id) {
                Ok(_) => {
                    self.ui.confirm_output(id);
                    self.ui.set_status_note(None);
                }
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.ui.set_audio_control_available(false);
                    self.ui.rollback_output(Some(String::from("Audio mixer control revoked")));
                }
                Err(_) => {
                    self.ui.rollback_output(Some(String::from("Audio output switch failed")));
                }
            },
            SettingsAction::SetVolume(pct, muted) => match self.mixer.set_master_volume(pct.min(100), muted) {
                Ok(_) => {
                    self.ui.confirm_volume(pct, muted);
                    self.ui.set_status_note(None);
                }
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.ui.set_audio_control_available(false);
                    self.ui.rollback_volume(Some(String::from("Audio mixer control revoked")));
                }
                Err(_) => {
                    self.ui.rollback_volume(Some(String::from("Audio volume update failed")));
                }
            },
            SettingsAction::Minimize => {
                self.surface.activate(HeaderControl::Minimize);
            }
            SettingsAction::TileToggle => {
                if let Some(next) = self.surface.activate(HeaderControl::Split) {
                    self.ui.set_maximized_or_tiled(is_maximized_or_tiled(next));
                }
            }
            SettingsAction::ExpandToggle => {
                if let Some(next) = self.surface.activate(HeaderControl::Expand) {
                    self.ui.set_maximized_or_tiled(is_maximized_or_tiled(next));
                }
            }
            SettingsAction::Close => {
                self.surface.activate(HeaderControl::Close);
                self.should_exit = true;
            }
        }
    }

    /// Drain all pending UI events from the compositor ring, coalescing rapid slider volume IPCs.
    fn drain_surface_events(&mut self) {
        let mut events = Vec::new();
        self.surface.poll_events(&mut events);

        // Every configure (size, focus, theme, tile, scale) is drawn and presented.
        let mut needs_redraw = self.surface.behind();
        let mut needs_refresh = false;
        let mut pending_volume: Option<(u32, bool)> = None;
        let prev_tab = self.ui.tab();
        let was_focused = self.ui.focused();

        for ev in events {
            if let UiEvent::Configure { .. } = ev {
                // The surface already re-lent its buffers; the event carries the attached size.
                let prev_size = self.ui.size();
                self.ui.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
                let outcome = self.ui.handle_event(ev);
                needs_redraw |= outcome.needs_redraw || self.ui.size() != prev_size;
                if self.ui.tab() == SettingsTab::Displays || (!was_focused && self.surface.focused()) {
                    needs_refresh = true;
                }
                continue;
            }

            if let UiEvent::A11yPerform { node_id, action } = ev {
                let act = silica_sdk::A11yAction::from_raw(action);
                if let Ok(outcome) = self.ui.perform_a11y(node_id, act) {
                    needs_redraw |= outcome.needs_redraw;
                    if let Some(a) = outcome.action {
                        self.execute_action(a);
                        needs_redraw = true;
                        if self.should_exit {
                            return;
                        }
                    }
                }
                continue;
            }

            let outcome = self.ui.handle_event(ev);
            needs_redraw |= outcome.needs_redraw;
            if let Some(act) = outcome.action {
                match act {
                    SettingsAction::SetVolume(pct, muted) => {
                        // Coalesce rapid drag SetVolume IPCs within the same event batch.
                        pending_volume = Some((pct, muted));
                    }
                    other => {
                        if let Some((vp, vm)) = pending_volume.take() {
                            self.execute_action(SettingsAction::SetVolume(vp, vm));
                        }
                        self.execute_action(other);
                        needs_redraw = true;
                        if self.should_exit {
                            return;
                        }
                    }
                }
            }
        }

        if let Some((vp, vm)) = pending_volume.take() {
            self.execute_action(SettingsAction::SetVolume(vp, vm));
            needs_redraw = true;
        }

        if self.ui.tab() != prev_tab || needs_refresh {
            self.refresh_snapshot();
            needs_redraw = true;
        }

        self.sync_cursor();

        if needs_redraw {
            self.render_and_present();
        }
    }

    /// Handle signals on `slots::EVENTS`.
    fn handle_signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            silica_rt::exit(0);
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 && self.connect_surface() {
            self.refresh_snapshot();
            self.render_and_present();
        }
        if bits & (SIG_DEVICES_CHANGED | SIG_SESSION_CHANGED) != 0 {
            if bits & SIG_SESSION_CHANGED != 0 {
                self.register_session_watch();
            }
            self.refresh_snapshot();
            self.render_and_present();
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.drain_surface_events();
        }
    }
}

/// Paginate `silica.device.Manager::list` for a single device class.
fn list_devices_by_class(
    client: &mut dev_mgr::Client<Channel, Handle>,
    class: dev_mgr::Class,
    kind: DeviceKind,
) -> (bool, Vec<DeviceItem>) {
    let mut out = Vec::new();
    let mut from = 0u32;
    let mut ok = false;
    for _ in 0..16 {
        match client.list(class, from) {
            Ok(rep) => {
                ok = true;
                for d in rep.devices.iter() {
                    out.push(DeviceItem { id: d.id, kind, driver: String::from(d.driver) });
                }
                if rep.next == 0 || rep.next <= from {
                    break;
                }
                from = rep.next;
            }
            Err(_) => break,
        }
    }
    (ok, out)
}

fn main(info: &'static ProcessInfo) -> i64 {
    let initial_dark = info.args[0] != 0;
    let initial_tab =
        silica_rt::option("arg").or_else(|| silica_rt::option("tab")).and_then(SettingsTab::from_name).or_else(|| match info.args[1] {
            1 => Some(SettingsTab::Audio),
            2 => Some(SettingsTab::Input),
            3 => Some(SettingsTab::Network),
            4 => Some(SettingsTab::System),
            _ => None,
        });
    let mut rt = SettingsRuntime::new(initial_dark, initial_tab);

    // Register live event watches BEFORE the initial snapshot so changes between
    // watch registration and initial list/status are never missed (Move #2).
    rt.register_device_watches();
    rt.register_session_watch();
    rt.refresh_snapshot();
    if rt.connect_surface() {
        rt.render_and_present();
    }

    serve_events_until(Cap(slots::FIRST_GRANT + silica_sdk::SLOT_ACTIVATION), slots::EVENTS, &mut rt, |s| s.should_exit);
    0
}

impl activation::Server<Handle> for SettingsRuntime {
    fn activate<'a>(
        &'a mut self,
        args: Array<'a, &'a str>,
        _: Option<Handle>,
        _: Option<Handle>,
        _: Option<Handle>,
        _: Option<Handle>,
        _: Array<'a, &'a str>,
    ) -> Result<activation::ActivateReply, activation::Error> {
        if let Some(tab) = args.iter().next().and_then(SettingsTab::from_name) {
            self.ui.set_tab(tab);
            if let Some(note) = Self::derive_event_note(SIG_DEVICES_CHANGED) {
                let _ = sys::signal(note.cap());
            }
        }
        Ok(activation::ActivateReply {})
    }
}
impl Events for SettingsRuntime {
    fn call(&mut self, _: u64, request: &[u8], caps: CapList<Handle>, reply: &mut dyn ReplyBuf, reply_caps: &mut CapList<Handle>) -> usize {
        activation::dispatch(self, request, caps, reply, reply_caps)
    }
    fn signals(&mut self, bits: u64) {
        self.handle_signals(bits)
    }
}
