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
use silica_idl_rt::{Array, CallError, CapList, Header, Status, TransportError, encode_error_reply, refusal, status_reply};
use silica_protocols::audio::mixer;
use silica_protocols::device::manager as dev_mgr;
use silica_protocols::net::tcp;
use silica_protocols::session::manager as session_mgr;
use silica_protocols::system::manager as sys_mgr;
use silica_protocols::system::slots as sys_slots;
use silica_protocols::ui::a11y::{self, Error as A11yError};
use silica_protocols::ui::compositor::{self, SurfaceRole, Theme as WireTheme};
use silica_protocols::ui::events::{RECORD_SIZE, UiEvent};
use silica_protocols::ui::surface::{self, Cursor, Rect as WireRect, Tile};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, OwnedObject, SharedMemory};
use silica_rt::ring;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_ui::gamma::{Canvas, Rect};

silica_rt::main!(main);

/// Capability grants received from `sessiond` (`slots::FIRST_GRANT + n`).
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 1);
const MIXER: Cap = Cap(slots::FIRST_GRANT + 2);
const NET_TCP: Cap = Cap(slots::FIRST_GRANT + 3);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 4);
const SLOTS: Cap = Cap(slots::FIRST_GRANT + 5);
const SESSION: Cap = Cap(slots::FIRST_GRANT + 6);

/// Notification bits on `slots::EVENTS`.
const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
const SIG_SURFACE_EVENTS: u64 = 1 << 16;

/// Power-of-two capacity of the 4 KiB UI event ring (`64 + 128 * 16 <= 4096`).
const UI_EVENT_RING_CAP: u32 = 128;

/// IPC timeout for desktop peer services so a hung peer never blocks UI interaction.
const SERVICE_CALL_LIMIT: u64 = 1_500_000_000;

/// Upper surface resize clamp matching `silica-sdk` (`3840x2160` 4K UHD).
const MAX_SURFACE_W: u32 = 3840;
const MAX_SURFACE_H: u32 = 2160;

/// Derive a capability from `src` with `rights` and `badge` in a free CapSpace slot.
fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

const fn is_maximized_or_tiled(tile: Tile) -> bool {
    matches!(tile, Tile::Left | Tile::Right | Tile::Maximized)
}

/// Active compositor surface, lent pixel/event rings, and revocable A11y gate.
struct SurfaceState {
    surface: surface::Client<Channel, Handle>,
    width: u32,
    height: u32,
    tile: Tile,
    last_cursor: Cursor,
    pixels_mem: SharedMemory,
    _event_ring_mem: SharedMemory,
    events_consumer: ring::Consumer<RECORD_SIZE>,
    a11y_gate: Option<Handle>,
    render_buf: Vec<u32>,
}

impl Drop for SurfaceState {
    fn drop(&mut self) {
        if let Some(gate) = self.a11y_gate.take() {
            let _ = gate.revoke();
        }
    }
}

/// Live runtime state of the `settings` application.
struct SettingsRuntime {
    ui: SettingsApp,
    a11y_ep: OwnedObject,
    compositor: compositor::Client<Channel, Handle>,
    devices: dev_mgr::Client<Channel, Handle>,
    mixer: mixer::Client<Channel, Handle>,
    net: tcp::Client<Channel, Handle>,
    system: sys_mgr::Client<Channel, Handle>,
    slots_client: sys_slots::Client<Channel, Handle>,
    session: session_mgr::Client<Channel, Handle>,
    surface: Option<SurfaceState>,
    should_exit: bool,
}

impl SettingsRuntime {
    fn new(a11y_ep: OwnedObject, initial_dark: bool, initial_tab: Option<SettingsTab>) -> Self {
        let mut ui = SettingsApp::new(initial_dark, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        if let Some(tab) = initial_tab {
            ui.set_tab(tab);
        }
        Self {
            ui,
            a11y_ep,
            compositor: compositor::Client::from(Channel::within(COMPOSITOR, SERVICE_CALL_LIMIT)),
            devices: dev_mgr::Client::from(Channel::within(DEVICES, SERVICE_CALL_LIMIT)),
            mixer: mixer::Client::from(Channel::within(MIXER, SERVICE_CALL_LIMIT)),
            net: tcp::Client::from(Channel::within(NET_TCP, SERVICE_CALL_LIMIT)),
            system: sys_mgr::Client::from(Channel::within(SYSTEM, SERVICE_CALL_LIMIT)),
            slots_client: sys_slots::Client::from(Channel::within(SLOTS, SERVICE_CALL_LIMIT)),
            session: session_mgr::Client::from(Channel::within(SESSION, SERVICE_CALL_LIMIT)),
            surface: None,
            should_exit: false,
        }
    }

    /// Connect (or reconnect after compositor restart) and attach pixel, event, glass, and A11y handles.
    fn connect_surface(&mut self) -> bool {
        self.surface = None;
        let _ = mem::trim();

        let (req_w, req_h) = self.ui.size();
        let req_w = req_w.clamp(360, MAX_SURFACE_W);
        let req_h = req_h.clamp(300, MAX_SURFACE_H);

        let Ok(created) = self.compositor.create_surface("Settings", "settings", SurfaceRole::Normal, req_w, req_h) else {
            return false;
        };
        let mut surf = surface::Client::<Channel, Handle>::from(Channel::owned_within(created.surface, SERVICE_CALL_LIMIT));

        let Ok(event_ring_mem) = SharedMemory::new(12) else { return false };
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let Some(ring_cap) = derive_handle(event_ring_mem.frame(), rw, 0) else { return false };
        let Some(ev_note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_SURFACE_EVENTS) else { return false };

        let (mut w, mut h, mut tile) = (req_w, req_h, Tile::Floating);
        if let Ok(att) = surf.attach_events(ring_cap, ev_note) {
            let cfg = att.configure;
            if cfg.width > 0 && cfg.height > 0 {
                w = cfg.width.clamp(360, MAX_SURFACE_W);
                h = cfg.height.clamp(300, MAX_SURFACE_H);
            }
            tile = cfg.tile;
            self.ui.set_focused(cfg.focused);
            self.ui.set_dark_theme(cfg.dark_theme);
            self.ui.set_maximized_or_tiled(is_maximized_or_tiled(tile));
            let _ = surf.ack_configure(cfg.serial);
        }

        let Some((pixels_mem, render_buf)) = alloc_pixel_buffers(w, h) else { return false };
        let Some(ro_pixels) = derive_handle(pixels_mem.frame(), Rights::READ, 0) else { return false };
        if surf.attach(ro_pixels, w, h, w).is_err() {
            return false;
        }

        let glass = [WireRect { x: 0, y: 0, width: w, height: HEADER_HEIGHT.min(h) }];
        let _ = surf.set_glass_regions(Array::new(&glass));

        let call_rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
        let a11y_gate = derive_handle(self.a11y_ep.cap(), call_rights, 0);
        if let Some(ref gate) = a11y_gate
            && let Some(a11y_cap) = derive_handle(gate.cap(), call_rights, 0)
        {
            let _ = surf.set_a11y(a11y_cap);
        }

        let Some(mut events_consumer) = ring::Consumer::<RECORD_SIZE>::new(event_ring_mem.shared(), UI_EVENT_RING_CAP) else {
            return false;
        };
        let _ = events_consumer.sleep();

        self.ui.resize(w, h);
        self.surface = Some(SurfaceState {
            surface: surf,
            width: w,
            height: h,
            tile,
            last_cursor: Cursor::Default,
            pixels_mem,
            _event_ring_mem: event_ring_mem,
            events_consumer,
            a11y_gate,
            render_buf,
        });
        true
    }

    /// Resize backing pixel frame and glass region cleanly without shrinking `render_buf`
    /// before `surface.attach` succeeds, keeping `ui.size()` always synchronized with `st`.
    fn resize_surface_buffers(&mut self, new_w: u32, new_h: u32) {
        let w = new_w.clamp(360, MAX_SURFACE_W);
        let h = new_h.clamp(300, MAX_SURFACE_H);
        let Some(st) = self.surface.as_mut() else { return };
        if st.width == w && st.height == h {
            self.ui.resize(st.width, st.height);
            return;
        }
        let Some(px_count) = (w as usize).checked_mul(h as usize) else {
            self.ui.resize(st.width, st.height);
            return;
        };
        let Some(byte_len) = px_count.checked_mul(4) else {
            self.ui.resize(st.width, st.height);
            return;
        };
        let need_bits = byte_len.next_power_of_two().trailing_zeros().max(12) as u8;
        let need_shm_bytes = 1usize << need_bits;
        let old_px = (st.width as usize).saturating_mul(st.height as usize);

        if need_shm_bytes <= st.pixels_mem.shared().len() {
            // Existing SHM frame already fits: attach FIRST before resizing render_buf!
            let Some(ro_pixels) = derive_handle(st.pixels_mem.frame(), Rights::READ, 0) else {
                self.ui.resize(st.width, st.height);
                return;
            };
            if st.surface.attach(ro_pixels, w, h, w).is_err() {
                self.ui.resize(st.width, st.height);
                return;
            }
            if px_count > st.render_buf.len() {
                #[allow(clippy::slow_vector_initialization)]
                let mut next_buf = Vec::new();
                if next_buf.try_reserve_exact(px_count).is_ok() {
                    next_buf.resize(px_count, 0u32);
                    st.render_buf = next_buf;
                } else {
                    // Drop old buffer and retry once under tight budget
                    st.render_buf = Vec::new();
                    let _ = mem::trim();
                    if st.render_buf.try_reserve_exact(px_count).is_err() {
                        if st.render_buf.try_reserve_exact(old_px).is_ok() {
                            st.render_buf.resize(old_px, 0u32);
                        }
                        if let Some(old_ro) = derive_handle(st.pixels_mem.frame(), Rights::READ, 0) {
                            let _ = st.surface.attach(old_ro, st.width, st.height, st.width);
                        }
                        self.ui.resize(st.width, st.height);
                        return;
                    }
                    st.render_buf.resize(px_count, 0u32);
                }
            } else {
                st.render_buf.truncate(px_count);
            }
        } else {
            // Need a larger SHM frame: keep old SHM intact until `attach` succeeds.
            let mut new_mem = match SharedMemory::new(need_bits) {
                Ok(m) => m,
                Err(_) => {
                    // Reclaim render_buf temporarily to fit large resize, restoring on failure.
                    st.render_buf = Vec::new();
                    let _ = mem::trim();
                    match SharedMemory::new(need_bits) {
                        Ok(m) => m,
                        Err(_) => {
                            if st.render_buf.try_reserve_exact(old_px).is_ok() {
                                st.render_buf.resize(old_px, 0u32);
                            }
                            self.ui.resize(st.width, st.height);
                            return;
                        }
                    }
                }
            };
            let Some(ro_pixels) = derive_handle(new_mem.frame(), Rights::READ, 0) else {
                drop(new_mem);
                if st.render_buf.len() < old_px && st.render_buf.try_reserve_exact(old_px).is_ok() {
                    st.render_buf.resize(old_px, 0u32);
                }
                self.ui.resize(st.width, st.height);
                return;
            };
            if st.surface.attach(ro_pixels, w, h, w).is_err() {
                drop(new_mem);
                if st.render_buf.len() < old_px && st.render_buf.try_reserve_exact(old_px).is_ok() {
                    st.render_buf.resize(old_px, 0u32);
                }
                self.ui.resize(st.width, st.height);
                return;
            }
            // Attach succeeded! Swap SHM and size render_buf cleanly.
            core::mem::swap(&mut st.pixels_mem, &mut new_mem);
            drop(new_mem);
            let _ = mem::trim();
            if st.render_buf.len() != px_count {
                st.render_buf = Vec::new();
                let _ = mem::trim();
                if st.render_buf.try_reserve_exact(px_count).is_err() {
                    if st.render_buf.try_reserve_exact(old_px).is_ok() {
                        st.render_buf.resize(old_px, 0u32);
                    }
                    if let Some(old_ro) = derive_handle(st.pixels_mem.frame(), Rights::READ, 0) {
                        let _ = st.surface.attach(old_ro, st.width, st.height, st.width);
                    }
                    self.ui.resize(st.width, st.height);
                    return;
                }
                st.render_buf.resize(px_count, 0u32);
            }
        }

        st.width = w;
        st.height = h;
        let glass = [WireRect { x: 0, y: 0, width: w, height: HEADER_HEIGHT.min(h) }];
        let _ = st.surface.set_glass_regions(Array::new(&glass));
        self.ui.resize(w, h);
        let _ = mem::trim();
    }

    /// Push cursor shape update to compositor only when it changed.
    fn sync_cursor(&mut self) {
        let desired = self.ui.desired_cursor();
        if let Some(st) = self.surface.as_mut()
            && st.last_cursor != desired
            && st.surface.set_cursor(desired).is_ok()
        {
            st.last_cursor = desired;
        }
    }

    /// Query every live IPC backend truthfully, degrading gracefully if any capability is unavailable/revoked.
    fn refresh_snapshot(&mut self) {
        let mut snap = SettingsSnapshot::default();

        // 1. Compositor displays & theme
        if let Ok(rep) = self.compositor.displays() {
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
            snap.system.tpm_verified = true;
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
            snap.system.tpm_verified |= st.tpm_verified;
            self.ui.set_dark_theme(st.dark_theme);
        }

        self.ui.update_snapshot(snap);
    }

    /// Render the current UI frame into the attached pixel `SharedMemory` and commit damage.
    fn render_and_commit(&mut self) {
        let Some(st) = self.surface.as_mut() else { return };
        let px_count = (st.width as usize).saturating_mul(st.height as usize);
        if st.render_buf.len() < px_count {
            return;
        }
        self.ui.resize(st.width, st.height);
        self.ui.render(&mut st.render_buf);

        let canvas = Canvas::new(&mut st.render_buf, st.width, st.height, st.width);
        let full = Rect::new(0, 0, st.width, st.height);
        canvas.copy_to_mmio(&st.pixels_mem.shared(), st.width, full);

        let damage = [WireRect { x: 0, y: 0, width: st.width, height: st.height }];
        if let Err(CallError::Transport(TransportError::PeerGone | TransportError::Revoked)) =
            st.surface.commit(Array::new(&damage), None, 0)
        {
            self.surface = None;
        }
    }

    /// Execute a semantic [`SettingsAction`] with truthful rollback on IPC error or revocation.
    fn execute_action(&mut self, action: SettingsAction) {
        match action {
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
            SettingsAction::Refresh => {
                self.refresh_snapshot();
            }
            SettingsAction::Minimize => {
                if let Some(st) = self.surface.as_mut() {
                    st.tile = Tile::Minimized;
                    let _ = st.surface.request_action(Tile::Minimized, false);
                }
            }
            SettingsAction::TileToggle => {
                if let Some(st) = self.surface.as_mut() {
                    let next = match st.tile {
                        Tile::Left => Tile::Right,
                        Tile::Right => Tile::Floating,
                        _ => Tile::Left,
                    };
                    st.tile = next;
                    self.ui.set_maximized_or_tiled(is_maximized_or_tiled(next));
                    let _ = st.surface.request_action(next, false);
                }
            }
            SettingsAction::ExpandToggle => {
                if let Some(st) = self.surface.as_mut() {
                    let next = if st.tile == Tile::Maximized { Tile::Floating } else { Tile::Maximized };
                    st.tile = next;
                    self.ui.set_maximized_or_tiled(is_maximized_or_tiled(next));
                    let _ = st.surface.request_action(next, false);
                }
            }
            SettingsAction::Close => {
                if let Some(st) = self.surface.as_mut() {
                    let _ = st.surface.request_action(Tile::Floating, true);
                }
                self.surface = None;
                self.should_exit = true;
            }
        }
    }

    /// Drain all pending UI events from the compositor ring, coalescing rapid slider volume IPCs.
    fn drain_surface_events(&mut self) {
        let mut events = Vec::new();
        if let Some(st) = self.surface.as_mut() {
            loop {
                match st.events_consumer.pop() {
                    Ok(Some(raw)) => {
                        if let Some(ev) = UiEvent::decode(&raw) {
                            events.push(ev);
                        }
                    }
                    Ok(None) => {
                        if st.events_consumer.sleep() {
                            break;
                        }
                    }
                    Err(_) => {
                        st.events_consumer.skip();
                    }
                }
            }
        }

        let mut needs_redraw = false;
        let mut pending_volume: Option<(u32, bool)> = None;

        for ev in events {
            if let UiEvent::Configure { width, height, flags } = ev {
                let tile_bits = (flags >> 2) & 0x7;
                let tile = match tile_bits {
                    2 => Tile::Left,
                    3 => Tile::Right,
                    4 => Tile::Maximized,
                    5 => Tile::Minimized,
                    _ => Tile::Floating,
                };
                if let Some(st) = self.surface.as_mut() {
                    st.tile = tile;
                }
                let prev_size = self.ui.size();
                if width > 0 && height > 0 {
                    self.resize_surface_buffers(width, height);
                }
                let (actual_w, actual_h) = self.surface.as_ref().map_or(self.ui.size(), |s| (s.width, s.height));
                if actual_w != prev_size.0 || actual_h != prev_size.1 {
                    needs_redraw = true;
                }
                let synced_ev = UiEvent::Configure { width: actual_w, height: actual_h, flags };
                let outcome = self.ui.handle_event(synced_ev);
                needs_redraw |= outcome.needs_redraw;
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

        self.sync_cursor();

        if needs_redraw {
            self.render_and_commit();
        }
    }

    /// Dispatch a `silica.ui.A11y` request from the compositor.
    fn answer_a11y(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
        let ordinal = match Header::decode(request) {
            Ok(h) if !h.reply => h.ordinal,
            _ => return status_reply(reply, reply_caps, 0, a11y::VERSION, Status::MalformedRequest),
        };
        match ordinal {
            1 => {
                let req = match a11y::SnapshotRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return status_reply(reply, reply_caps, 1, a11y::VERSION, refusal(e)),
                };
                let (page, total, generation) = self.ui.a11y_tree().snapshot_page(req.start_index, 3200);
                let wire_nodes: Vec<a11y::Node<'_>> = page.iter().map(|n| n.to_wire()).collect();
                let rep = a11y::SnapshotReply { nodes: Array::new(&wire_nodes), total, generation };
                match rep.encode_message(reply, reply_caps) {
                    Ok(n) => n,
                    Err(_) => status_reply(reply, reply_caps, 1, a11y::VERSION, Status::ReplyTooLarge),
                }
            }
            2 => {
                let req = match a11y::PerformRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return status_reply(reply, reply_caps, 2, a11y::VERSION, refusal(e)),
                };
                let mut pending_action: Option<SettingsAction> = None;
                let mut needs_redraw = false;
                let res: Result<a11y::PerformReply, A11yError> = match self.ui.perform_a11y(req.node_id, req.action) {
                    Ok(outcome) => {
                        needs_redraw = outcome.needs_redraw;
                        pending_action = outcome.action;
                        Ok(a11y::PerformReply {})
                    }
                    Err(e) => Err(e),
                };
                let n = match res {
                    Ok(rep) => rep.encode_message(reply, reply_caps),
                    Err(err) => encode_error_reply(reply, reply_caps, 2, a11y::VERSION, &err),
                };
                if let Some(act) = pending_action {
                    self.execute_action(act);
                    needs_redraw = true;
                }
                if needs_redraw && !self.should_exit {
                    self.render_and_commit();
                }
                n.unwrap_or_else(|_| status_reply(reply, reply_caps, 2, a11y::VERSION, Status::ReplyTooLarge))
            }
            _ => status_reply(reply, reply_caps, ordinal, a11y::VERSION, Status::UnknownMethod),
        }
    }

    /// Handle signals on `slots::EVENTS`.
    fn handle_signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.surface = None;
            silica_rt::exit(0);
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 && self.connect_surface() {
            self.refresh_snapshot();
            self.render_and_commit();
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.drain_surface_events();
        }
    }
}

/// Allocate matching `SharedMemory` frame and CPU render buffer for a `w * h` BGRA8888 surface.
fn alloc_pixel_buffers(w: u32, h: u32) -> Option<(SharedMemory, Vec<u32>)> {
    let px_count = (w as usize).checked_mul(h as usize)?;
    let byte_len = px_count.checked_mul(4)?;
    let pix_bits = byte_len.next_power_of_two().trailing_zeros().max(12) as u8;
    let pixels_mem = SharedMemory::new(pix_bits).ok()?;
    let mut render_buf = Vec::new();
    render_buf.try_reserve_exact(px_count).ok()?;
    render_buf.resize(px_count, 0u32);
    Some((pixels_mem, render_buf))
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
    let initial_tab = silica_rt::option("tab").and_then(SettingsTab::from_name).or_else(|| match info.args[1] {
        1 => Some(SettingsTab::Audio),
        2 => Some(SettingsTab::Input),
        3 => Some(SettingsTab::Network),
        4 => Some(SettingsTab::System),
        _ => None,
    });
    let Ok(a11y_ep) = OwnedObject::new(ObjectType::Endpoint, 0) else {
        println!("ERROR: settings: failed to allocate A11y endpoint");
        return 1;
    };
    let a11y_cap = a11y_ep.cap();
    let mut rt = SettingsRuntime::new(a11y_ep, initial_dark, initial_tab);

    rt.refresh_snapshot();
    if rt.connect_surface() {
        rt.render_and_commit();
    }

    let mut listener = Listener::new(a11y_cap);
    loop {
        if rt.should_exit {
            return 0;
        }
        match listener.recv_listening(slots::EVENTS, Wait::Forever) {
            Ok(msg) => {
                if let Some(bits) = msg.signals() {
                    rt.handle_signals(bits);
                } else {
                    listener.answer(&msg, |req, caps, reply, reply_caps| rt.answer_a11y(req, caps, reply, reply_caps));
                }
            }
            Err(_) => {
                println!("ERROR: settings: A11y listener endpoint lost");
                return 1;
            }
        }
    }
}
