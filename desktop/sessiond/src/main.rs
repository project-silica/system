//! Capability-scoped desktop session, authentication, preferences, notifications,
//! powerbox file picker, and application supervisor (`sessiond`).
//!
//! Responsibilities:
//! - Serves `silica.session.Manager` v3 (`observe`, `control`, `launch`).
//! - Serves `silica.ui.Notifications` v1 (`notify`, `shell`) with kernel-attested
//!   sender identity from capability badges (apps cannot spoof sender names).
//! - Serves `silica.session.Picker` v1 (`open`, `save`) presenting a trusted
//!   powerbox overlay over `/home/<user>` and returning only the chosen file cap.
//! - Seals local credentials with TPM 2.0 dictionary-attack lockout (`CRD3`) when
//!   a TPM is present, or a memory-hard KDF (`CRD2`) otherwise.
//! - Watches `silica.pkg.Store` (`pkgstore::watch`, M7a-05) for live bundle
//!   installs/removals with zero polling, and signals `watch_preferences` listeners.
//! - Persists typed `Preferences` atomically to `/home/<user>/.silica/preferences`
//!   and `slots::KEEP`, propagating theme, accent, layout, and reduce-transparency
//!   directly to the compositor.
//! - Spawns all desktop applications from `pkgstore` in canonical `SLOT_*` grant
//!   order with dedicated revocable CSpace gates for O(1) `revoke_grant`.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod picker;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use sessiond::power::PowerLedger;
use sessiond::pressure::PressureLedger;
use sessiond::{
    CREDENTIAL_SALT_LEN, CredentialRecord, HOME_SUBDIRS, LaunchMemoryPlan, MAX_CREDENTIAL_RECORD_BYTES, MAX_PASSPHRASE_BYTES,
    MAX_PREFERENCES_BYTES, MAX_WORKSPACE_STATE_BYTES, PreferencesState, SessionCore, TpmCheck, WindowGeomRecord, ct_eq_32, decode_state,
    derive_tpm_auth, hash_tpm_verify_token, is_valid_username, keeps_crashing, launch_memory_plan, parse_launch_spec, settings_tab_arg,
    valid_mime_type, wipe_bytes,
};
use silica_formats::blake2s::Blake2s;
use silica_formats::elf::Elf;
use silica_idl_rt::{Array, Caller, CapList, Header, MAX_MESSAGE, Status, encode_error_reply, refusal, status_reply};
use silica_pkg::DIGEST as PKG_DIGEST;
use silica_pkg::app::{
    AppCap, AppManifest, MANIFEST_FILE, MAX_MANIFEST_BYTES, MIN_MEMORY_BITS, SLOT_ACTIVATION, SLOT_AUDIO, SLOT_AUDIO_CAPTURE, SLOT_BUNDLE,
    SLOT_CAMERA, SLOT_CERTS, SLOT_COMPOSITOR, SLOT_DEVICES, SLOT_DNS, SLOT_DOWNLOADS, SLOT_FIRST_DIR, SLOT_FONTS, SLOT_GPU, SLOT_HOME,
    SLOT_LOADER, SLOT_NOTIFY, SLOT_PICKER, SLOT_POWER, SLOT_PRESSURE, SLOT_SESSION, SLOT_SLOTS, SLOT_SYSTEM, SLOT_TCP, SLOT_VOLUMES,
};
use silica_proc::{Child, FAULT_BADGE, Grant, Parent, Prepared, Program, Restarts, spawn};
use silica_protocols::app::activation as app_act;
use silica_protocols::audio::mixer as audio_mixer;
use silica_protocols::camera::device as camera_dev;
use silica_protocols::device::manager as dev_mgr;
use silica_protocols::entropy::source as entropy_src;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file;
use silica_protocols::fs::volumes::{self, Format as VolFormat, State as VolState};
use silica_protocols::gpu::device as gpu_dev;
use silica_protocols::net::tcp;
use silica_protocols::pkg::loader as pkg_loader;
use silica_protocols::pkg::store as pkg_store;
use silica_protocols::power::manager as power_proto;
use silica_protocols::scope;
use silica_protocols::session::manager::{
    self as session_mgr, AppEntry, AppInfo, AppsReply, AppsRequest, CredentialStatusReply, Error, ForceQuitReply, GetPreferencesReply,
    GetPreferencesRequest, GrantRecord, LaunchReply, LaunchWithArgsReply, ListGrantsReply, ListGrantsRequest, ListWindowGeometryReply,
    ListWindowGeometryRequest, LockReply, LoginReply, OpenHomeReply, OpenNotificationsReply, OpenReply, PowerAction, PowerReply,
    Preferences as WirePreferences, RevokeGrantReply, SessionStatus, SetCredentialsReply, SetPreferencesReply, SetThemeReply,
    SetWindowGeometryReply, State, StatusReply, StatusRequest, WatchPreferencesReply, WindowGeometry as WireWindowGeometry,
};
use silica_protocols::session::picker as picker_proto;
use silica_protocols::system::manager as sys_mgr;
use silica_protocols::system::pressure as pressure_proto;
use silica_protocols::tpm::device as tpm_dev;
use silica_protocols::ui::compositor::{self, Theme as WireTheme};
use silica_protocols::ui::notifications::{
    self as notif_proto, ListReply as NotifListReply, ListRequest as NotifListRequest, NotificationItem,
};
use silica_rt::ipc::{Channel, Handle, Listener, Parked, free_slot, release_slot};
use silica_rt::mem::{self, OwnedObject};
use silica_rt::mmio::Mmio;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};

silica_rt::main!(main);

/// Grants from `init`: 0 our `silica.session.Manager` endpoint, 1..=12 `needs` in order.
const ENDPOINT: Cap = Cap(slots::FIRST_GRANT);
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT + 1);
const MIXER: Cap = Cap(slots::FIRST_GRANT + 2);
const NET_TCP: Cap = Cap(slots::FIRST_GRANT + 3);
const DEVICES: Cap = Cap(slots::FIRST_GRANT + 4);
const SYSTEM: Cap = Cap(slots::FIRST_GRANT + 5);
const VOLUMES: Cap = Cap(slots::FIRST_GRANT + 6);
const SLOTS: Cap = Cap(slots::FIRST_GRANT + 7);
const PKG_STORE: Cap = Cap(slots::FIRST_GRANT + 8);
const FS_ROOT: Cap = Cap(slots::FIRST_GRANT + 9);
const ENTROPY: Cap = Cap(slots::FIRST_GRANT + 10);
const MIXER_PLAY: Cap = Cap(slots::FIRST_GRANT + 11);
const NET_TCP_CONNECT: Cap = Cap(slots::FIRST_GRANT + 12);

/// Directory and file scope bitmasks for `silica.fs.Directory` and `silica.fs.File`.
const DIR_RO_RIGHTS: u32 = 1 << 0;
const DIR_RW_RIGHTS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
const FILE_RO_RIGHTS: u32 = 1 << 0;
const FILE_READ_CHUNK: usize = 3584;

/// Notification bits on `slots::EVENTS` (needs 0..=12 from `init`, plus local wakeups).
const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
const SIG_DEVMGR_RESTART: u64 = 1 << 3;
const SIG_PKGSTORE_RESTART: u64 = 1 << 7;
const SIG_FSD_RESTART: u64 = 1 << 8;
const SIG_TPM_CHANGED: u64 = 1 << 18;
const SIG_FS_CHANGED: u64 = 1 << 19;
const SIG_PKGSTORE_CHANGED: u64 = 1 << 20;
const SIG_LOW_MEM: u64 = 1 << 21;
const SIG_WAKELOCK_GONE: u64 = 1 << 22;

/// Keep-page layout (`slots::KEEP`, 4096 bytes):
/// - `0..528`: workspace state (`SES1`)
/// - `528..1560`: cached credential record (`KCR1`)
/// - `1600..3200`: cached typed preferences (`PRF1`)
const KEEP_MAGIC: [u8; 4] = *b"SES1";
const KEEP_CRED_OFFSET: usize = 528;
const KEEP_CRED_MAGIC: [u8; 4] = *b"KCR1";
const KEEP_PREFS_OFFSET: usize = 1600;
const KEEP_PREFS_MAGIC: [u8; 4] = *b"PRF1";

const CRED_DIR: &str = "system";
const CRED_FILE: &str = "session.cred";
const CRED_TMP_FILE: &str = ".session.cred.tmp";
const PREFS_DIR: &str = ".silica";
const PREFS_FILE: &str = "preferences";
const PREFS_TMP_FILE: &str = ".preferences.tmp";

/// Badge partitioning on `ENDPOINT`:
/// - `badge & FAULT_BADGE != 0`: kernel fault reports for spawned children
/// - `badge & CLIENTS != 0`: `silica.session.Manager` RPCs from `init`-badged callers or apps
/// - `badge & BADGE_LOADER != 0`: `silica.pkg.Loader` RPCs (low 29 bits = `child_id`)
/// - `badge & BADGE_NOTIFY != 0`: `silica.ui.Notifications` RPCs (low 29 bits = `child_id`)
/// - `badge & BADGE_PICKER != 0`: `silica.session.Picker` RPCs (low 29 bits = `child_id`)
/// - otherwise (`1..BADGE_LOADER`): child app exit reports
const BADGE_LOADER: u64 = 1 << 29;
const BADGE_NOTIFY: u64 = 1 << 30;
const BADGE_PICKER: u64 = 1 << 31;
const BADGE_PRESSURE: u64 = BADGE_NOTIFY | BADGE_PICKER;
const BADGE_POWER: u64 = BADGE_LOADER | BADGE_NOTIFY;
const CLIENTS: u64 = 1 << 32;
const CHILD_ID_MASK: u64 = (1 << 29) - 1;

/// IPC call timeout for peer services so a hung peer never stalls `sessiond`.
const SERVICE_CALL_LIMIT: u64 = 1_500_000_000;

const _: () = {
    assert!(session_mgr::scope::OBSERVE == scope::SESSION_OBSERVE);
    assert!(session_mgr::scope::CONTROL == scope::SESSION_CONTROL);
    assert!(session_mgr::scope::LAUNCH == scope::SESSION_LAUNCH);
    assert!(notif_proto::scope::NOTIFY == scope::NOTIFICATIONS_NOTIFY);
    assert!(notif_proto::scope::SHELL == scope::NOTIFICATIONS_SHELL);
    assert!(picker_proto::scope::OPEN == scope::PICKER_OPEN);
    assert!(picker_proto::scope::SAVE == scope::PICKER_SAVE);
    assert!(picker_proto::scope::SCREENCAST == scope::PICKER_SCREENCAST);
};

const fn call_rights() -> Rights {
    Rights(Rights::WRITE.0 | Rights::GRANT.0)
}

fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

struct LiveGrant {
    grant_id: u64,
    gates: Vec<Handle>,
}

/// What kind of `silica.session.Picker` RPC is parked awaiting user interaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingPickerKind {
    OpenFile,
    SaveFile,
    OpenFiles,
    OpenDirectory,
    OpenFilesSession,
    RequestScreencast,
    OpenFileV2,
    SaveFileV2,
}

/// A queued per-caller Picker request awaiting the active modal dialog to finish
/// (bounded to 8 globally, max 1 queued per caller).
struct QueuedPicker {
    parked: Parked,
    caller_badge: u64,
    caller_child_id: u64,
    kind: PendingPickerKind,
    mode: picker::PickerMode,
    write: bool,
}

/// Parked asynchronous Picker call driven by `SIG_PICKER_EVENTS` in `sessiond`'s main loop.
struct PendingPicker {
    parked: Parked,
    caller_badge: u64,
    caller_child_id: u64,
    kind: PendingPickerKind,
    modal: picker::ActivePicker,
}

/// Queued files from an unlimited `Picker::open_files_session @5`, drained via `next_picked_file @6`.
struct PickedSession {
    id: u32,
    caller_child_id: u64,
    files: VecDeque<(Handle, String)>,
}

impl LiveGrant {
    fn revoke_now(self) {
        for gate in &self.gates {
            let _ = gate.revoke();
        }
    }
}

struct RunningApp {
    app_id: String,
    bundle_id: [u8; PKG_DIGEST],
    child_id: u64,
    child: Child,
    events: OwnedObject,
    /// Optional `silica.app.Activation` endpoint (kept alive so `sessiond` can activate running single-instance apps).
    activation: Option<OwnedObject>,
    grants: Vec<LiveGrant>,
}

impl RunningApp {
    fn revoke_all_grants(&mut self) {
        for g in self.grants.drain(..) {
            g.revoke_now();
        }
    }
}

struct SessionService {
    parent: Parent,
    core: SessionCore,
    compositor: compositor::Client<Channel, Handle>,
    mixer: audio_mixer::Client<Channel, Handle>,
    net: tcp::Client<Channel, Handle>,
    devices: dev_mgr::Client<Channel, Handle>,
    system: sys_mgr::Client<Channel, Handle>,
    volumes: volumes::Client<Channel, Handle>,
    pkgstore: pkg_store::Client<Channel, Handle>,
    fs_root: dir::Client<Channel, Handle>,
    entropy: entropy_src::Client<Channel, Handle>,
    keep: Option<Mmio>,
    salt_counter: u64,
    running: Vec<RunningApp>,
    app_restarts: Vec<(String, Restarts)>,
    next_child_id: u64,
    /// Watchers registered via `SessionManager::watch_preferences` (signaled on prefs/state/apps/grants change).
    pref_watchers: Vec<(u64, Handle)>,
    /// Watchers registered via `Notifications::watch` (signaled on post/dismiss/respond/dnd).
    notif_watchers: Vec<(u64, Handle)>,
    /// Revocable gates for read-only `/home/<user>` handles handed out via `open_home` (revoked on lock).
    home_gates: Vec<(Handle, Handle)>,
    /// Signed bundles indexed by package name (for resolving `manifest.libs` and `silica-runtime`).
    library_bundles: BTreeMap<String, [u8; PKG_DIGEST]>,
    /// Authorized library bundle digests per running `child_id` for `silica.pkg.Loader`.
    loader_grants: BTreeMap<u64, Vec<[u8; PKG_DIGEST]>>,
    /// Immutable shared physical `Frame` cache for verified `.so` images (`(bundle_id, soname)` -> `(Memory, exact_len)`).
    loader_frames: BTreeMap<([u8; PKG_DIGEST], String), (mem::Memory, u64)>,
    /// Pre-loaded shared RX `.text`/`.rodata` `Prepared` images keyed by bundle digest
    /// (`(Prepared, optional PT_INTERP soname, raw ELF byte length)`). Unused entries are
    /// evicted on `SIG_LOW_MEM` pressure from `mem::watch_low`.
    prepared_apps: BTreeMap<[u8; PKG_DIGEST], (Prepared, Option<String>, usize)>,
    /// Low-memory notification handle kept alive for `mem::watch_low`.
    low_mem_note: Option<Handle>,
    /// Root notification used to derive per-grant `netd.delegate` revocation tokens.
    net_revoke_root: Option<OwnedObject>,
    /// Active non-blocking Picker modal parked on a kernel reply token (at most one at a time).
    pending_picker: Option<PendingPicker>,
    /// Concurrent per-caller Picker requests queued behind `pending_picker` (max 8 globally, 1/caller).
    queued_pickers: VecDeque<QueuedPicker>,
    /// Monotonic counter for opt-in app-scoped crash minidumps (`crashes/<app>-<seq>.minidump`).
    crash_seq: u32,
    /// Active unlimited multi-file picker sessions awaiting `next_picked_file @6` draining.
    picked_sessions: Vec<PickedSession>,
    next_picked_session_id: u32,
    /// Dynamic grants owned by non-child callers (e.g. test harnesses), revocable via `revoke_grant`.
    standalone_grants: Vec<(LiveGrant, OwnedObject)>,
    /// Backing notification objects kept alive for per-app runtime grants (e.g. screencast watch).
    runtime_grant_objects: Vec<(u64, OwnedObject)>,
    /// Current caller badge (used during Notifications / Picker / Pressure dispatch).
    active_badge: u64,
    listed_grants: Vec<GrantRecord<'static>>,
    /// Total Untyped memory observed at sessiond startup (for pressure headroom ratio).
    initial_mem_bytes: u64,
    /// Active memory-pressure subscribers and revocable Untyped leases.
    pressure: PressureLedger<Handle, mem::UntypedLease>,
    /// Active power/battery/thermal watchers and CapNotice-bound wake-locks.
    power: PowerLedger<Handle, (Handle, Handle)>,
    /// Per-app notification interaction event ring watchers (`watch_events @7`).
    notif_event_watchers: Vec<(String, mem::Lent, Handle, usize)>,
}

impl SessionService {
    fn new(parent: Parent) -> Self {
        let keep = mem::peer(slots::KEEP, slots::KEEP_BITS, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
        let mut core = SessionCore::new();
        if let Some(ref k) = keep {
            load_workspace_state(k, &mut core);
            load_kept_credential(k, &mut core);
            load_kept_preferences(k, &mut core);
        }
        Self {
            parent,
            core,
            compositor: compositor::Client::from(Channel::within(COMPOSITOR, SERVICE_CALL_LIMIT)),
            mixer: audio_mixer::Client::from(Channel::within(MIXER, SERVICE_CALL_LIMIT)),
            net: tcp::Client::from(Channel::within(NET_TCP, SERVICE_CALL_LIMIT)),
            devices: dev_mgr::Client::from(Channel::within(DEVICES, SERVICE_CALL_LIMIT)),
            system: sys_mgr::Client::from(Channel::within(SYSTEM, SERVICE_CALL_LIMIT)),
            volumes: volumes::Client::from(Channel::within(VOLUMES, SERVICE_CALL_LIMIT)),
            pkgstore: pkg_store::Client::from(Channel::within(PKG_STORE, SERVICE_CALL_LIMIT)),
            fs_root: dir::Client::from(Channel::within(FS_ROOT, SERVICE_CALL_LIMIT)),
            entropy: entropy_src::Client::from(Channel::within(ENTROPY, SERVICE_CALL_LIMIT)),
            keep,
            salt_counter: 1,
            running: Vec::new(),
            app_restarts: Vec::new(),
            next_child_id: 1,
            pref_watchers: Vec::new(),
            notif_watchers: Vec::new(),
            home_gates: Vec::new(),
            library_bundles: BTreeMap::new(),
            loader_grants: BTreeMap::new(),
            loader_frames: BTreeMap::new(),
            prepared_apps: BTreeMap::new(),
            low_mem_note: None,
            net_revoke_root: OwnedObject::new(ObjectType::Notification, 0).ok(),
            pending_picker: None,
            queued_pickers: VecDeque::new(),
            crash_seq: 0,
            picked_sessions: Vec::new(),
            next_picked_session_id: 1,
            standalone_grants: Vec::new(),
            runtime_grant_objects: Vec::new(),
            active_badge: 0,
            listed_grants: Vec::new(),
            initial_mem_bytes: mem::available().max(1),
            pressure: PressureLedger::new(),
            power: PowerLedger::new(),
            notif_event_watchers: Vec::new(),
        }
    }

    fn emit_notif_event(&mut self, app_id: &str, id: u64, kind: u32, action_index: u32) {
        let mut rec = [0u8; 16];
        rec[0..8].copy_from_slice(&id.to_le_bytes());
        rec[8..12].copy_from_slice(&kind.to_le_bytes());
        rec[12..16].copy_from_slice(&action_index.to_le_bytes());
        self.notif_event_watchers.retain_mut(|(owner, lent, note, cursor)| {
            if owner != app_id {
                return true;
            }
            let cap = lent.region().len();
            if cap >= 16 {
                let off = (*cursor * 16) % cap;
                lent.region().write_bytes(off, &rec);
                *cursor = cursor.wrapping_add(1);
            }
            sys::signal(note.cap()).is_ok()
        });
    }

    fn answer_power_rpc(
        &mut self,
        badge: u64,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.active_badge = badge;
        power_proto::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
    }

    fn open_user_downloads(&mut self) -> Option<Handle> {
        let home_h = self.open_user_home(true)?;
        let mut home = dir::Client::<Channel, Handle>::from(Channel::owned_within(home_h, SERVICE_CALL_LIMIT));
        match home.open_dir("Downloads", DIR_RW_RIGHTS) {
            Ok(r) => Some(r.dir),
            Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => home.create_dir("Downloads").ok().map(|r| r.dir),
            Err(_) => None,
        }
    }

    fn open_user_fonts(&mut self) -> Option<Handle> {
        let home_h = self.open_user_home(false)?;
        let mut home = dir::Client::<Channel, Handle>::from(Channel::owned_within(home_h, SERVICE_CALL_LIMIT));
        home.open_dir("Fonts", DIR_RO_RIGHTS).ok().map(|r| r.dir)
    }

    /// Persist a bounded Silica crash minidump (`SLMD` v1, <= 4 KiB) to the
    /// user's `crashes/` directory (opt-in app-scoped telemetry, never ambient).
    fn persist_minidump(&mut self, app_id: &str, dump: &[u8]) {
        if dump.len() > 4096 {
            return;
        }
        let Some(home_h) = self.open_user_home(true) else {
            return;
        };
        let mut home = dir::Client::<Channel, Handle>::from(Channel::owned_within(home_h, SERVICE_CALL_LIMIT));
        let crashes_h = match home.open_dir("crashes", DIR_RW_RIGHTS) {
            Ok(r) => r.dir,
            Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => match home.create_dir("crashes") {
                Ok(r) => r.dir,
                Err(_) => return,
            },
            Err(_) => return,
        };
        let mut dir_c = dir::Client::<Channel, Handle>::from(Channel::owned_within(crashes_h, SERVICE_CALL_LIMIT));
        self.crash_seq = self.crash_seq.wrapping_add(1) % 16;
        let safe_id: String = app_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(32).collect();
        let fname = format!("{}-{}.minidump", if safe_id.is_empty() { "app" } else { &safe_id }, self.crash_seq);
        if let Ok(created) = dir_c.create_file(&fname) {
            let mut file = file::Client::<Channel, Handle>::from(Channel::owned_within(created.file, SERVICE_CALL_LIMIT));
            let _ = file.write(0, dump);
            let _ = file.sync();
        }
    }

    /// Push live Capability Shield privacy indicators (Camera / Microphone / Screen Share)
    /// to the compositor's tamper-proof HUD overlay.
    fn sync_privacy_indicators(&mut self) {
        let mut cam = false;
        let mut mic = false;
        let mut screen = false;
        for g in self.core.active_grants() {
            if g.scope_label == "Camera" {
                cam = true;
            } else if g.scope_label == "Microphone" {
                mic = true;
            } else if g.scope_label.starts_with("Screen sharing:") {
                screen = true;
            }
        }
        let _ = self.compositor.set_privacy_indicators(cam, mic, screen);
    }

    fn poll_pressure(&mut self) {
        loop {
            let free = mem::available();
            let total = self.initial_mem_bytes.max(free);
            let lvl = self.pressure.poll(free, total, |h| sys::signal(h.cap()).is_ok());
            if lvl != pressure_proto::Level::Critical || self.pressure.pop_oldest_lease().is_none() {
                break;
            }
            let _ = mem::trim();
        }
    }

    fn answer_pressure_rpc(
        &mut self,
        badge: u64,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.active_badge = badge;
        pressure_proto::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
    }

    fn evict_unused_prepared(&mut self) {
        let active: Vec<[u8; PKG_DIGEST]> = self.running.iter().map(|r| r.bundle_id).collect();
        self.prepared_apps.retain(|k, _| active.contains(k));
        let _ = mem::trim();
    }

    fn arm_low_mem_watch(&mut self) {
        if let Some(note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_LOW_MEM) {
            let mark = (mem::available() / 6).max(16 << 20);
            mem::watch_low(mark, note.cap());
            self.low_mem_note = Some(note);
        }
    }

    fn notify_pref_watchers(&mut self) {
        self.pref_watchers.retain(|(_, h)| sys::signal(h.cap()).is_ok());
    }

    fn notify_notif_watchers(&mut self) {
        self.notif_watchers.retain(|(_, h)| sys::signal(h.cap()).is_ok());
    }

    fn revoke_home_gates(&mut self) {
        for (gate, _backing) in self.home_gates.drain(..) {
            let _ = gate.revoke();
        }
    }

    /// Push all compositor-visible preferences (theme, accent, keyboard layout, reduce transparency).
    fn sync_prefs_to_compositor(&mut self) {
        let prefs = self.core.prefs().clone();
        let wire_theme = if prefs.dark_theme { WireTheme::DarkPrism } else { WireTheme::DaylightQuartz };
        let _ = self.compositor.set_theme(wire_theme);
        let _ = self.compositor.set_accent(u32::from(prefs.accent));
        let _ = self.compositor.set_scale(prefs.scale_pct);
        let _ = self.compositor.set_keyboard_layout(prefs.keyboard_layout.as_str());
        let _ = self.compositor.set_reduce_transparency(prefs.reduce_transparency);
    }

    fn discover_pkg_apps(&mut self) {
        if !matches!(sys::inspect_slot(slots::SPACE, PKG_STORE.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return;
        }
        let mut bundles: Vec<([u8; PKG_DIGEST], String)> = Vec::new();
        let mut from = 0u32;
        for _ in 0..32 {
            let Ok(rep) = self.pkgstore.list(from) else { break };
            for b in rep.bundles.iter() {
                if let Ok(id) = <[u8; PKG_DIGEST]>::try_from(b.id) {
                    bundles.push((id, String::from(b.name)));
                }
            }
            if rep.next == 0 || rep.next <= from {
                break;
            }
            from = rep.next;
        }

        let mut discovered: Vec<([u8; PKG_DIGEST], AppManifest, bool)> = Vec::new();
        self.library_bundles.clear();
        for (bundle_id, bundle_name) in bundles {
            self.library_bundles.insert(bundle_name.clone(), bundle_id);
            let system = self.pkgstore.trust(&bundle_id).is_ok_and(|r| r.system);
            let Ok(opened) = self.pkgstore.open(&bundle_id) else { continue };
            let mut root = dir::Client::<Channel, Handle>::from(Channel::owned_within(opened.root, SERVICE_CALL_LIMIT));
            let Ok(file_rep) = root.open_file(MANIFEST_FILE, FILE_RO_RIGHTS) else {
                continue;
            };
            let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(file_rep.file, SERVICE_CALL_LIMIT));
            let Some(raw) = read_file_bounded(&mut f, MAX_MANIFEST_BYTES) else {
                println!("sessiond: skipping bundle '{}': {} unreadable or > {} bytes", bundle_name, MANIFEST_FILE, MAX_MANIFEST_BYTES);
                continue;
            };
            match AppManifest::parse_bytes_with_policy(&raw, system) {
                Ok(manifest) => discovered.push((bundle_id, manifest, system)),
                Err(e) => println!("sessiond: skipping bundle '{}': invalid {}: {}", bundle_name, MANIFEST_FILE, e),
            }
        }
        self.core.sync_apps(discovered);
        self.notify_pref_watchers();
    }

    /// Register `pkgstore.watch` so bundle installs/removals immediately refresh the app catalog (M7a-05).
    fn watch_pkgstore(&mut self) {
        if !matches!(sys::inspect_slot(slots::SPACE, PKG_STORE.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return;
        }
        if let Some(note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_PKGSTORE_CHANGED) {
            let _ = self.pkgstore.watch(note);
        }
    }

    fn watch_fs(&mut self) {
        if !matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return;
        }
        if let Some(note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_FS_CHANGED) {
            let _ = self.fs_root.watch(note);
        }
    }

    fn watch_tpm(&mut self) {
        if let Some(note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_TPM_CHANGED) {
            let _ = self.devices.watch(dev_mgr::Class::Tpm, note);
        }
    }

    fn try_load_credential(&mut self) -> bool {
        if !matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return false;
        }
        let Ok(sys_rep) = self.fs_root.open_dir(CRED_DIR, DIR_RO_RIGHTS) else { return false };
        let mut sys_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(sys_rep.dir, SERVICE_CALL_LIMIT));
        let Ok(file_rep) = sys_dir.open_file(CRED_FILE, FILE_RO_RIGHTS) else { return false };
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(file_rep.file, SERVICE_CALL_LIMIT));
        let Some(raw) = read_file_bounded(&mut f, MAX_CREDENTIAL_RECORD_BYTES) else { return false };
        if self.core.load_credential(&raw) {
            self.save_kept_credential(&raw);
            return true;
        }
        false
    }

    fn save_credential(&mut self, bytes: &[u8]) {
        self.save_kept_credential(bytes);
        if !matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return;
        }
        let sys_handle = match self.fs_root.open_dir(CRED_DIR, DIR_RW_RIGHTS) {
            Ok(r) => r.dir,
            Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => match self.fs_root.create_dir(CRED_DIR) {
                Ok(r) => r.dir,
                Err(_) => return,
            },
            Err(_) => return,
        };
        let mut sys_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(sys_handle, SERVICE_CALL_LIMIT));
        let _ = sys_dir.unlink(CRED_TMP_FILE);
        let Ok(created) = sys_dir.create_file(CRED_TMP_FILE) else { return };
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(created.file, SERVICE_CALL_LIMIT));
        if f.write(0, bytes).is_err() || f.sync().is_err() {
            let _ = sys_dir.unlink(CRED_TMP_FILE);
            return;
        }
        drop(f);
        let _ = sys_dir.rename(CRED_TMP_FILE, CRED_FILE);
        let _ = sys_dir.sync();
    }

    fn save_kept_credential(&self, bytes: &[u8]) {
        let Some(ref k) = self.keep else { return };
        let len = bytes.len().min(MAX_CREDENTIAL_RECORD_BYTES);
        k.write_bytes(KEEP_CRED_OFFSET, &KEEP_CRED_MAGIC);
        k.write_bytes(KEEP_CRED_OFFSET + 4, &(len as u16).to_le_bytes());
        k.write_bytes(KEEP_CRED_OFFSET + 6, &bytes[..len]);
    }

    /// Persist typed preferences to `slots::KEEP` and atomically to `/home/<user>/.silica/preferences`.
    fn save_preferences(&mut self) {
        let encoded = self.core.prefs().encode();
        let bytes = encoded.as_bytes();
        if let Some(ref k) = self.keep {
            let len = bytes.len().min(MAX_PREFERENCES_BYTES);
            k.write_bytes(KEEP_PREFS_OFFSET, &KEEP_PREFS_MAGIC);
            k.write_bytes(KEEP_PREFS_OFFSET + 4, &(len as u16).to_le_bytes());
            k.write_bytes(KEEP_PREFS_OFFSET + 6, &bytes[..len]);
        }
        self.save_workspace_state();

        let Some(home_h) = self.open_user_home(true) else { return };
        let mut home = dir::Client::<Channel, Handle>::from(Channel::owned_within(home_h, SERVICE_CALL_LIMIT));
        let cfg_h = match home.open_dir(PREFS_DIR, DIR_RW_RIGHTS) {
            Ok(r) => r.dir,
            Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => match home.create_dir(PREFS_DIR) {
                Ok(r) => r.dir,
                Err(_) => return,
            },
            Err(_) => return,
        };
        let mut cfg = dir::Client::<Channel, Handle>::from(Channel::owned_within(cfg_h, SERVICE_CALL_LIMIT));
        let _ = cfg.unlink(PREFS_TMP_FILE);
        let Ok(created) = cfg.create_file(PREFS_TMP_FILE) else { return };
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(created.file, SERVICE_CALL_LIMIT));
        if f.write(0, bytes).is_err() || f.sync().is_err() {
            let _ = cfg.unlink(PREFS_TMP_FILE);
            return;
        }
        drop(f);
        let _ = cfg.rename(PREFS_TMP_FILE, PREFS_FILE);
        let _ = cfg.sync();
    }

    fn try_load_preferences_from_home(&mut self) {
        let Some(home_h) = self.open_user_home(false) else { return };
        let mut home = dir::Client::<Channel, Handle>::from(Channel::owned_within(home_h, SERVICE_CALL_LIMIT));
        let Ok(cfg_rep) = home.open_dir(PREFS_DIR, DIR_RO_RIGHTS) else { return };
        let mut cfg = dir::Client::<Channel, Handle>::from(Channel::owned_within(cfg_rep.dir, SERVICE_CALL_LIMIT));
        let Ok(file_rep) = cfg.open_file(PREFS_FILE, FILE_RO_RIGHTS) else { return };
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(file_rep.file, SERVICE_CALL_LIMIT));
        if let Some(raw) = read_file_bounded(&mut f, MAX_PREFERENCES_BYTES)
            && let Ok(text) = core::str::from_utf8(&raw)
        {
            self.core.set_prefs(PreferencesState::decode(text));
        }
    }

    fn generate_salt(&mut self) -> [u8; CREDENTIAL_SALT_LEN] {
        let mut salt = [0u8; CREDENTIAL_SALT_LEN];
        if matches!(sys::inspect_slot(slots::SPACE, ENTROPY.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint)
            && let Ok(rep) = self.entropy.fill(CREDENTIAL_SALT_LEN as u32)
            && rep.data.len() == CREDENTIAL_SALT_LEN
        {
            salt.copy_from_slice(rep.data);
            return salt;
        }
        let now = silica_rt::clock().now();
        let wall = silica_rt::time::now().map_or(0, |w| w.ns);
        let ctr = self.salt_counter;
        self.salt_counter = self.salt_counter.wrapping_add(1);
        let mut hasher = Blake2s::keyed(b"silica.sessiond.salt.fallback");
        hasher.update(&now.to_le_bytes());
        hasher.update(&wall.to_le_bytes());
        hasher.update(&ctr.to_le_bytes());
        let mut digest = hasher.finish();
        salt.copy_from_slice(&digest[..CREDENTIAL_SALT_LEN]);
        wipe_bytes(&mut digest);
        salt
    }

    fn open_tpm(&mut self) -> Option<tpm_dev::Client<Channel, Handle>> {
        let dev_id = self.devices.list(dev_mgr::Class::Tpm, 0).ok()?.devices.iter().next()?.id;
        let opened = self.devices.open(dev_id, None).ok()?;
        Some(tpm_dev::Client::from(Channel::owned_within(opened.driver, 12_000_000_000)))
    }

    fn generate_random_32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if matches!(sys::inspect_slot(slots::SPACE, ENTROPY.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint)
            && let Ok(rep) = self.entropy.fill(32)
            && rep.data.len() == 32
        {
            out.copy_from_slice(rep.data);
            return out;
        }
        let s1 = self.generate_salt();
        let s2 = self.generate_salt();
        out[..16].copy_from_slice(&s1);
        out[16..].copy_from_slice(&s2);
        out
    }

    fn check_tpm_blob_on(devices: &mut dev_mgr::Client<Channel, Handle>, blob: &[u8], auth: &[u8; 32], verify_hash: &[u8; 32]) -> TpmCheck {
        let Some(dev_id) = devices.list(dev_mgr::Class::Tpm, 0).ok().and_then(|r| r.devices.iter().next().map(|d| d.id)) else {
            return TpmCheck::HardwareError;
        };
        let Ok(opened) = devices.open(dev_id, None) else { return TpmCheck::HardwareError };
        let mut tpm = tpm_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, 12_000_000_000));
        match tpm.unseal_auth(blob, auth) {
            Ok(rep) => {
                if let Ok(token) = <[u8; 32]>::try_from(rep.secret) {
                    let mut got = hash_tpm_verify_token(&token);
                    let ok = ct_eq_32(&got, verify_hash);
                    wipe_bytes(&mut got);
                    if ok { TpmCheck::Ok } else { TpmCheck::WrongPassphrase }
                } else {
                    TpmCheck::HardwareError
                }
            }
            Err(silica_idl_rt::CallError::Error(tpm_dev::Error::Lockout)) => TpmCheck::Lockout,
            Err(silica_idl_rt::CallError::Error(tpm_dev::Error::AuthFailed)) => TpmCheck::WrongPassphrase,
            Err(_) => TpmCheck::HardwareError,
        }
    }

    fn ensure_user_home(&mut self, user: &str) {
        if !is_valid_username(user) {
            return;
        }
        if !matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return;
        }
        let home_root = match self.fs_root.open_dir("home", DIR_RW_RIGHTS) {
            Ok(r) => r.dir,
            Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => match self.fs_root.create_dir("home") {
                Ok(r) => {
                    let _ = self.fs_root.sync();
                    r.dir
                }
                Err(_) => return,
            },
            Err(_) => return,
        };
        let mut home_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(home_root, SERVICE_CALL_LIMIT));
        let user_handle = match home_dir.open_dir(user, DIR_RW_RIGHTS) {
            Ok(r) => r.dir,
            Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => match home_dir.create_dir(user) {
                Ok(r) => {
                    let _ = home_dir.sync();
                    r.dir
                }
                Err(_) => return,
            },
            Err(_) => return,
        };
        let mut user_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(user_handle, SERVICE_CALL_LIMIT));
        let mut created_any = false;
        for sub in HOME_SUBDIRS {
            if matches!(user_dir.open_dir(sub, DIR_RO_RIGHTS), Err(silica_idl_rt::CallError::Error(DirError::NotFound)))
                && user_dir.create_dir(sub).is_ok()
            {
                created_any = true;
            }
        }
        if created_any {
            let _ = user_dir.sync();
        }
    }

    fn open_user_home(&mut self, write: bool) -> Option<Handle> {
        let user = String::from(self.core.user());
        if !is_valid_username(&user) {
            return None;
        }
        if !matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return None;
        }
        self.ensure_user_home(&user);
        let home_handle = self.fs_root.open_dir("home", DIR_RW_RIGHTS).ok()?.dir;
        let mut home_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(home_handle, SERVICE_CALL_LIMIT));
        let user_handle = home_dir.open_dir(&user, DIR_RW_RIGHTS).ok()?.dir;
        let mut user_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(user_handle, SERVICE_CALL_LIMIT));
        let target_rights = if write { DIR_RW_RIGHTS } else { DIR_RO_RIGHTS };
        Some(user_dir.restrict(target_rights).ok()?.dir)
    }

    fn set_credentials_inner(&mut self, user: &str, current_passphrase: &str, new_passphrase: &str) -> Result<(), Error> {
        if !self.core.is_configured() {
            let _ = self.try_load_credential();
        }
        if !is_valid_username(user) || new_passphrase.is_empty() || new_passphrase.len() > MAX_PASSPHRASE_BYTES {
            return Err(Error::BadCredentials);
        }
        if let Some(existing) = self.core.credential().cloned() {
            let cur_user = existing.user.clone();
            let check = existing.verify_with_tpm(&cur_user, current_passphrase, |blob, auth, vh| {
                Self::check_tpm_blob_on(&mut self.devices, blob, auth, vh)
            });
            if check != TpmCheck::Ok {
                return Err(Error::BadCredentials);
            }
        }
        let salt = self.generate_salt();
        let rec = if let Some(mut tpm) = self.open_tpm() {
            let mut auth = derive_tpm_auth(user, new_passphrase, &salt);
            let mut token = self.generate_random_32();
            let vhash = hash_tpm_verify_token(&token);
            let sealed = tpm.seal_auth(&auth, &token).ok().map(|r| r.blob.to_vec());
            wipe_bytes(&mut auth);
            wipe_bytes(&mut token);
            if let Some(blob) = sealed {
                let r = CredentialRecord::create_tpm_sealed(user, salt, vhash, blob)?;
                self.core.install_credential(r.clone());
                r
            } else {
                self.core.set_credentials(user, current_passphrase, new_passphrase, salt)?
            }
        } else {
            self.core.set_credentials(user, current_passphrase, new_passphrase, salt)?
        };
        let encoded = rec.encode();
        self.save_credential(&encoded);
        self.ensure_user_home(user);
        self.notify_pref_watchers();
        println!("sessiond: sealed local credentials for '{}'", self.core.credential_user());
        Ok(())
    }

    fn open_app_sandbox_dir(&mut self, app_id: &str, dir_name: &str, write: bool) -> Option<Handle> {
        let mut cur = if matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            let apps_handle = match self.fs_root.open_dir("apps", DIR_RW_RIGHTS) {
                Ok(r) => r.dir,
                Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => self.fs_root.create_dir("apps").ok()?.dir,
                Err(_) => return None,
            };
            dir::Client::<Channel, Handle>::from(Channel::owned_within(apps_handle, SERVICE_CALL_LIMIT))
        } else {
            let rep = self.volumes.list().ok()?;
            let chosen = rep
                .volumes
                .iter()
                .filter(|v| matches!(v.state, VolState::Mounted | VolState::Mounting))
                .find(|v| !matches!(v.format, VolFormat::Ext | VolFormat::Iso9660))
                .map(|v| (v.device, v.whole))?;
            let root_handle = self.volumes.open(chosen.0, chosen.1, DIR_RW_RIGHTS).ok()?.root;
            let mut root = dir::Client::<Channel, Handle>::from(Channel::owned_within(root_handle, SERVICE_CALL_LIMIT));
            let apps_handle = match root.open_dir("apps", DIR_RW_RIGHTS) {
                Ok(r) => r.dir,
                Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => root.create_dir("apps").ok()?.dir,
                Err(_) => return None,
            };
            dir::Client::<Channel, Handle>::from(Channel::owned_within(apps_handle, SERVICE_CALL_LIMIT))
        };
        for segment in [app_id, dir_name] {
            let next_handle = match cur.open_dir(segment, DIR_RW_RIGHTS) {
                Ok(r) => r.dir,
                Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => cur.create_dir(segment).ok()?.dir,
                Err(_) => return None,
            };
            cur = dir::Client::<Channel, Handle>::from(Channel::owned_within(next_handle, SERVICE_CALL_LIMIT));
        }
        let target_rights = if write { DIR_RW_RIGHTS } else { DIR_RO_RIGHTS };
        Some(cur.restrict(target_rights).ok()?.dir)
    }

    fn app_restart_entry(&mut self, app_id: &str) -> &mut Restarts {
        if let Some(pos) = self.app_restarts.iter().position(|(id, _)| id == app_id) {
            return &mut self.app_restarts[pos].1;
        }
        self.app_restarts.push((String::from(app_id), Restarts::default()));
        &mut self.app_restarts.last_mut().expect("pushed").1
    }

    fn save_workspace_state(&self) {
        let Some(ref k) = self.keep else { return };
        let encoded = self.core.encode_state();
        let bytes = encoded.as_bytes();
        let len = bytes.len().min(MAX_WORKSPACE_STATE_BYTES);
        k.write_bytes(0, &KEEP_MAGIC);
        k.write_bytes(4, &(len as u16).to_le_bytes());
        k.write_bytes(6, &bytes[..len]);
    }

    fn refresh_hardware_facts(&mut self) {
        let tpm_present = self.devices.list(dev_mgr::Class::Tpm, 0).is_ok_and(|r| !r.devices.is_empty());
        self.core.set_tpm_verified(tpm_present);
    }

    fn apply_theme(&mut self, dark: bool) {
        self.core.set_dark_theme(dark);
        let wire = if dark { WireTheme::DarkPrism } else { WireTheme::DaylightQuartz };
        let _ = self.compositor.set_theme(wire);
        self.save_preferences();
        self.notify_pref_watchers();
    }

    fn enter_locked_state(&mut self) {
        self.cancel_pending_picker(picker_proto::Error::Cancelled);
        self.picked_sessions.clear();
        self.revoke_screencast_grants();
        let _ = self.core.lock();
        self.revoke_home_gates();
        let _ = self.compositor.set_locked(true);
        self.notify_pref_watchers();
    }

    fn revoke_screencast_grants(&mut self) {
        let priv_ids: Vec<u64> = self
            .core
            .active_grants()
            .filter(|g| g.scope_label.starts_with("Screen sharing:") || g.scope_label == "Microphone" || g.scope_label == "Camera")
            .map(|g| g.grant_id)
            .collect();
        for gid in priv_ids {
            let _ = self.revoke_grant_inner(gid);
        }
    }

    fn login_inner(&mut self, user: &str, passphrase: &str) -> Result<(), Error> {
        if !self.core.is_configured() {
            let _ = self.try_load_credential();
        }
        let to_restore = {
            let devices = &mut self.devices;
            self.core.login_with_tpm(user, passphrase, |blob, auth, vh| Self::check_tpm_blob_on(devices, blob, auth, vh))?
        };
        self.ensure_user_home(user);
        self.try_load_preferences_from_home();
        let _ = self.compositor.set_locked(false);
        self.sync_prefs_to_compositor();

        self.discover_pkg_apps();
        let mut restore_list = to_restore;
        for id in self.core.apps_to_restore() {
            if !restore_list.contains(&id) {
                restore_list.push(id);
            }
        }
        for app_id in restore_list {
            let _ = self.spawn_app(&app_id, 0, &[]);
        }
        self.notify_pref_watchers();
        println!("sessiond: unlocked desktop session for {}", self.core.user());
        Ok(())
    }

    fn launch_inner(&mut self, app_name: &str, extra_args: &[&str]) -> Result<(), Error> {
        let (_base_name, sub_arg) = parse_launch_spec(app_name);
        let resolved = match self.core.launch_target(app_name) {
            Ok(res) => res,
            Err(Error::UnknownApp) => {
                self.discover_pkg_apps();
                self.core.launch_target(app_name)?
            }
            Err(e) => return Err(e),
        };
        let (app_id, needs_spawn) = resolved;
        if !needs_spawn {
            if !extra_args.is_empty()
                && let Some(act_cap) = self.running.iter().find(|r| r.app_id == app_id).and_then(|r| r.activation.as_ref().map(|o| o.cap()))
            {
                let mut client = app_act::Client::<Channel, Handle>::from(Channel::within(act_cap, SERVICE_CALL_LIMIT));
                let empty_names: [&str; 0] = [];
                let _ = client.activate(Array::new(extra_args), None, None, None, None, Array::new(&empty_names));
            }
            return Ok(());
        }
        let initial_tab = if app_id == "settings" { settings_tab_arg(sub_arg) } else { 0 };
        self.spawn_app(&app_id, initial_tab, extra_args)?;
        self.save_workspace_state();
        self.notify_pref_watchers();
        Ok(())
    }

    fn open_document_inner(&mut self, file: Handle, name: &str, mime_type: &str) -> Result<(), Error> {
        if self.core.state() != State::Active {
            return Err(Error::Locked);
        }
        let app_id = match self.core.find_handler(mime_type) {
            Some(rec) => rec.manifest.id.clone(),
            None => {
                self.discover_pkg_apps();
                self.core.find_handler(mime_type).ok_or(Error::UnknownApp)?.manifest.id.clone()
            }
        };
        if !self.running.iter().any(|r| r.app_id == app_id) {
            self.spawn_app(&app_id, 0, &[])?;
            self.save_workspace_state();
            self.notify_pref_watchers();
        }
        if let Some(act_cap) = self.running.iter().find(|r| r.app_id == app_id).and_then(|r| r.activation.as_ref().map(|o| o.cap())) {
            let mut client = app_act::Client::<Channel, Handle>::from(Channel::within(act_cap, SERVICE_CALL_LIMIT));
            let args: [&str; 0] = [];
            let names = [name];
            let _ = client.activate(Array::new(&args), Some(file), None, None, None, Array::new(&names));
        }
        Ok(())
    }

    fn force_quit_inner(&mut self, app_id: &str) -> Result<(), Error> {
        let pos = self.running.iter().position(|r| r.app_id == app_id).ok_or(Error::UnknownApp)?;
        let mut app = self.running.swap_remove(pos);
        app.revoke_all_grants();
        let _ = app.child.destroy();
        let _ = mem::trim();
        let _ = self.core.on_app_exited(app_id, false);
        self.app_restart_entry(app_id).cancel();
        self.save_workspace_state();
        self.notify_pref_watchers();
        println!("sessiond: force-quit '{}'", app_id);
        Ok(())
    }

    fn power_inner(&mut self, action: PowerAction) -> Result<(), Error> {
        match action {
            PowerAction::Lock => {
                self.enter_locked_state();
                Ok(())
            }
            PowerAction::LogOut => {
                self.loader_grants.clear();
                self.drop_unused_libraries();
                for mut app in self.running.drain(..) {
                    let id = app.app_id.clone();
                    app.revoke_all_grants();
                    let _ = app.child.destroy();
                    let _ = self.core.on_app_exited(&id, false);
                }
                let _ = mem::trim();
                self.save_workspace_state();
                self.enter_locked_state();
                Ok(())
            }
            PowerAction::Restart | PowerAction::ShutDown => {
                self.save_preferences();
                self.loader_grants.clear();
                self.drop_unused_libraries();
                for mut app in self.running.drain(..) {
                    app.revoke_all_grants();
                    let _ = app.child.destroy();
                }
                let reboot = action == PowerAction::Restart;
                self.system.shutdown(reboot).map_err(|_| Error::SpawnFailed)?;
                Ok(())
            }
            PowerAction::Unknown(_) => Err(Error::BadCredentials),
        }
    }

    fn app_compositor(&mut self, app_id: &str, rights: Rights) -> Result<(Handle, Handle), Error> {
        let minted = self.compositor.app_grant(app_id).map_err(|_| Error::SpawnFailed)?.compositor;
        let gate = derive_handle(minted.cap(), rights, 0).ok_or(Error::SpawnFailed)?;
        Ok((gate, minted))
    }

    fn spawn_app(&mut self, app_id: &str, initial_tab: u64, extra_args: &[&str]) -> Result<(), Error> {
        if self.running.iter().any(|r| r.app_id == app_id) {
            return Ok(());
        }
        let Some(rec) = self.core.app(app_id) else {
            return Err(Error::UnknownApp);
        };
        let bundle_id = rec.bundle_id;
        let is_system = rec.system;
        let manifest = rec.manifest.clone();

        if !is_system && manifest.caps.iter().any(|c| c.is_system()) {
            return Err(Error::SpawnFailed);
        }

        let opened = self.pkgstore.open(&bundle_id).map_err(|_| Error::SpawnFailed)?;
        let mut cur_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(opened.root, SERVICE_CALL_LIMIT));
        let comps: Vec<&str> = manifest.bin.split('/').collect();
        if comps.is_empty() {
            return Err(Error::SpawnFailed);
        }
        for &sub in &comps[..comps.len() - 1] {
            let next_dir = cur_dir.open_dir(sub, DIR_RO_RIGHTS).map_err(|_| Error::SpawnFailed)?;
            cur_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(next_dir.dir, SERVICE_CALL_LIMIT));
        }
        let bin_file = cur_dir.open_file(comps[comps.len() - 1], FILE_RO_RIGHTS).map_err(|_| Error::SpawnFailed)?;
        // Load or reuse `Prepared` shared RX `.text`/`.rodata` frames (dropping raw ELF
        // bytes immediately once prepared; falls back to direct raw ELF if tight on RAM).
        let mut fallback_image: Option<Vec<u8>> = None;
        let (interp_name, elf_bytes_for_plan) = if let Some((prep, interp, _)) = self.prepared_apps.get(&bundle_id) {
            (interp.clone(), prep.writable_bytes() as usize)
        } else {
            let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(bin_file.file, SERVICE_CALL_LIMIT));
            let max_elf_bytes = (1usize << manifest.memory_bits).min(mem::available() as usize) / 2;
            let Some(image) = read_file_bounded(&mut f, max_elf_bytes.max(1 << 20)) else {
                println!("sessiond: app '{}' binary '{}' unreadable or exceeds budget", manifest.id, manifest.bin);
                return Err(Error::SpawnFailed);
            };
            let interp = Elf::parse(&image, silica_formats::elf::EM_NATIVE).ok().and_then(|e| e.interp().ok().flatten()).map(String::from);
            let raw_len = image.len();
            let prep_res = Prepared::new(&self.parent, &image).or_else(|e| {
                if matches!(e, silica_proc::SpawnError::Kernel(sys::Error::NoMemory)) {
                    self.evict_unused_prepared();
                    Prepared::new(&self.parent, &image)
                } else {
                    Err(e)
                }
            });
            match prep_res {
                Ok(prep) => {
                    let writable_bytes = prep.writable_bytes() as usize;
                    drop(image);
                    let _ = mem::trim();
                    self.prepared_apps.insert(bundle_id, (prep, interp.clone(), raw_len));
                    (interp, writable_bytes)
                }
                Err(_) => {
                    fallback_image = Some(image);
                    (interp, raw_len)
                }
            }
        };

        let Ok(events) = OwnedObject::new(ObjectType::Notification, 0) else {
            return Err(Error::SpawnFailed);
        };

        let child_id = self.next_child_id;
        self.next_child_id = self.next_child_id.wrapping_add(1).max(1);
        if self.next_child_id >= BADGE_LOADER {
            self.next_child_id = 1;
        }

        let rights = call_rights();
        let observe_badge = CLIENTS | child_id | (scope::SESSION_OBSERVE << scope::SHIFT);
        let launch_badge = CLIENTS | child_id | ((scope::SESSION_OBSERVE | scope::SESSION_LAUNCH) << scope::SHIFT);
        let control_badge =
            CLIENTS | child_id | ((scope::SESSION_OBSERVE | scope::SESSION_CONTROL | scope::SESSION_LAUNCH) << scope::SHIFT);
        let notify_badge = BADGE_NOTIFY | child_id | (scope::NOTIFICATIONS_NOTIFY << scope::SHIFT);
        let mut picker_scopes: u64 = 0;
        let mut picker_labels: Vec<String> = Vec::new();

        let dir_count = manifest.dir_caps().count();
        let mut child_grants = vec![Grant::none(); (SLOT_FIRST_DIR as usize) + dir_count];
        let mut scope_labels: Vec<String> = Vec::new();
        let mut template_gates: Vec<Vec<Handle>> = Vec::new();
        let mut dir_entries: Vec<(String, u64)> = Vec::new();
        let mut next_dir_idx = 0usize;
        let mut net_scopes: u64 = 0;
        let mut net_labels: Vec<String> = Vec::new();
        let mut power_scopes: u64 = 0;
        let mut power_labels: Vec<String> = Vec::new();

        let activation = if manifest.single_instance { OwnedObject::new(ObjectType::Endpoint, 0).ok() } else { None };
        if let Some(ref act) = activation {
            child_grants[SLOT_ACTIVATION as usize] = Grant::lend(act.cap(), Rights(Rights::READ.0 | Rights::WRITE.0 | Rights::GRANT.0));
        }

        // Dynamic PIE / shared-library support (`silica.pkg.Loader`, capability-scoped).
        let mut authorized_lib_bundles: Vec<[u8; PKG_DIGEST]> = Vec::new();
        if interp_name.is_some() || !manifest.libs.is_empty() {
            authorized_lib_bundles.push(bundle_id);
            for lib_name in &manifest.libs {
                if let Some(&lib_digest) = self.library_bundles.get(lib_name)
                    && !authorized_lib_bundles.contains(&lib_digest)
                {
                    authorized_lib_bundles.push(lib_digest);
                }
            }
            if interp_name.is_some()
                && let Some(&rt_digest) = self.library_bundles.get("silica-runtime")
                && !authorized_lib_bundles.contains(&rt_digest)
            {
                authorized_lib_bundles.push(rt_digest);
            }
            let loader_badge = BADGE_LOADER | child_id | (pkg_loader::scope::LOAD << scope::SHIFT);
            let gate = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
            child_grants[SLOT_LOADER as usize] = Grant::badged(gate.cap(), rights, loader_badge);
            scope_labels.push(String::from("Shared libraries"));
            template_gates.push(vec![gate]);
        }
        let interp_image: Option<Vec<u8>> = if let Some(ref interp) = interp_name {
            if !Self::valid_soname(interp) {
                return Err(Error::SpawnFailed);
            }
            let found = authorized_lib_bundles.iter().find_map(|bundle| self.read_library(bundle, interp).ok());
            let Some((memory, len)) = found else {
                println!("sessiond: app '{}' missing interpreter '{}'", manifest.id, interp);
                return Err(Error::SpawnFailed);
            };
            let mut bytes = vec![0; len as usize];
            memory.shared().read_bytes(0, &mut bytes);
            Some(bytes)
        } else {
            None
        };

        for cap in &manifest.caps {
            match cap {
                AppCap::Ui => {
                    let (g, minted) = self.app_compositor(&manifest.id, rights)?;
                    child_grants[SLOT_COMPOSITOR as usize] = Grant::lend(g.cap(), rights);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g, minted]);
                }
                AppCap::SessionObserve => {
                    let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_SESSION as usize] = Grant::badged(g.cap(), rights, observe_badge);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::SessionLaunch => {
                    let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_SESSION as usize] = Grant::badged(g.cap(), rights, launch_badge);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::SessionControl if is_system => {
                    let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_SESSION as usize] = Grant::badged(g.cap(), rights, control_badge);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::AudioPlay => {
                    let watch_gate = self
                        .net_revoke_root
                        .as_ref()
                        .and_then(|root| derive_handle(root.cap(), Rights::READ, 0))
                        .ok_or(Error::SpawnFailed)?;
                    let watch_child = derive_handle(watch_gate.cap(), Rights::READ, 0).ok_or(Error::SpawnFailed)?;
                    if let Ok(rep) = self.mixer.delegate(scope::MIXER_PLAY, watch_child)
                        && let Some(g) = derive_handle(rep.mixer.cap(), rights, 0)
                    {
                        child_grants[SLOT_AUDIO as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, rep.mixer, watch_gate]);
                    } else {
                        let g = derive_handle(MIXER_PLAY, rights, 0).ok_or(Error::SpawnFailed)?;
                        child_grants[SLOT_AUDIO as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g]);
                    }
                }
                AppCap::AudioCapture => {
                    let watch_gate = self
                        .net_revoke_root
                        .as_ref()
                        .and_then(|root| derive_handle(root.cap(), Rights::READ, 0))
                        .ok_or(Error::SpawnFailed)?;
                    let watch_child = derive_handle(watch_gate.cap(), Rights::READ, 0).ok_or(Error::SpawnFailed)?;
                    if let Ok(rep) = self.mixer.delegate(scope::MIXER_CAPTURE, watch_child)
                        && let Some(g) = derive_handle(rep.mixer.cap(), rights, 0)
                    {
                        child_grants[SLOT_AUDIO_CAPTURE as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, rep.mixer, watch_gate]);
                    }
                }
                AppCap::Camera => {
                    let cam_id =
                        self.devices.list(dev_mgr::Class::Camera, 0).ok().and_then(|listed| listed.devices.iter().next().map(|d| d.id));
                    if let Some(cam_id) = cam_id
                        && let Ok(opened) = self.devices.open(cam_id, None)
                    {
                        let mut cam = camera_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, SERVICE_CALL_LIMIT));
                        let watch_gate = self
                            .net_revoke_root
                            .as_ref()
                            .and_then(|root| derive_handle(root.cap(), Rights::READ, 0))
                            .ok_or(Error::SpawnFailed)?;
                        let watch_child = derive_handle(watch_gate.cap(), Rights::READ, 0).ok_or(Error::SpawnFailed)?;
                        if let Ok(rep) = cam.delegate(watch_child)
                            && let Some(g) = derive_handle(rep.device.cap(), rights, 0)
                        {
                            child_grants[SLOT_CAMERA as usize] = Grant::lend(g.cap(), rights);
                            scope_labels.push(cap.scope_label());
                            template_gates.push(vec![g, rep.device, watch_gate]);
                        }
                    }
                }
                AppCap::GpuRender => {
                    let gpu_id =
                        self.devices.list(dev_mgr::Class::Gpu, 0).ok().and_then(|listed| listed.devices.iter().next().map(|d| d.id));
                    if let Some(gpu_id) = gpu_id
                        && let Ok(opened) = self.devices.open(gpu_id, None)
                    {
                        let mut gpu = gpu_dev::Client::<Channel, Handle>::from(Channel::owned_within(opened.driver, SERVICE_CALL_LIMIT));
                        let watch_gate = self
                            .net_revoke_root
                            .as_ref()
                            .and_then(|root| derive_handle(root.cap(), Rights::READ, 0))
                            .ok_or(Error::SpawnFailed)?;
                        let watch_child = derive_handle(watch_gate.cap(), Rights::READ, 0).ok_or(Error::SpawnFailed)?;
                        // Per-app GPU hostmem budget: bounded to min(256 MiB, app memory budget).
                        let gpu_budget = (1u64 << manifest.memory_bits.min(28)).max(64 * 1024 * 1024);
                        if let Ok(rep) = gpu.delegate(watch_child, gpu_budget)
                            && let Some(g) = derive_handle(rep.device.cap(), rights, 0)
                        {
                            child_grants[SLOT_GPU as usize] = Grant::lend(g.cap(), rights);
                            scope_labels.push(cap.scope_label());
                            template_gates.push(vec![g, rep.device, watch_gate]);
                        }
                    }
                }
                AppCap::AudioControl if is_system => {
                    let watch_gate = self
                        .net_revoke_root
                        .as_ref()
                        .and_then(|root| derive_handle(root.cap(), Rights::READ, 0))
                        .ok_or(Error::SpawnFailed)?;
                    let watch_child = derive_handle(watch_gate.cap(), Rights::READ, 0).ok_or(Error::SpawnFailed)?;
                    if let Ok(rep) = self.mixer.delegate(scope::MIXER_PLAY | scope::MIXER_CONTROL, watch_child)
                        && let Some(g) = derive_handle(rep.mixer.cap(), rights, 0)
                    {
                        child_grants[SLOT_AUDIO as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, rep.mixer, watch_gate]);
                    } else {
                        let g = derive_handle(MIXER, rights, 0).ok_or(Error::SpawnFailed)?;
                        child_grants[SLOT_AUDIO as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g]);
                    }
                }
                AppCap::NetDns => {
                    if let Ok(rep) = self.net.open_dns()
                        && let Some(g) = derive_handle(rep.resolver.cap(), rights, 0)
                    {
                        child_grants[SLOT_DNS as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, rep.resolver]);
                    }
                }
                AppCap::NetTcp => {
                    net_scopes |= scope::TCP_CONNECT;
                    net_labels.push(cap.scope_label());
                }
                AppCap::NetUdp => {
                    net_scopes |= scope::TCP_UDP;
                    net_labels.push(cap.scope_label());
                }
                AppCap::NetLoopbackListen => {
                    net_scopes |= scope::TCP_LOOPBACK_LISTEN;
                    net_labels.push(cap.scope_label());
                }
                AppCap::NetObserve if is_system => {
                    net_scopes |= scope::TCP_OBSERVE;
                    net_labels.push(cap.scope_label());
                }
                AppCap::NetControl if is_system => {
                    net_scopes |= scope::TCP_OBSERVE | scope::TCP_CONTROL;
                    net_labels.push(cap.scope_label());
                }
                AppCap::BundleRo => {
                    if let Ok(bundle_rep) = self.pkgstore.open(&bundle_id)
                        && let Some(g) = derive_handle(bundle_rep.root.cap(), rights, 0)
                    {
                        child_grants[SLOT_BUNDLE as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, bundle_rep.root]);
                    }
                }
                AppCap::Fonts => {
                    if let Some(&fonts_id) = self.library_bundles.get("silica-fonts")
                        && self.pkgstore.trust(&fonts_id).is_ok_and(|r| r.system)
                        && let Ok(bundle_rep) = self.pkgstore.open(&fonts_id)
                        && let Some(g) = derive_handle(bundle_rep.root.cap(), rights, 0)
                    {
                        child_grants[SLOT_FONTS as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, bundle_rep.root]);
                    }
                    // Optional read-only user `~/Fonts` grant (zero-copy `File::map_ro` ready).
                    if let Some(uf_handle) = self.open_user_fonts()
                        && let Some(g) = derive_handle(uf_handle.cap(), rights, 0)
                    {
                        let slot_idx = (SLOT_FIRST_DIR as usize) + next_dir_idx;
                        if slot_idx < child_grants.len() {
                            next_dir_idx += 1;
                            child_grants[slot_idx] = Grant::lend(g.cap(), rights);
                            dir_entries.push((String::from("user-fonts"), slot_idx as u64));
                            template_gates.push(vec![g, uf_handle]);
                        }
                    }
                }
                AppCap::Certs => {
                    if let Some(&certs_id) = self.library_bundles.get("silica-certs")
                        && self.pkgstore.trust(&certs_id).is_ok_and(|r| r.system)
                        && let Ok(bundle_rep) = self.pkgstore.open(&certs_id)
                        && let Some(g) = derive_handle(bundle_rep.root.cap(), rights, 0)
                    {
                        child_grants[SLOT_CERTS as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, bundle_rep.root]);
                    }
                }
                AppCap::Downloads => {
                    if let Some(dl_handle) = self.open_user_downloads()
                        && let Some(g) = derive_handle(dl_handle.cap(), rights, 0)
                    {
                        child_grants[SLOT_DOWNLOADS as usize] = Grant::lend(g.cap(), rights);
                        dir_entries.push((String::from("downloads"), SLOT_DOWNLOADS));
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, dl_handle]);
                    }
                }
                AppCap::Pressure => {
                    let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                    let badge = BADGE_PRESSURE | child_id | ((scope::PRESSURE_OBSERVE | scope::PRESSURE_LEASE) << scope::SHIFT);
                    child_grants[SLOT_PRESSURE as usize] = Grant::badged(g.cap(), rights, badge);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::PowerObserve => {
                    power_scopes |= scope::POWER_OBSERVE;
                    power_labels.push(cap.scope_label());
                }
                AppCap::PowerWakelock => {
                    power_scopes |= scope::POWER_OBSERVE | scope::POWER_WAKELOCK;
                    power_labels.push(cap.scope_label());
                }
                AppCap::Home { write } if is_system => {
                    if let Some(home_handle) = self.open_user_home(*write)
                        && let Some(g) = derive_handle(home_handle.cap(), rights, 0)
                    {
                        child_grants[SLOT_HOME as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, home_handle]);
                    }
                }
                AppCap::Volumes if is_system => {
                    let g = derive_handle(VOLUMES, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_VOLUMES as usize] = Grant::lend(g.cap(), rights);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::DeviceList if is_system => {
                    let g = derive_handle(DEVICES, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_DEVICES as usize] = Grant::lend(g.cap(), rights);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::SystemObserve if is_system => {
                    let g = derive_handle(SYSTEM, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_SYSTEM as usize] = Grant::lend(g.cap(), rights);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::SlotsRead if is_system => {
                    let g = derive_handle(SLOTS, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_SLOTS as usize] = Grant::lend(g.cap(), rights);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::Notify => {
                    let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_NOTIFY as usize] = Grant::badged(g.cap(), rights, notify_badge);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::Picker => {
                    picker_scopes |= scope::PICKER_OPEN | scope::PICKER_SAVE;
                    picker_labels.push(cap.scope_label());
                }
                AppCap::Screencast => {
                    picker_scopes |= scope::PICKER_SCREENCAST;
                    picker_labels.push(cap.scope_label());
                }
                AppCap::Dir { name, write } => {
                    let slot_idx = (SLOT_FIRST_DIR as usize) + next_dir_idx;
                    next_dir_idx += 1;
                    dir_entries.push((name.clone(), slot_idx as u64));
                    if let Some(dir_handle) = self.open_app_sandbox_dir(&manifest.id, name, *write)
                        && let Some(g) = derive_handle(dir_handle.cap(), rights, 0)
                    {
                        child_grants[slot_idx] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, dir_handle]);
                    }
                }
                _ => return Err(Error::SpawnFailed),
            }
        }

        if picker_scopes != 0 {
            let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
            let picker_badge = BADGE_PICKER | child_id | (picker_scopes << scope::SHIFT);
            child_grants[SLOT_PICKER as usize] = Grant::badged(g.cap(), rights, picker_badge);
            scope_labels.push(picker_labels.join(" + "));
            template_gates.push(vec![g]);
        }

        if net_scopes != 0 {
            let watch_gate =
                self.net_revoke_root.as_ref().and_then(|root| derive_handle(root.cap(), Rights::READ, 0)).ok_or(Error::SpawnFailed)?;
            let watch_child = derive_handle(watch_gate.cap(), Rights::READ, 0).ok_or(Error::SpawnFailed)?;
            if let Ok(rep) = self.net.delegate(net_scopes, watch_child)
                && let Some(g) = derive_handle(rep.net.cap(), rights, 0)
            {
                child_grants[SLOT_TCP as usize] = Grant::lend(g.cap(), rights);
                let label = net_labels.join(" + ");
                scope_labels.push(label);
                template_gates.push(vec![g, rep.net, watch_gate]);
            } else {
                // Fallback for pre-delegate netd instances when only single-scope connect/observe is requested.
                let src = if net_scopes & (scope::TCP_OBSERVE | scope::TCP_CONTROL) != 0 { NET_TCP } else { NET_TCP_CONNECT };
                if let Some(g) = derive_handle(src, rights, 0) {
                    child_grants[SLOT_TCP as usize] = Grant::lend(g.cap(), rights);
                    let label = net_labels.join(" + ");
                    scope_labels.push(label);
                    template_gates.push(vec![g]);
                }
            }
        }

        if power_scopes != 0 {
            let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
            let badge = BADGE_POWER | child_id | (power_scopes << scope::SHIFT);
            child_grants[SLOT_POWER as usize] = Grant::badged(g.cap(), rights, badge);
            scope_labels.push(power_labels.join(" + "));
            template_gates.push(vec![g]);
        }

        let mut args = [0u64; 8];
        args[0] = u64::from(self.core.dark_theme());
        args[1] = initial_tab;
        let mut options = format!("app_id={} locale={}", manifest.id, self.core.prefs().locale);
        if !dir_entries.is_empty() {
            options.push_str(" dirs=");
            for (i, (name, slot)) in dir_entries.iter().enumerate() {
                if i > 0 {
                    options.push(',');
                }
                let _ = core::fmt::write(&mut options, format_args!("{name}:{slot}"));
            }
        }
        if !extra_args.is_empty() {
            options.push_str(" arg=");
            options.push_str(extra_args[0]);
        }

        let has_ui = manifest.caps.iter().any(|c| matches!(c, AppCap::Ui));
        let displays: Vec<(u32, u32)> = if has_ui {
            self.compositor.displays().map(|reply| reply.displays.iter().map(|d| (d.width, d.height)).collect()).unwrap_or_default()
        } else {
            Vec::new()
        };
        // Mint an isolated per-app fair `SchedContext` from `slots::SCHED[GRANT]`
        // (with extra per-CPU slots retained as fallback if `GRANT` is absent).
        let sched_extra: Vec<Cap> = (1..silica_rt::thread::sched_count()).filter_map(silica_rt::thread::sched_cap).collect();
        let mut plan = launch_memory_plan(manifest.memory_bits, has_ui, elf_bytes_for_plan, &displays, mem::available());
        let prep_ref = self.prepared_apps.get(&bundle_id).map(|(p, _, _)| p);
        let raw_slice: &[u8] = fallback_image.as_deref().unwrap_or(&[]);
        let spawned = loop {
            let prog = Program {
                mem_bits: plan.mem_bits,
                aspace_bits: plan.aspace_bits,
                space_bits: plan.space_bits,
                stack_bits: plan.stack_bits,
                grants: &child_grants,
                events: Some(events.cap()),
                sched: Some(silica_rt::slots::SCHED),
                sched_extra: &sched_extra,
                mint_sched: true,
                args,
                options: options.as_bytes(),
                prepared: prep_ref,
                interp: interp_image.as_deref(),
                ..Program::new(raw_slice, child_id)
            };
            match spawn(&self.parent, &prog) {
                Ok(c) => break Ok(c),
                Err(silica_proc::SpawnError::Kernel(sys::Error::NoMemory)) if plan.mem_bits > MIN_MEMORY_BITS => {
                    plan = LaunchMemoryPlan::for_bits(plan.mem_bits.saturating_sub(1).max(MIN_MEMORY_BITS));
                }
                Err(e) => break Err(e),
            }
        };
        drop(fallback_image);
        drop(interp_image);
        let _ = mem::trim();

        let child = match spawned {
            Ok(c) => c,
            Err(e) => {
                println!("sessiond: failed to spawn app '{}': {e:?}", manifest.id);
                return Err(Error::SpawnFailed);
            }
        };

        if !authorized_lib_bundles.is_empty() {
            self.loader_grants.insert(child_id, authorized_lib_bundles);
        }

        let minted = self.core.on_app_spawned(&manifest.id, &scope_labels);
        let mut live_grants = Vec::with_capacity(minted.len());
        for (entry, gates) in minted.into_iter().zip(template_gates) {
            live_grants.push(LiveGrant { grant_id: entry.grant_id, gates });
        }

        let now = silica_rt::clock().now();
        self.app_restart_entry(&manifest.id).started(now);
        self.running.push(RunningApp { app_id: manifest.id.clone(), bundle_id, child_id, child, events, activation, grants: live_grants });
        println!("sessiond: launched '{}' v{} (child {})", manifest.id, manifest.version, child_id);
        self.notify_pref_watchers();
        self.sync_privacy_indicators();
        Ok(())
    }

    fn revoke_grant_inner(&mut self, grant_id: u64) -> Result<(), Error> {
        let entry = self.core.revoke_grant(grant_id)?;
        let mut revoked = false;
        for app in &mut self.running {
            if let Some(pos) = app.grants.iter().position(|g| g.grant_id == grant_id) {
                let live = app.grants.swap_remove(pos);
                live.revoke_now();
                revoked = true;
                break;
            }
        }
        if !revoked && let Some(pos) = self.standalone_grants.iter().position(|(g, _)| g.grant_id == grant_id) {
            let (live, _obj) = self.standalone_grants.swap_remove(pos);
            live.revoke_now();
        }
        self.runtime_grant_objects.retain(|(gid, _)| *gid != grant_id);
        println!("sessiond: revoked grant {} ({} / {})", entry.grant_id, entry.app_name, entry.scope_label);
        self.notify_pref_watchers();
        self.sync_privacy_indicators();
        Ok(())
    }

    fn handle_compositor_restarted(&mut self) {
        self.cancel_pending_picker(picker_proto::Error::Cancelled);
        let _ = self.core.on_compositor_restarted();
        println!("sessiond: compositor restarted (#{}); re-syncing desktop state", self.core.compositor_restarts());
        let locked = self.core.state() == State::Locked;
        self.sync_prefs_to_compositor();
        let _ = self.compositor.set_locked(locked);
        self.sync_privacy_indicators();
        for app in &self.running {
            if let Some(sig_cap) = derive_handle(app.events.cap(), Rights::WRITE, SIG_COMPOSITOR_RESTART) {
                let _ = sys::signal(sig_cap.cap());
            }
        }
        self.notify_pref_watchers();
    }

    fn handle_child_report(&mut self, msg: &sys::Message, parked: Option<Parked>) {
        let child_id = msg.badge & !FAULT_BADGE;
        let Some(pos) = self.running.iter().position(|r| r.child_id == child_id) else {
            return;
        };

        let crashed = if msg.badge & FAULT_BADGE != 0 {
            if self.running[pos].child.answer_peer_fault_parked(msg, parked) {
                return;
            }
            let fault_app_id = self.running[pos].app_id.clone();
            if let Ok(regs) = self.running[pos].child.capture_regs() {
                let dump = silica_proc::format_minidump(&fault_app_id, msg.words[0], msg.words[1], msg.words[2], msg.words[3], &[regs]);
                self.persist_minidump(&fault_app_id, &dump);
            }
            println!("sessiond: app '{}' faulted (ip={:#x}, addr={:#x}); reclaiming", fault_app_id, msg.words[0], msg.words[1]);
            true
        } else if msg.info.label() == EXIT_LABEL {
            let status = msg.words[0] as i64;
            println!("sessiond: app '{}' exited with status {}", self.running[pos].app_id, status);
            status != 0
        } else {
            return;
        };

        let mut app = self.running.swap_remove(pos);
        let app_id = app.app_id.clone();
        self.loader_grants.remove(&app.child_id);
        self.pressure.drop_caller_leases(app.child_id);
        self.drop_unused_libraries();
        self.picked_sessions.retain(|s| s.caller_child_id != app.child_id);
        self.cancel_queued_pickers_for(app.child_id, picker_proto::Error::Cancelled);
        if self.pending_picker.as_ref().is_some_and(|p| p.caller_child_id == app.child_id) {
            self.cancel_pending_picker(picker_proto::Error::Cancelled);
        }
        for g in &app.grants {
            self.runtime_grant_objects.retain(|(gid, _)| *gid != g.grant_id);
        }
        app.revoke_all_grants();
        let _ = app.child.destroy();
        let _ = mem::trim();

        let should_restart = self.core.on_app_exited(&app_id, crashed);
        self.sync_privacy_indicators();
        if should_restart {
            let now = silica_rt::clock().now();
            let restarts = self.app_restart_entry(&app_id);
            let due = restarts.failed(now);
            let streak = restarts.streak;
            if keeps_crashing(streak) {
                restarts.cancel();
                self.core.give_up_app(&app_id);
                self.save_workspace_state();
            } else if due <= now {
                let _ = self.spawn_app(&app_id, 0, &[]);
            }
        } else {
            self.app_restart_entry(&app_id).cancel();
            self.save_workspace_state();
        }
        self.notify_pref_watchers();
    }

    fn run_due_restarts(&mut self) {
        if self.core.state() != State::Active {
            return;
        }
        let now = silica_rt::clock().now();
        let due_apps: Vec<String> = self
            .app_restarts
            .iter()
            .filter(|(id, r)| r.due != 0 && r.due <= now && self.core.app(id).is_some_and(|rec| rec.should_run && !rec.running))
            .map(|(id, _)| id.clone())
            .collect();
        for app_id in due_apps {
            if self.spawn_app(&app_id, 0, &[]).is_err() {
                let _ = self.app_restart_entry(&app_id).failed(now);
            }
            self.notify_pref_watchers();
        }
    }

    /// Zero idle wakeups when no app restart backoff is pending (`Wait::Forever`).
    fn next_wait(&self) -> Wait {
        let mut deadline = u64::MAX;
        if self.core.state() == State::Active {
            for (_, r) in &self.app_restarts {
                if r.due != 0 {
                    deadline = deadline.min(r.due);
                }
            }
        }
        if deadline == u64::MAX { Wait::Forever } else { Wait::Until(deadline) }
    }

    fn caller_app_id(&self, badge: u64) -> String {
        let cid = badge & CHILD_ID_MASK;
        if cid == 0 {
            return String::from("system");
        }
        self.running.iter().find(|r| r.child_id == cid).map_or_else(|| String::from("system"), |r| r.app_id.clone())
    }

    fn answer_session_rpc(
        &mut self,
        badge: u64,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.active_badge = badge;
        if let Ok(hdr) = Header::decode(request)
            && !hdr.reply
            && hdr.version == session_mgr::VERSION
        {
            match hdr.ordinal {
                StatusRequest::ORDINAL => {
                    if !(caller.has(scope::SESSION_OBSERVE) || caller.has(scope::SESSION_CONTROL)) {
                        return status_reply(reply, reply_caps, StatusRequest::ORDINAL, session_mgr::VERSION, Status::PermissionDenied);
                    }
                    if let Err(e) = StatusRequest::decode_message(request, caps) {
                        return status_reply(reply, reply_caps, StatusRequest::ORDINAL, session_mgr::VERSION, refusal(e));
                    }
                    let apps: Vec<AppInfo<'_>> = self
                        .core
                        .apps()
                        .iter()
                        .map(|rec| AppInfo {
                            app_id: rec.manifest.id.as_str(),
                            name: rec.manifest.name.as_str(),
                            running: rec.running,
                            restarts: rec.restarts,
                        })
                        .collect();
                    let rep = StatusReply {
                        status: SessionStatus {
                            state: self.core.state(),
                            user: self.core.user(),
                            dark_theme: self.core.dark_theme(),
                            tpm_verified: self.core.tpm_verified(),
                            compositor_restarts: self.core.compositor_restarts(),
                            apps: Array::new(&apps),
                        },
                    };
                    return rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                        status_reply(reply, reply_caps, StatusRequest::ORDINAL, session_mgr::VERSION, Status::ReplyTooLarge)
                    });
                }
                ListGrantsRequest::ORDINAL => {
                    if !(caller.has(scope::SESSION_OBSERVE) || caller.has(scope::SESSION_CONTROL)) {
                        return status_reply(reply, reply_caps, ListGrantsRequest::ORDINAL, session_mgr::VERSION, Status::PermissionDenied);
                    }
                    if let Err(e) = ListGrantsRequest::decode_message(request, caps) {
                        return status_reply(reply, reply_caps, ListGrantsRequest::ORDINAL, session_mgr::VERSION, refusal(e));
                    }
                    let grants: Vec<GrantRecord<'_>> = self
                        .core
                        .active_grants()
                        .map(|g| GrantRecord {
                            grant_id: g.grant_id,
                            app_id: g.app_id.as_str(),
                            app_name: g.app_name.as_str(),
                            scope_label: g.scope_label.as_str(),
                            active: g.active,
                        })
                        .collect();
                    let rep = ListGrantsReply { grants: Array::new(&grants) };
                    return rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                        status_reply(reply, reply_caps, ListGrantsRequest::ORDINAL, session_mgr::VERSION, Status::ReplyTooLarge)
                    });
                }
                GetPreferencesRequest::ORDINAL => {
                    if !(caller.has(scope::SESSION_OBSERVE) || caller.has(scope::SESSION_CONTROL)) {
                        return status_reply(
                            reply,
                            reply_caps,
                            GetPreferencesRequest::ORDINAL,
                            session_mgr::VERSION,
                            Status::PermissionDenied,
                        );
                    }
                    if let Err(e) = GetPreferencesRequest::decode_message(request, caps) {
                        return status_reply(reply, reply_caps, GetPreferencesRequest::ORDINAL, session_mgr::VERSION, refusal(e));
                    }
                    let p = self.core.prefs();
                    let pins: Vec<&str> = p.dock_pins.iter().map(String::as_str).collect();
                    let rep = GetPreferencesReply {
                        prefs: WirePreferences {
                            dark_theme: p.dark_theme,
                            accent: p.accent,
                            wallpaper: p.wallpaper.as_str(),
                            dock_pins: Array::new(&pins),
                            dock_size: p.dock_size,
                            dock_magnify: p.dock_magnify,
                            dock_autohide: p.dock_autohide,
                            scale_pct: p.scale_pct,
                            timezone: p.timezone.as_str(),
                            locale: p.locale.as_str(),
                            keyboard_layout: p.keyboard_layout.as_str(),
                            key_repeat_delay_ms: p.key_repeat_delay_ms,
                            key_repeat_rate_hz: p.key_repeat_rate_hz,
                            pointer_speed: p.pointer_speed,
                            natural_scroll: p.natural_scroll,
                            reduce_transparency: p.reduce_transparency,
                            reduce_motion: p.reduce_motion,
                            increase_contrast: p.increase_contrast,
                            text_scale_pct: p.text_scale_pct,
                            dnd: p.dnd,
                        },
                    };
                    return rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                        status_reply(reply, reply_caps, GetPreferencesRequest::ORDINAL, session_mgr::VERSION, Status::ReplyTooLarge)
                    });
                }
                AppsRequest::ORDINAL => {
                    if !(caller.has(scope::SESSION_OBSERVE) || caller.has(scope::SESSION_CONTROL) || caller.has(scope::SESSION_LAUNCH)) {
                        return status_reply(reply, reply_caps, AppsRequest::ORDINAL, session_mgr::VERSION, Status::PermissionDenied);
                    }
                    if let Err(e) = AppsRequest::decode_message(request, caps) {
                        return status_reply(reply, reply_caps, AppsRequest::ORDINAL, session_mgr::VERSION, refusal(e));
                    }
                    let cat_vecs: Vec<Vec<&str>> =
                        self.core.apps().iter().map(|r| r.manifest.categories.iter().map(String::as_str).collect()).collect();
                    let hnd_vecs: Vec<Vec<&str>> =
                        self.core.apps().iter().map(|r| r.manifest.handles.iter().map(String::as_str).collect()).collect();
                    let entries: Vec<AppEntry<'_>> = self
                        .core
                        .apps()
                        .iter()
                        .enumerate()
                        .map(|(i, rec)| AppEntry {
                            app_id: rec.manifest.id.as_str(),
                            name: rec.manifest.name.as_str(),
                            description: rec.manifest.description.as_str(),
                            version: rec.manifest.version.as_str(),
                            icon_path: rec.manifest.icon.as_deref().unwrap_or(""),
                            categories: Array::new(&cat_vecs[i]),
                            handles: Array::new(&hnd_vecs[i]),
                            single_instance: rec.manifest.single_instance,
                            default_width: rec.manifest.default_size.map_or(0, |s| s.0),
                            default_height: rec.manifest.default_size.map_or(0, |s| s.1),
                            running: rec.running,
                            restarts: rec.restarts,
                        })
                        .collect();
                    let rep = AppsReply { apps: Array::new(&entries) };
                    return rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                        status_reply(reply, reply_caps, AppsRequest::ORDINAL, session_mgr::VERSION, Status::ReplyTooLarge)
                    });
                }
                ListWindowGeometryRequest::ORDINAL => {
                    if !(caller.has(scope::SESSION_OBSERVE) || caller.has(scope::SESSION_CONTROL)) {
                        return status_reply(
                            reply,
                            reply_caps,
                            ListWindowGeometryRequest::ORDINAL,
                            session_mgr::VERSION,
                            Status::PermissionDenied,
                        );
                    }
                    if let Err(e) = ListWindowGeometryRequest::decode_message(request, caps) {
                        return status_reply(reply, reply_caps, ListWindowGeometryRequest::ORDINAL, session_mgr::VERSION, refusal(e));
                    }
                    let geoms: Vec<WireWindowGeometry<'_>> = self
                        .core
                        .window_geometries()
                        .iter()
                        .map(|g| WireWindowGeometry {
                            app_id: g.app_id.as_str(),
                            x: g.x,
                            y: g.y,
                            width: g.width,
                            height: g.height,
                            tile: g.tile,
                        })
                        .collect();
                    let rep = ListWindowGeometryReply { geoms: Array::new(&geoms) };
                    return rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                        status_reply(reply, reply_caps, ListWindowGeometryRequest::ORDINAL, session_mgr::VERSION, Status::ReplyTooLarge)
                    });
                }
                _ => {}
            }
        }
        session_mgr::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
    }

    fn answer_notifications_rpc(
        &mut self,
        badge: u64,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.active_badge = badge;
        if let Ok(hdr) = Header::decode(request)
            && !hdr.reply
            && hdr.version == notif_proto::VERSION
            && hdr.ordinal == NotifListRequest::ORDINAL
        {
            if !caller.has(scope::NOTIFICATIONS_SHELL) {
                return status_reply(reply, reply_caps, NotifListRequest::ORDINAL, notif_proto::VERSION, Status::PermissionDenied);
            }
            if let Err(e) = NotifListRequest::decode_message(request, caps) {
                return status_reply(reply, reply_caps, NotifListRequest::ORDINAL, notif_proto::VERSION, refusal(e));
            }
            let act_vecs: Vec<Vec<&str>> =
                self.core.notifications().iter().map(|n| n.actions.iter().map(String::as_str).collect()).collect();
            let items: Vec<NotificationItem<'_>> = self
                .core
                .notifications()
                .iter()
                .enumerate()
                .map(|(i, n)| NotificationItem {
                    id: n.id,
                    app_id: n.app_id.as_str(),
                    title: n.title.as_str(),
                    body: n.body.as_str(),
                    actions: Array::new(&act_vecs[i]),
                    icon: n.icon.as_str(),
                    timestamp_s: n.timestamp_s,
                    read: n.read,
                })
                .collect();
            let rep = NotifListReply { items: Array::new(&items), dnd: self.core.prefs().dnd };
            return rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                status_reply(reply, reply_caps, NotifListRequest::ORDINAL, notif_proto::VERSION, Status::ReplyTooLarge)
            });
        }
        notif_proto::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
    }

    fn valid_soname(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 128
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
    }

    /// The library `soname` of one bundle, in the memory its programs share.
    fn read_library(&mut self, bundle: &[u8; PKG_DIGEST], soname: &str) -> Result<(mem::Memory, u64), pkg_loader::Error> {
        let opened = self.pkgstore.open(bundle).map_err(|_| pkg_loader::Error::NotFound)?;
        let mut root = dir::Client::<Channel, Handle>::from(Channel::owned_within(opened.root, SERVICE_CALL_LIMIT));
        let in_lib = root.open_dir("lib", DIR_RO_RIGHTS).ok().and_then(|lib| {
            let mut lib = dir::Client::<Channel, Handle>::from(Channel::owned_within(lib.dir, SERVICE_CALL_LIMIT));
            lib.open_file(soname, FILE_RO_RIGHTS).ok()
        });
        let opened = match in_lib {
            Some(f) => f,
            None => root.open_file(soname, FILE_RO_RIGHTS).map_err(|_| pkg_loader::Error::NotFound)?,
        };
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(opened.file, SERVICE_CALL_LIMIT));
        read_into_memory(&mut f).map_err(|why| {
            println!("sessiond: library {soname}: {why}");
            pkg_loader::Error::Io
        })
    }

    fn load_library_frame(&mut self, child_id: u64, soname: &str) -> Result<(u64, Handle), pkg_loader::Error> {
        if !Self::valid_soname(soname) {
            return Err(pkg_loader::Error::Invalid);
        }
        let Some(bundles) = self.loader_grants.get(&child_id).cloned() else {
            return Err(pkg_loader::Error::NotFound);
        };
        for bundle in bundles {
            let key = (bundle, String::from(soname));
            if !self.loader_frames.contains_key(&key) {
                match self.read_library(&bundle, soname) {
                    Ok(library) => self.loader_frames.insert(key.clone(), library),
                    Err(pkg_loader::Error::NotFound) => continue,
                    Err(e) => return Err(e),
                };
            }
            let Some((memory, len)) = self.loader_frames.get(&key) else { continue };
            let frame = derive_handle(memory.frame(), Rights(Rights::READ.0 | Rights::EXEC.0), 0).ok_or(pkg_loader::Error::Io)?;
            return Ok((*len, frame));
        }
        Err(pkg_loader::Error::NotFound)
    }

    /// Give back the libraries no running program may load: the last program
    /// of their bundle ended, or the bundle was replaced since.
    fn drop_unused_libraries(&mut self) {
        let Self { loader_frames, loader_grants, .. } = self;
        loader_frames.retain(|(bundle, _), _| loader_grants.values().any(|granted| granted.contains(bundle)));
    }

    fn answer_loader_rpc(
        &mut self,
        badge: u64,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
        self.active_badge = badge;
        let hdr = match Header::decode(request) {
            Ok(h) => h,
            Err(e) => return status_reply(reply, reply_caps, 0, pkg_loader::VERSION, refusal(e)),
        };
        if hdr.reply || hdr.version != pkg_loader::VERSION || hdr.ordinal != pkg_loader::LoadRequest::ORDINAL {
            return status_reply(reply, reply_caps, hdr.ordinal, pkg_loader::VERSION, Status::UnknownMethod);
        }
        if !caller.has(pkg_loader::scope::LOAD) {
            return status_reply(reply, reply_caps, hdr.ordinal, pkg_loader::VERSION, Status::PermissionDenied);
        }
        let req = match pkg_loader::LoadRequest::decode_message(request, caps) {
            Ok(r) => r,
            Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, pkg_loader::VERSION, refusal(e)),
        };
        let child_id = badge & CHILD_ID_MASK;
        match self.load_library_frame(child_id, req.soname) {
            Ok((len, frame)) => {
                let rep = pkg_loader::LoadReply { len, frame };
                rep.encode_message(reply, reply_caps)
                    .unwrap_or_else(|_| status_reply(reply, reply_caps, hdr.ordinal, pkg_loader::VERSION, Status::ReplyTooLarge))
            }
            Err(e) => encode_error_reply(reply, reply_caps, hdr.ordinal, pkg_loader::VERSION, &e)
                .unwrap_or_else(|_| status_reply(reply, reply_caps, hdr.ordinal, pkg_loader::VERSION, Status::ReplyTooLarge)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn answer_picker_rpc(
        &mut self,
        badge: u64,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
        parked: &mut Option<Parked>,
    ) -> usize {
        self.active_badge = badge;
        let caller_child_id = badge & CHILD_ID_MASK;
        if let Ok(hdr) = Header::decode(request)
            && !hdr.reply
            && hdr.version == picker_proto::VERSION
        {
            match hdr.ordinal {
                picker_proto::OpenFileRequest::ORDINAL => {
                    if !caller.has(scope::PICKER_OPEN) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::OpenFileRequest::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    let filters: Vec<String> = req.mime_types.iter().map(String::from).collect();
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::OpenFile,
                        picker::PickerMode::OpenSingle { mime_types: filters },
                        false,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                picker_proto::SaveFileRequest::ORDINAL => {
                    if !caller.has(scope::PICKER_SAVE) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::SaveFileRequest::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    if !valid_mime_type(req.mime_type) {
                        return encode_error_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, &picker_proto::Error::Invalid)
                            .unwrap_or(0);
                    }
                    let suggested = String::from(req.suggested_name);
                    let mime_type = String::from(req.mime_type);
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::SaveFile,
                        picker::PickerMode::Save { suggested_name: suggested, mime_type },
                        true,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                picker_proto::OpenFilesRequest::ORDINAL => {
                    if !caller.has(scope::PICKER_OPEN) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::OpenFilesRequest::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    let filters: Vec<String> = req.mime_types.iter().map(String::from).collect();
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::OpenFiles,
                        picker::PickerMode::OpenMulti { mime_types: filters, max_files: Some(4) },
                        false,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                picker_proto::OpenDirectoryRequest::ORDINAL => {
                    if !caller.has(scope::PICKER_OPEN) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    if let Err(e) = picker_proto::OpenDirectoryRequest::decode_message(request, caps) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e));
                    }
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::OpenDirectory,
                        picker::PickerMode::OpenDirectory,
                        false,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                picker_proto::OpenFilesSessionRequest::ORDINAL => {
                    if !caller.has(scope::PICKER_OPEN) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::OpenFilesSessionRequest::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    let filters: Vec<String> = req.mime_types.iter().map(String::from).collect();
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::OpenFilesSession,
                        picker::PickerMode::OpenMulti { mime_types: filters, max_files: None },
                        false,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                picker_proto::NextPickedFileRequest::ORDINAL => {
                    if !caller.has(scope::PICKER_OPEN) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::NextPickedFileRequest::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    let Some(pos) = self.picked_sessions.iter().position(|s| s.id == req.session && s.caller_child_id == caller_child_id)
                    else {
                        return encode_error_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, &picker_proto::Error::Invalid)
                            .unwrap_or(0);
                    };
                    let popped = self.picked_sessions[pos].files.pop_front();
                    let remaining = self.picked_sessions[pos].files.len() as u32;
                    if remaining == 0 {
                        self.picked_sessions.swap_remove(pos);
                    }
                    return match popped {
                        Some((file, name)) => {
                            let rep = picker_proto::NextPickedFileReply { file, name: name.as_str(), remaining };
                            rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                                status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::ReplyTooLarge)
                            })
                        }
                        None => encode_error_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, &picker_proto::Error::Invalid)
                            .unwrap_or(0),
                    };
                }
                picker_proto::RequestScreencastRequest::ORDINAL => {
                    if !caller.has(scope::PICKER_SCREENCAST) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::RequestScreencastRequest::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    if !req.include_outputs && !req.include_windows {
                        return encode_error_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, &picker_proto::Error::Invalid)
                            .unwrap_or(0);
                    }
                    let mut targets: Vec<picker::ScreencastTarget> = Vec::new();
                    if req.include_outputs
                        && let Ok(disp) = self.compositor.displays_v2()
                    {
                        for (idx, d) in disp.displays.iter().enumerate() {
                            targets.push(picker::ScreencastTarget {
                                is_output: true,
                                target_id: d.id,
                                label: format!("Display {} ({}x{})", idx + 1, d.width, d.height),
                                detail: String::from("Screen"),
                            });
                        }
                    }
                    if req.include_windows
                        && let Ok(wins) = self.compositor.windows()
                    {
                        for w in wins.windows.iter() {
                            targets.push(picker::ScreencastTarget {
                                is_output: false,
                                target_id: w.surface_id,
                                label: if w.title.is_empty() { String::from(w.app_id) } else { String::from(w.title) },
                                detail: format!("Window ({})", w.app_id),
                            });
                        }
                    }
                    let requester_app = self.caller_app_id(badge);
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::RequestScreencast,
                        picker::PickerMode::Screencast { requester_app, targets },
                        false,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                picker_proto::OpenFileV2Request::ORDINAL => {
                    if !caller.has(scope::PICKER_OPEN) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::OpenFileV2Request::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    if req.meta.initial_dir.contains("..") {
                        return encode_error_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, &picker_proto::Error::Invalid)
                            .unwrap_or(0);
                    }
                    let mime_types: Vec<String> = req.mime_types.iter().map(String::from).collect();
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::OpenFileV2,
                        picker::PickerMode::OpenSingle { mime_types },
                        false,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                picker_proto::SaveFileV2Request::ORDINAL => {
                    if !caller.has(scope::PICKER_SAVE) {
                        return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, Status::PermissionDenied);
                    }
                    let req = match picker_proto::SaveFileV2Request::decode_message(request, caps) {
                        Ok(r) => r,
                        Err(e) => return status_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, refusal(e)),
                    };
                    if req.meta.initial_dir.contains("..") {
                        return encode_error_reply(reply, reply_caps, hdr.ordinal, picker_proto::VERSION, &picker_proto::Error::Invalid)
                            .unwrap_or(0);
                    }
                    let suggested_name =
                        if req.suggested_name.is_empty() { String::from("untitled.txt") } else { String::from(req.suggested_name) };
                    let mime_type = String::from(req.mime_type);
                    return self.start_async_picker(
                        badge,
                        caller_child_id,
                        PendingPickerKind::SaveFileV2,
                        picker::PickerMode::Save { suggested_name, mime_type },
                        true,
                        hdr.ordinal,
                        reply,
                        reply_caps,
                        parked,
                    );
                }
                _ => {}
            }
        }
        picker_proto::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
    }

    #[allow(clippy::too_many_arguments)]
    fn start_async_picker(
        &mut self,
        badge: u64,
        caller_child_id: u64,
        kind: PendingPickerKind,
        mode: picker::PickerMode,
        write: bool,
        ordinal: u32,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
        parked: &mut Option<Parked>,
    ) -> usize {
        if self.core.state() != State::Active {
            return encode_error_reply(reply, reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Unavailable).unwrap_or(0);
        }
        if self.pending_picker.is_some() {
            // Queue concurrent per-caller picker requests (bounded to 8 globally, max 1 per caller).
            let already = self.pending_picker.as_ref().is_some_and(|p| p.caller_child_id == caller_child_id && caller_child_id != 0)
                || self.queued_pickers.iter().any(|q| q.caller_child_id == caller_child_id && caller_child_id != 0);
            if already || self.queued_pickers.len() >= 8 {
                return encode_error_reply(reply, reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Unavailable)
                    .unwrap_or(0);
            }
            let Some(token) = parked.take() else {
                return encode_error_reply(reply, reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Unavailable)
                    .unwrap_or(0);
            };
            self.queued_pickers.push_back(QueuedPicker { parked: token, caller_badge: badge, caller_child_id, kind, mode, write });
            return 0;
        }
        let home_handle = if matches!(kind, PendingPickerKind::RequestScreencast) {
            None
        } else {
            match self.open_user_home(write) {
                Some(h) => Some(h),
                None => {
                    return encode_error_reply(reply, reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Unavailable)
                        .unwrap_or(0);
                }
            }
        };
        let modal = match picker::ActivePicker::open(
            COMPOSITOR,
            home_handle,
            mode,
            self.core.prefs().dark_theme,
            self.core.prefs().accent,
            SERVICE_CALL_LIMIT,
        ) {
            Ok(m) => m,
            Err(e) => return encode_error_reply(reply, reply_caps, ordinal, picker_proto::VERSION, &e).unwrap_or(0),
        };
        let Some(token) = parked.take() else {
            return encode_error_reply(reply, reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Unavailable).unwrap_or(0);
        };
        self.pending_picker = Some(PendingPicker { parked: token, caller_badge: badge, caller_child_id, kind, modal });
        0
    }

    fn cancel_queued_pickers_for(&mut self, child_id: u64, err: picker_proto::Error) {
        let mut i = 0;
        while i < self.queued_pickers.len() {
            if child_id == 0 || self.queued_pickers[i].caller_child_id == child_id {
                if let Some(q) = self.queued_pickers.remove(i) {
                    let ordinal = Self::picker_ordinal(q.kind);
                    let mut reply = [0u8; 64];
                    let mut reply_caps = CapList::new();
                    let n = encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &err).unwrap_or(0);
                    q.parked.answer(&reply[..n], reply_caps);
                }
            } else {
                i += 1;
            }
        }
    }

    fn promote_next_picker(&mut self) {
        while self.pending_picker.is_none()
            && self.core.state() == State::Active
            && let Some(next) = self.queued_pickers.pop_front()
        {
            if !next.parked.waiting() {
                continue;
            }
            let home_handle = if matches!(next.kind, PendingPickerKind::RequestScreencast) {
                None
            } else {
                match self.open_user_home(next.write) {
                    Some(h) => Some(h),
                    None => {
                        let ordinal = Self::picker_ordinal(next.kind);
                        let mut reply = [0u8; 64];
                        let mut reply_caps = CapList::new();
                        let n = encode_error_reply(
                            &mut reply,
                            &mut reply_caps,
                            ordinal,
                            picker_proto::VERSION,
                            &picker_proto::Error::Unavailable,
                        )
                        .unwrap_or(0);
                        next.parked.answer(&reply[..n], reply_caps);
                        continue;
                    }
                }
            };
            match picker::ActivePicker::open(
                COMPOSITOR,
                home_handle,
                next.mode,
                self.core.prefs().dark_theme,
                self.core.prefs().accent,
                SERVICE_CALL_LIMIT,
            ) {
                Ok(modal) => {
                    self.pending_picker = Some(PendingPicker {
                        parked: next.parked,
                        caller_badge: next.caller_badge,
                        caller_child_id: next.caller_child_id,
                        kind: next.kind,
                        modal,
                    });
                }
                Err(e) => {
                    let ordinal = Self::picker_ordinal(next.kind);
                    let mut reply = [0u8; 64];
                    let mut reply_caps = CapList::new();
                    let n = encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &e).unwrap_or(0);
                    next.parked.answer(&reply[..n], reply_caps);
                }
            }
        }
    }

    fn cancel_pending_picker(&mut self, err: picker_proto::Error) {
        if let Some(pending) = self.pending_picker.take() {
            let ordinal = Self::picker_ordinal(pending.kind);
            let mut reply = [0u8; 64];
            let mut reply_caps = CapList::new();
            let n = encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &err).unwrap_or(0);
            pending.parked.answer(&reply[..n], reply_caps);
        }
        if self.core.state() != State::Active {
            self.cancel_queued_pickers_for(0, err);
        } else {
            self.promote_next_picker();
        }
    }

    const fn picker_ordinal(kind: PendingPickerKind) -> u32 {
        match kind {
            PendingPickerKind::OpenFile => picker_proto::OpenFileRequest::ORDINAL,
            PendingPickerKind::SaveFile => picker_proto::SaveFileRequest::ORDINAL,
            PendingPickerKind::OpenFiles => picker_proto::OpenFilesRequest::ORDINAL,
            PendingPickerKind::OpenDirectory => picker_proto::OpenDirectoryRequest::ORDINAL,
            PendingPickerKind::OpenFilesSession => picker_proto::OpenFilesSessionRequest::ORDINAL,
            PendingPickerKind::RequestScreencast => picker_proto::RequestScreencastRequest::ORDINAL,
            PendingPickerKind::OpenFileV2 => picker_proto::OpenFileV2Request::ORDINAL,
            PendingPickerKind::SaveFileV2 => picker_proto::SaveFileV2Request::ORDINAL,
        }
    }

    /// Drive the active non-blocking Picker overlay when `SIG_PICKER_EVENTS` arrives.
    fn step_active_picker(&mut self) {
        let outcome = match self.pending_picker.as_mut() {
            Some(p) => {
                if !p.parked.waiting() {
                    picker::PickerOutcome::Cancelled
                } else {
                    p.modal.poll()
                }
            }
            None => return,
        };
        if matches!(outcome, picker::PickerOutcome::Pending) {
            return;
        }
        let Some(pending) = self.pending_picker.take() else {
            return;
        };
        // Drop `modal` before replying so the trusted overlay closes immediately.
        drop(pending.modal);
        let ordinal = Self::picker_ordinal(pending.kind);
        let mut reply = vec![0u8; MAX_MESSAGE];
        let mut reply_caps = CapList::new();

        let n = match (pending.kind, outcome) {
            (PendingPickerKind::OpenFile | PendingPickerKind::OpenFileV2, picker::PickerOutcome::Files(mut files)) => {
                if let Some((file, name)) = files.drain(..).next() {
                    if pending.kind == PendingPickerKind::OpenFileV2 {
                        let rep = picker_proto::OpenFileV2Reply { file, name: name.as_str() };
                        rep.encode_message(&mut reply, &mut reply_caps).unwrap_or_else(|_| {
                            status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge)
                        })
                    } else {
                        let rep = picker_proto::OpenFileReply { file, name: name.as_str() };
                        rep.encode_message(&mut reply, &mut reply_caps).unwrap_or_else(|_| {
                            status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge)
                        })
                    }
                } else {
                    encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Cancelled)
                        .unwrap_or(0)
                }
            }
            (PendingPickerKind::SaveFile | PendingPickerKind::SaveFileV2, picker::PickerOutcome::Files(mut files)) => {
                if let Some((file, name)) = files.drain(..).next() {
                    if pending.kind == PendingPickerKind::SaveFileV2 {
                        let rep = picker_proto::SaveFileV2Reply { file, name: name.as_str() };
                        rep.encode_message(&mut reply, &mut reply_caps).unwrap_or_else(|_| {
                            status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge)
                        })
                    } else {
                        let rep = picker_proto::SaveFileReply { file, name: name.as_str() };
                        rep.encode_message(&mut reply, &mut reply_caps).unwrap_or_else(|_| {
                            status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge)
                        })
                    }
                } else {
                    encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Cancelled)
                        .unwrap_or(0)
                }
            }
            (PendingPickerKind::OpenFiles, picker::PickerOutcome::Files(files)) => {
                let mut handles: Vec<Handle> = Vec::new();
                let mut owned_names: Vec<String> = Vec::new();
                for (h, n) in files.into_iter().take(4) {
                    handles.push(h);
                    owned_names.push(n);
                }
                let mut h_iter = handles.into_iter();
                let name_refs: Vec<&str> = owned_names.iter().map(String::as_str).collect();
                let rep = picker_proto::OpenFilesReply {
                    file0: h_iter.next(),
                    file1: h_iter.next(),
                    file2: h_iter.next(),
                    file3: h_iter.next(),
                    names: Array::new(&name_refs),
                };
                rep.encode_message(&mut reply, &mut reply_caps)
                    .unwrap_or_else(|_| status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge))
            }
            (PendingPickerKind::OpenDirectory, picker::PickerOutcome::Directory(dir, name)) => {
                let rep = picker_proto::OpenDirectoryReply { dir, name: name.as_str() };
                rep.encode_message(&mut reply, &mut reply_caps)
                    .unwrap_or_else(|_| status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge))
            }
            (PendingPickerKind::OpenFilesSession, picker::PickerOutcome::Files(files)) => {
                if files.is_empty() {
                    encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Cancelled)
                        .unwrap_or(0)
                } else {
                    if self.picked_sessions.len() >= 8 {
                        self.picked_sessions.remove(0);
                    }
                    let session_id = self.next_picked_session_id;
                    self.next_picked_session_id = self.next_picked_session_id.wrapping_add(1).max(1);
                    let count = files.len() as u32;
                    let queue: VecDeque<(Handle, String)> = files.into_iter().collect();
                    self.picked_sessions.push(PickedSession { id: session_id, caller_child_id: pending.caller_child_id, files: queue });
                    let rep = picker_proto::OpenFilesSessionReply { session: session_id, count };
                    rep.encode_message(&mut reply, &mut reply_caps).unwrap_or_else(|_| {
                        status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge)
                    })
                }
            }
            (PendingPickerKind::RequestScreencast, picker::PickerOutcome::Screencast { is_output, target_id, label }) => {
                match self.mint_screencast_grant(pending.caller_badge, pending.caller_child_id, is_output, target_id, &label) {
                    Ok((stream, grant_id)) => {
                        let rep = picker_proto::RequestScreencastReply { stream, label: label.as_str(), grant_id };
                        rep.encode_message(&mut reply, &mut reply_caps).unwrap_or_else(|_| {
                            status_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, Status::ReplyTooLarge)
                        })
                    }
                    Err(e) => encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &e).unwrap_or(0),
                }
            }
            (_, picker::PickerOutcome::Unavailable) => {
                encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Unavailable)
                    .unwrap_or(0)
            }
            _ => encode_error_reply(&mut reply, &mut reply_caps, ordinal, picker_proto::VERSION, &picker_proto::Error::Cancelled)
                .unwrap_or(0),
        };
        pending.parked.answer(&reply[..n], reply_caps);
        self.promote_next_picker();
    }

    /// Mint an O(1)-revocable `silica.ui.Screencast` capability bound to a Capability Shield grant.
    /// Revoking the grant in Capability Shield revokes `watch_gate` -> kernel `CapNotice` fires
    /// `SIG_SURFACE_GONE` in `compositor` -> immediate O(1) stream teardown.
    fn mint_screencast_grant(
        &mut self,
        caller_badge: u64,
        caller_child_id: u64,
        is_output: bool,
        target_id: u32,
        label: &str,
    ) -> Result<(Handle, u64), picker_proto::Error> {
        let watch_obj = OwnedObject::new(ObjectType::Notification, 0).map_err(|_| picker_proto::Error::Unavailable)?;
        let watch_gate = derive_handle(watch_obj.cap(), Rights::WRITE, 0).ok_or(picker_proto::Error::Unavailable)?;
        let watch_for_comp = derive_handle(watch_gate.cap(), Rights::WRITE, 0).ok_or(picker_proto::Error::Unavailable)?;
        let (target_surface_id, output_id) = if is_output { (0u32, target_id) } else { (target_id, 0u32) };
        let opened =
            self.compositor.open_screencast(target_surface_id, output_id, watch_for_comp).map_err(|_| picker_proto::Error::Unavailable)?;

        let app_id = self.caller_app_id(caller_badge);
        let scope_label = format!("Screen sharing: {label}");
        let entry = self.core.add_runtime_grant(&app_id, scope_label);
        let grant_id = entry.grant_id;
        let live = LiveGrant { grant_id, gates: vec![watch_gate] };
        if let Some(app) = self.running.iter_mut().find(|r| r.child_id == caller_child_id) {
            app.grants.push(live);
            self.runtime_grant_objects.push((grant_id, watch_obj));
        } else {
            self.standalone_grants.push((live, watch_obj));
        }
        self.notify_pref_watchers();
        self.sync_privacy_indicators();
        Ok((opened.stream, grant_id))
    }

    fn handle_signals(&mut self, bits: u64) {
        if bits & silica_rt::END != 0 {
            self.shutdown();
        }
        if bits & SIG_COMPOSITOR_RESTART != 0 {
            self.handle_compositor_restarted();
        }
        if bits & SIG_DEVMGR_RESTART != 0 {
            self.watch_tpm();
            self.refresh_hardware_facts();
            self.notify_pref_watchers();
        }
        if bits & SIG_TPM_CHANGED != 0 {
            self.refresh_hardware_facts();
            self.notify_pref_watchers();
        }
        if bits & SIG_PKGSTORE_RESTART != 0 {
            self.watch_pkgstore();
            self.discover_pkg_apps();
        }
        if bits & SIG_PKGSTORE_CHANGED != 0 {
            self.discover_pkg_apps();
        }
        if bits & SIG_FSD_RESTART != 0 {
            self.watch_fs();
            if !self.core.is_configured() && self.try_load_credential() {
                self.notify_pref_watchers();
            }
        }
        if bits & SIG_FS_CHANGED != 0 && !self.core.is_configured() && self.try_load_credential() {
            self.notify_pref_watchers();
        }
        if bits & SIG_LOW_MEM != 0 {
            self.evict_unused_prepared();
        }
        if bits & SIG_WAKELOCK_GONE != 0
            && self.power.settle(|(holder, _)| sys::inspect_slot(slots::SPACE, holder.cap().0).ok().flatten().is_some())
        {
            self.power.notify_watchers(|w| sys::signal(w.cap()).is_ok());
        }
        if bits & picker::SIG_PICKER_EVENTS != 0 {
            self.step_active_picker();
        }
    }

    fn shutdown(&mut self) -> ! {
        self.cancel_pending_picker(picker_proto::Error::Cancelled);
        self.picked_sessions.clear();
        self.save_preferences();
        self.revoke_home_gates();
        for (live, _obj) in self.standalone_grants.drain(..) {
            live.revoke_now();
        }
        for mut app in self.running.drain(..) {
            app.revoke_all_grants();
            let _ = app.child.destroy();
        }
        silica_rt::exit(0)
    }
}

impl session_mgr::Server<Handle> for SessionService {
    fn status<'a>(&'a mut self) -> StatusReply<'a> {
        StatusReply {
            status: SessionStatus {
                state: self.core.state(),
                user: self.core.user(),
                dark_theme: self.core.dark_theme(),
                tpm_verified: self.core.tpm_verified(),
                compositor_restarts: self.core.compositor_restarts(),
                apps: Array::new(&[]),
            },
        }
    }

    fn login<'a>(&'a mut self, user: &'a str, passphrase: &'a str) -> Result<LoginReply, Error> {
        self.login_inner(user, passphrase)?;
        Ok(LoginReply {})
    }

    fn lock(&mut self) -> Result<LockReply, Error> {
        self.enter_locked_state();
        Ok(LockReply {})
    }

    fn launch<'a>(&'a mut self, app_id: &'a str) -> Result<LaunchReply, Error> {
        self.launch_inner(app_id, &[])?;
        Ok(LaunchReply {})
    }

    fn list_grants<'a>(&'a mut self) -> ListGrantsReply<'a> {
        self.listed_grants.clear();
        ListGrantsReply { grants: Array::new(&self.listed_grants) }
    }

    fn revoke_grant(&mut self, grant_id: u64) -> Result<RevokeGrantReply, Error> {
        self.revoke_grant_inner(grant_id)?;
        Ok(RevokeGrantReply {})
    }

    fn set_theme(&mut self, dark_theme: bool) -> Result<SetThemeReply, Error> {
        self.apply_theme(dark_theme);
        Ok(SetThemeReply {})
    }

    fn credential_status<'a>(&'a mut self) -> CredentialStatusReply<'a> {
        if !self.core.is_configured() {
            let _ = self.try_load_credential();
        }
        CredentialStatusReply { configured: self.core.is_configured(), user: self.core.credential_user() }
    }

    fn set_credentials<'a>(
        &'a mut self,
        user: &'a str,
        current_passphrase: &'a str,
        new_passphrase: &'a str,
    ) -> Result<SetCredentialsReply, Error> {
        self.set_credentials_inner(user, current_passphrase, new_passphrase)?;
        Ok(SetCredentialsReply {})
    }

    fn get_preferences<'a>(&'a mut self) -> GetPreferencesReply<'a> {
        // Handled directly in `answer_session_rpc` for borrowed `dock_pins`.
        GetPreferencesReply {
            prefs: WirePreferences {
                dark_theme: self.core.prefs().dark_theme,
                accent: self.core.prefs().accent,
                wallpaper: "",
                dock_pins: Array::new(&[]),
                dock_size: self.core.prefs().dock_size,
                dock_magnify: self.core.prefs().dock_magnify,
                dock_autohide: self.core.prefs().dock_autohide,
                scale_pct: self.core.prefs().scale_pct,
                timezone: "UTC",
                locale: "en-US",
                keyboard_layout: "us",
                key_repeat_delay_ms: self.core.prefs().key_repeat_delay_ms,
                key_repeat_rate_hz: self.core.prefs().key_repeat_rate_hz,
                pointer_speed: self.core.prefs().pointer_speed,
                natural_scroll: self.core.prefs().natural_scroll,
                reduce_transparency: self.core.prefs().reduce_transparency,
                reduce_motion: self.core.prefs().reduce_motion,
                increase_contrast: self.core.prefs().increase_contrast,
                text_scale_pct: self.core.prefs().text_scale_pct,
                dnd: self.core.prefs().dnd,
            },
        }
    }

    fn set_preferences<'a>(&'a mut self, prefs: WirePreferences<'a>) -> Result<SetPreferencesReply, Error> {
        let owned = PreferencesState {
            dark_theme: prefs.dark_theme,
            accent: prefs.accent,
            wallpaper: String::from(prefs.wallpaper),
            dock_pins: prefs.dock_pins.iter().map(String::from).collect(),
            dock_size: prefs.dock_size,
            dock_magnify: prefs.dock_magnify,
            dock_autohide: prefs.dock_autohide,
            scale_pct: prefs.scale_pct,
            timezone: String::from(prefs.timezone),
            locale: String::from(prefs.locale),
            keyboard_layout: String::from(prefs.keyboard_layout),
            key_repeat_delay_ms: prefs.key_repeat_delay_ms,
            key_repeat_rate_hz: prefs.key_repeat_rate_hz,
            pointer_speed: prefs.pointer_speed,
            natural_scroll: prefs.natural_scroll,
            reduce_transparency: prefs.reduce_transparency,
            reduce_motion: prefs.reduce_motion,
            increase_contrast: prefs.increase_contrast,
            text_scale_pct: prefs.text_scale_pct,
            dnd: prefs.dnd,
        };
        self.core.set_prefs(owned);
        self.sync_prefs_to_compositor();
        self.save_preferences();
        self.notify_pref_watchers();
        Ok(SetPreferencesReply {})
    }

    fn watch_preferences(&mut self, note: Handle) -> Result<WatchPreferencesReply, Error> {
        let info = sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0) {
            return Err(Error::BadCredentials);
        }
        let caller_key = self.active_badge & 0xFFFF_FFFF;
        if let Some((_, existing)) = self.pref_watchers.iter_mut().find(|(k, _)| *k == caller_key) {
            *existing = note;
        } else {
            if self.pref_watchers.len() >= 16 {
                self.pref_watchers.remove(0);
            }
            self.pref_watchers.push((caller_key, note));
        }
        Ok(WatchPreferencesReply {})
    }

    fn power(&mut self, action: PowerAction) -> Result<PowerReply, Error> {
        self.power_inner(action)?;
        Ok(PowerReply {})
    }

    fn apps<'a>(&'a mut self) -> AppsReply<'a> {
        AppsReply { apps: Array::new(&[]) }
    }

    fn launch_with_args<'a>(&'a mut self, app_id: &'a str, args: Array<'a, &'a str>) -> Result<LaunchWithArgsReply, Error> {
        let slice: Vec<&str> = args.iter().collect();
        self.launch_inner(app_id, &slice)?;
        Ok(LaunchWithArgsReply {})
    }

    fn open<'a>(&'a mut self, file: Handle, name: &'a str, mime_type: &'a str) -> Result<OpenReply, Error> {
        self.open_document_inner(file, name, mime_type)?;
        Ok(OpenReply {})
    }

    fn force_quit<'a>(&'a mut self, app_id: &'a str) -> Result<ForceQuitReply, Error> {
        self.force_quit_inner(app_id)?;
        Ok(ForceQuitReply {})
    }

    fn set_window_geometry<'a>(&'a mut self, geom: WireWindowGeometry<'a>) -> Result<SetWindowGeometryReply, Error> {
        let rec = WindowGeomRecord {
            app_id: String::from(geom.app_id),
            x: geom.x,
            y: geom.y,
            width: geom.width,
            height: geom.height,
            tile: geom.tile,
        };
        if !self.core.set_window_geometry(rec) {
            return Err(Error::UnknownApp);
        }
        Ok(SetWindowGeometryReply {})
    }

    fn list_window_geometry<'a>(&'a mut self) -> ListWindowGeometryReply<'a> {
        ListWindowGeometryReply { geoms: Array::new(&[]) }
    }

    fn open_notifications(&mut self) -> Result<OpenNotificationsReply<Handle>, Error> {
        let badge = BADGE_NOTIFY | (scope::NOTIFICATIONS_SHELL << scope::SHIFT);
        let h = derive_handle(ENDPOINT, call_rights(), badge).ok_or(Error::SpawnFailed)?;
        Ok(OpenNotificationsReply { notifications: h })
    }

    fn select_mode(&mut self, output: u32, width: u32, height: u32) -> Result<session_mgr::SelectModeReply, Error> {
        if self.core.state() != State::Active {
            return Err(Error::Locked);
        }
        self.compositor.select_mode(output, width, height).map_err(|_| Error::UnsupportedMode)?;
        Ok(session_mgr::SelectModeReply {})
    }
    fn open_home(&mut self) -> Result<OpenHomeReply<Handle>, Error> {
        if self.core.state() != State::Active {
            return Err(Error::Locked);
        }
        let home_h = self.open_user_home(false).ok_or(Error::SpawnFailed)?;
        let gate = derive_handle(home_h.cap(), call_rights(), 0).ok_or(Error::SpawnFailed)?;
        let lent = derive_handle(gate.cap(), call_rights(), 0).ok_or(Error::SpawnFailed)?;
        self.home_gates.push((gate, home_h));
        Ok(OpenHomeReply { home: lent })
    }
}

impl notif_proto::Server<Handle> for SessionService {
    fn post<'a>(
        &'a mut self,
        title: &'a str,
        body: &'a str,
        actions: Array<'a, &'a str>,
        icon: &'a str,
    ) -> Result<notif_proto::PostReply, notif_proto::Error> {
        let app_id = self.caller_app_id(self.active_badge);
        let acts: Vec<String> = actions.iter().map(String::from).collect();
        let ts = silica_rt::time::now().map_or(silica_rt::clock().now() / 1_000_000_000, |w| w.ns / 1_000_000_000);
        let id = self.core.post_notification(&app_id, title, body, acts, icon, ts).map_err(|_| notif_proto::Error::Invalid)?;
        self.notify_notif_watchers();
        Ok(notif_proto::PostReply { id })
    }

    fn dismiss(&mut self, id: u64) -> Result<notif_proto::DismissReply, notif_proto::Error> {
        let is_shell = scope::has(self.active_badge, scope::NOTIFICATIONS_SHELL);
        let only_app = (!is_shell).then(|| self.caller_app_id(self.active_badge));
        let owner_app = self.core.notifications().iter().find(|n| n.id == id).map(|n| n.app_id.clone());
        if !self.core.dismiss_notification(id, only_app.as_deref()) {
            return Err(notif_proto::Error::UnknownId);
        }
        if let Some(app_id) = owner_app {
            self.emit_notif_event(&app_id, id, 2, 0);
        }
        self.notify_notif_watchers();
        Ok(notif_proto::DismissReply {})
    }

    fn list<'a>(&'a mut self) -> NotifListReply<'a> {
        NotifListReply { items: Array::new(&[]), dnd: self.core.prefs().dnd }
    }

    fn watch(&mut self, note: Handle) -> Result<notif_proto::WatchReply, notif_proto::Error> {
        let info = sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0) {
            return Err(notif_proto::Error::Invalid);
        }
        let caller_key = self.active_badge & 0xFFFF_FFFF;
        if let Some((_, existing)) = self.notif_watchers.iter_mut().find(|(k, _)| *k == caller_key) {
            *existing = note;
        } else {
            if self.notif_watchers.len() >= 8 {
                return Err(notif_proto::Error::TooMany);
            }
            self.notif_watchers.push((caller_key, note));
        }
        Ok(notif_proto::WatchReply {})
    }

    fn respond(&mut self, id: u64, action_index: u32) -> Result<notif_proto::RespondReply, notif_proto::Error> {
        let item = self.core.respond_notification(id, action_index).ok_or(notif_proto::Error::UnknownId)?;
        self.emit_notif_event(&item.app_id, id, 1, action_index);
        self.notify_notif_watchers();
        Ok(notif_proto::RespondReply {})
    }

    fn set_dnd(&mut self, enabled: bool) -> notif_proto::SetDndReply {
        self.core.set_dnd(enabled);
        self.save_preferences();
        self.notify_notif_watchers();
        self.notify_pref_watchers();
        notif_proto::SetDndReply {}
    }

    fn watch_events(&mut self, ring: Handle, note: Handle) -> Result<notif_proto::WatchEventsReply, notif_proto::Error> {
        let rinfo = sys::inspect_slot(slots::SPACE, ring.cap().0).ok().flatten();
        let ninfo = sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten();
        let Some(r) = rinfo.filter(|s| s.ty == ObjectType::Frame && s.bits >= 12 && s.rights.has(Rights::WRITE)) else {
            return Err(notif_proto::Error::Invalid);
        };
        if !ninfo.is_some_and(|s| s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE)) {
            return Err(notif_proto::Error::Invalid);
        }
        let lent = mem::Lent::map(ring.cap(), r.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).map_err(|_| notif_proto::Error::Invalid)?;
        let app_id = self.caller_app_id(self.active_badge);
        if let Some(existing) = self.notif_event_watchers.iter_mut().find(|(a, _, _, _)| a == &app_id) {
            existing.1 = lent;
            existing.2 = note;
            existing.3 = 0;
        } else {
            if self.notif_event_watchers.len() >= 16 {
                return Err(notif_proto::Error::TooMany);
            }
            self.notif_event_watchers.push((app_id, lent, note, 0));
        }
        Ok(notif_proto::WatchEventsReply {})
    }
}

impl power_proto::Server<Handle> for SessionService {
    fn status(&mut self) -> Result<power_proto::StatusReply, power_proto::Error> {
        let status = self.power.status(|(holder, _)| sys::inspect_slot(slots::SPACE, holder.cap().0).ok().flatten().is_some());
        Ok(power_proto::StatusReply { status })
    }

    fn watch(&mut self, note: Handle) -> Result<power_proto::WatchReply, power_proto::Error> {
        let info = sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification && s.rights.has(Rights::WRITE)) {
            return Err(power_proto::Error::Invalid);
        }
        self.power.watch(note, |h| sys::inspect_slot(slots::SPACE, h.cap().0).ok().flatten().is_some())?;
        Ok(power_proto::WatchReply {})
    }

    fn acquire_wakelock(
        &mut self,
        kind: power_proto::WakeKind,
        holder: Handle,
    ) -> Result<power_proto::AcquireWakelockReply, power_proto::Error> {
        let info = sys::inspect_slot(slots::SPACE, holder.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification) {
            return Err(power_proto::Error::Invalid);
        }
        let notice_slot = free_slot().ok_or(power_proto::Error::NoRoom)?;
        let notice = Handle::new(Cap(notice_slot));
        sys::cap_notice(holder.cap(), slots::EVENTS, notice.cap(), SIG_WAKELOCK_GONE).map_err(|_| power_proto::Error::NoRoom)?;
        let lock_id = self.power.acquire_wakelock(
            kind,
            (holder, notice),
            |(h, _)| sys::inspect_slot(slots::SPACE, h.cap().0).ok().flatten().is_some(),
            |w| sys::signal(w.cap()).is_ok(),
        )?;
        Ok(power_proto::AcquireWakelockReply { lock_id })
    }
}

impl picker_proto::Server<Handle> for SessionService {
    fn open_file<'a>(
        &'a mut self,
        _mime_types: Array<'a, &'a str>,
    ) -> Result<picker_proto::OpenFileReply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn save_file<'a>(
        &'a mut self,
        _suggested_name: &'a str,
        _mime_type: &'a str,
    ) -> Result<picker_proto::SaveFileReply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn open_files<'a>(
        &'a mut self,
        _mime_types: Array<'a, &'a str>,
    ) -> Result<picker_proto::OpenFilesReply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn open_directory<'a>(&'a mut self) -> Result<picker_proto::OpenDirectoryReply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn open_files_session<'a>(
        &'a mut self,
        _mime_types: Array<'a, &'a str>,
    ) -> Result<picker_proto::OpenFilesSessionReply, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn next_picked_file<'a>(&'a mut self, _session: u32) -> Result<picker_proto::NextPickedFileReply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn request_screencast<'a>(
        &'a mut self,
        _include_outputs: bool,
        _include_windows: bool,
    ) -> Result<picker_proto::RequestScreencastReply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn open_file_v2<'a>(
        &'a mut self,
        _meta: picker_proto::DialogMeta<'a>,
        _mime_types: Array<'a, &'a str>,
    ) -> Result<picker_proto::OpenFileV2Reply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }

    fn save_file_v2<'a>(
        &'a mut self,
        _meta: picker_proto::DialogMeta<'a>,
        _suggested_name: &'a str,
        _mime_type: &'a str,
        _atomic_replace: bool,
    ) -> Result<picker_proto::SaveFileV2Reply<'a, Handle>, picker_proto::Error> {
        Err(picker_proto::Error::Unavailable)
    }
}

impl pressure_proto::Server<Handle> for SessionService {
    fn level(&mut self) -> Result<pressure_proto::LevelReply, pressure_proto::Error> {
        let free = mem::available();
        let total = self.initial_mem_bytes.max(free);
        let level = self.pressure.effective_level(free, total);
        Ok(pressure_proto::LevelReply { level, free_bytes: free, total_bytes: total })
    }

    fn subscribe(&mut self, note: Handle) -> Result<pressure_proto::SubscribeReply, pressure_proto::Error> {
        let info = sys::inspect_slot(slots::SPACE, note.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0) {
            return Err(pressure_proto::Error::Invalid);
        }
        self.pressure.subscribe(note, |h| sys::inspect_slot(slots::SPACE, h.cap().0).ok().flatten().is_some())?;
        Ok(pressure_proto::SubscribeReply {})
    }

    fn acquire_lease(
        &mut self,
        bits: u8,
        reclaim_note: Handle,
    ) -> Result<pressure_proto::AcquireLeaseReply<Handle>, pressure_proto::Error> {
        let info = sys::inspect_slot(slots::SPACE, reclaim_note.cap().0).ok().flatten();
        if !info.is_some_and(|s| s.ty == ObjectType::Notification && (s.rights.0 & Rights::WRITE.0) != 0) {
            return Err(pressure_proto::Error::Invalid);
        }
        let caller_id = self.active_badge & CHILD_ID_MASK;
        self.pressure.validate_lease_request(caller_id, bits)?;
        let (obj, untyped) = mem::UntypedLease::prepare(bits).map_err(|_| pressure_proto::Error::NoMemory)?;
        // Account for the actual parent allocation and any CSpace growth.
        // A new cache must leave enough headroom to avoid immediate reclaim.
        let free = mem::available();
        if self.pressure.effective_level(free, self.initial_mem_bytes.max(free)) != pressure_proto::Level::Normal {
            drop(untyped);
            return Err(pressure_proto::Error::NoMemory);
        }
        let lease_id = self.pressure.insert_lease(caller_id, bits, reclaim_note, obj);
        Ok(pressure_proto::AcquireLeaseReply { lease_id, untyped })
    }

    fn release_lease(&mut self, lease_id: u64) -> Result<pressure_proto::ReleaseLeaseReply, pressure_proto::Error> {
        let caller_id = self.active_badge & CHILD_ID_MASK;
        let released = self.pressure.release_lease(caller_id, lease_id)?;
        drop(released);
        let _ = mem::trim();
        Ok(pressure_proto::ReleaseLeaseReply {})
    }

    fn set_level(&mut self, level: pressure_proto::Level) -> Result<pressure_proto::SetLevelReply, pressure_proto::Error> {
        let free = mem::available();
        let total = self.initial_mem_bytes.max(free);
        let _ = self.pressure.set_override(level, free, total, |h| sys::signal(h.cap()).is_ok());
        Ok(pressure_proto::SetLevelReply {})
    }
}

fn read_file_bounded(f: &mut file::Client<Channel, Handle>, max_bytes: usize) -> Option<Vec<u8>> {
    let size = f.stat().ok()?.stat.size as usize;
    if size == 0 || size > max_bytes {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(size).ok()?;
    while out.len() < size {
        let want = FILE_READ_CHUNK.min(size - out.len()) as u32;
        let rep = f.read(out.len() as u64, want).ok()?;
        if rep.data.is_empty() {
            break;
        }
        out.extend_from_slice(rep.data);
    }
    (out.len() == size).then_some(out)
}

/// The whole of a file in memory of its own, put there by the file's service.
/// At most half of the memory there is, as for a program's image.
fn read_into_memory(f: &mut file::Client<Channel, Handle>) -> Result<(mem::Memory, u64), &'static str> {
    const PIECE: u64 = 4 << 20;
    let size = f.stat().map_err(|_| "its size is not known")?.stat.size;
    let bytes = size.max(4096).checked_next_power_of_two().filter(|_| size > 0).ok_or("it has no contents")?;
    if bytes > mem::available() / 2 {
        return Err("there is not enough memory for it");
    }
    let memory = mem::Memory::new(bytes.trailing_zeros() as u8).map_err(|_| "there is not enough memory for it")?;
    let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
    let mut done = 0;
    while done < size {
        let lent = derive_handle(memory.frame(), rw, 0).ok_or("no slot for a capability")?;
        let want = PIECE.min(size - done) as u32;
        match f.read_frame(done, lent, done as u32, want) {
            Ok(rep) if rep.read > 0 && rep.read <= want => done += u64::from(rep.read),
            _ => return Err("it cannot be read"),
        }
    }
    // What the file's service was lent, it has no more: the memory is the
    // library as it was read, whatever becomes of that service.
    memory.take_back().map_err(|_| "it cannot be taken back from its service")?;
    Ok((memory, size))
}

fn load_workspace_state(keep: &Mmio, core: &mut SessionCore) {
    let mut header = [0u8; 6];
    keep.read_bytes(0, &mut header);
    if header[0..4] != KEEP_MAGIC {
        return;
    }
    let len = u16::from_le_bytes([header[4], header[5]]) as usize;
    if len == 0 || len > MAX_WORKSPACE_STATE_BYTES {
        return;
    }
    let mut buf = vec![0u8; len];
    keep.read_bytes(6, &mut buf);
    if let Ok(text) = core::str::from_utf8(&buf) {
        let ws = decode_state(text);
        core.apply_workspace_state(&ws);
    }
}

fn load_kept_credential(keep: &Mmio, core: &mut SessionCore) {
    let mut header = [0u8; 6];
    keep.read_bytes(KEEP_CRED_OFFSET, &mut header);
    if header[0..4] != KEEP_CRED_MAGIC {
        return;
    }
    let len = u16::from_le_bytes([header[4], header[5]]) as usize;
    if len == 0 || len > MAX_CREDENTIAL_RECORD_BYTES {
        return;
    }
    let mut buf = vec![0u8; len];
    keep.read_bytes(KEEP_CRED_OFFSET + 6, &mut buf);
    let _ = core.load_credential(&buf);
}

fn load_kept_preferences(keep: &Mmio, core: &mut SessionCore) {
    let mut header = [0u8; 6];
    keep.read_bytes(KEEP_PREFS_OFFSET, &mut header);
    if header[0..4] != KEEP_PREFS_MAGIC {
        return;
    }
    let len = u16::from_le_bytes([header[4], header[5]]) as usize;
    if len == 0 || len > MAX_PREFERENCES_BYTES {
        return;
    }
    let mut buf = vec![0u8; len];
    keep.read_bytes(KEEP_PREFS_OFFSET + 6, &mut buf);
    if let Ok(text) = core::str::from_utf8(&buf) {
        core.set_prefs(PreferencesState::decode(text));
    }
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Some(scratch) = mem::reserve(1 << 21, 1 << 21) else {
        println!("ERROR: sessiond: no address space for child spawning");
        return 1;
    };
    let parent = Parent { fault: ENDPOINT, ..Parent::of(info, ENDPOINT, scratch) };
    let mut service = SessionService::new(parent);
    service.arm_low_mem_watch();

    service.watch_fs();
    let _ = service.try_load_credential();
    service.watch_tpm();
    service.refresh_hardware_facts();
    service.watch_pkgstore();
    service.discover_pkg_apps();

    service.sync_prefs_to_compositor();
    let _ = service.compositor.set_locked(true);
    silica_rt::serving();

    println!(
        "sessiond: ready (configured={}, tpm_verified={}, theme={})",
        service.core.is_configured(),
        service.core.tpm_verified(),
        if service.core.dark_theme() { "dark" } else { "light" }
    );

    let mut listener = Listener::new(ENDPOINT);
    loop {
        if service.pressure.active() {
            service.poll_pressure();
        }
        let wait = service.next_wait();
        match listener.recv_listening_parked(slots::EVENTS, wait) {
            Ok((msg, parked)) => {
                if let Some(bits) = msg.signals() {
                    service.handle_signals(bits);
                    continue;
                }
                let badge = msg.badge;
                if badge & FAULT_BADGE != 0 || (badge & (CLIENTS | BADGE_NOTIFY | BADGE_PICKER | BADGE_LOADER) == 0) {
                    service.handle_child_report(&msg, parked);
                } else {
                    let caller = Caller::new(scope::of(badge));
                    if badge & CLIENTS != 0 {
                        listener.answer_or_park(&msg, parked, |req, caps, reply, reply_caps, _| {
                            service.answer_session_rpc(badge, caller, req, caps, reply, reply_caps)
                        });
                    } else if badge & BADGE_PRESSURE == BADGE_PRESSURE {
                        let before = service.pressure.lease_count();
                        listener.answer_or_park(&msg, parked, |req, caps, reply, reply_caps, _| {
                            service.answer_pressure_rpc(badge, caller, req, caps, reply, reply_caps)
                        });
                        service.pressure.finish_reply(before, |root| root.outstanding().unwrap_or(true));
                    } else if badge & BADGE_POWER == BADGE_POWER {
                        listener.answer_or_park(&msg, parked, |req, caps, reply, reply_caps, _| {
                            service.answer_power_rpc(badge, caller, req, caps, reply, reply_caps)
                        });
                    } else if badge & BADGE_NOTIFY != 0 {
                        listener.answer_or_park(&msg, parked, |req, caps, reply, reply_caps, _| {
                            service.answer_notifications_rpc(badge, caller, req, caps, reply, reply_caps)
                        });
                    } else if badge & BADGE_LOADER != 0 {
                        listener.answer_or_park(&msg, parked, |req, caps, reply, reply_caps, _| {
                            service.answer_loader_rpc(badge, caller, req, caps, reply, reply_caps)
                        });
                    } else {
                        listener.answer_or_park(&msg, parked, |req, caps, reply, reply_caps, p| {
                            service.answer_picker_rpc(badge, caller, req, caps, reply, reply_caps, p)
                        });
                    }
                }
            }
            Err(sys::Error::Timeout) => {
                service.run_due_restarts();
            }
            Err(_) => {
                println!("ERROR: sessiond: service endpoint lost");
                return 1;
            }
        }
    }
}
