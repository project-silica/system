//! Capability-scoped desktop session, login, and application supervisor (`sessiond`,
//! `silica.session.Manager`).
//!
//! Responsibilities:
//! - Serves `silica.session.Manager` with `dispatch_scoped` enforcing `observe` / `control`.
//! - Presents the 8 px frosted-glass Prism Login card on a `SurfaceRole::Login` surface
//!   via `silica_ui::chrome::draw_login_card`, including full `silica.ui.A11y` tree support.
//! - Verifies TPM2 hardware presence truthfully via `silica.device.Manager::list(Class::Tpm)`.
//! - Spawns desktop applications (`terminal`, `files`, `settings`) from ramdisk `files = [...]`
//!   using `silica_proc::spawn` with dedicated intermediate revocable CSpace slots so
//!   `revoke_grant` revokes any app capability in O(1) via `Handle::revoke` (`sys::cap_revoke`).
//! - Receives Dock, Command Prism, Capability Shield, Super+L, and theme-toggle shell actions
//!   from `compositor` via `poll_shell_action(Some(note))` with zero polling.
//! - Recovers transparently from compositor restarts (bit 0 of `slots::EVENTS`) and restarts
//!   crashed desktop applications with `silica_proc::Restarts` backoff.
//! - Persists workspace state (`theme`, active apps) across restarts in `slots::KEEP`.
//!
//! Spawned app grant slot conventions (`slots::FIRST_GRANT + n`):
//! - `terminal`: 0 `Compositor`, 1 `SystemManager`, 2 `SessionManager:observe`
//! - `files`:    0 `Compositor`, 1 `Volumes`,       2 `SessionManager:observe`
//! - `settings`: 0 `Compositor`, 1 `DeviceManager`, 2 `AudioMixer`, 3 `NetTcp`, 4 `SystemManager`, 5 `Slots`, 6 `SessionManager:observe`
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use sessiond::{
    AppId, CREDENTIAL_SALT_LEN, LaunchTarget, MAX_CREDENTIAL_RECORD_BYTES, MAX_PASSPHRASE_BYTES, MAX_WORKSPACE_STATE_BYTES, SessionCore,
    TelemetrySnapshot, apply_audio_action, decode_state, hid_usage_to_ascii, parse_launch_spec, settings_tab_arg, wipe_bytes, wipe_string,
};
use silica_formats::blake2s::Blake2s;
use silica_idl_rt::{Array, Caller, CapList, Header, Status, refusal, status_reply};
use silica_pkg::DIGEST as PKG_DIGEST;
use silica_pkg::app::{
    AppCap, AppManifest, MANIFEST_FILE, MAX_MANIFEST_BYTES, MIN_MEMORY_BITS, SLOT_AUDIO, SLOT_BUNDLE, SLOT_COMPOSITOR, SLOT_DNS,
    SLOT_FIRST_DIR, SLOT_SESSION, SLOT_TCP,
};
use silica_proc::{Child, FAULT_BADGE, Grant, Parent, Program, Restarts, spawn};
use silica_protocols::audio::mixer;
use silica_protocols::device::manager as dev_mgr;
use silica_protocols::entropy::source as entropy_src;
use silica_protocols::fs::directory::{self as dir, Error as DirError};
use silica_protocols::fs::file;
use silica_protocols::fs::volumes::{self, Format as VolFormat, State as VolState};
use silica_protocols::net::tcp;
use silica_protocols::pkg::store as pkg_store;
use silica_protocols::scope;
use silica_protocols::session::manager::{
    self as session_mgr, AppInfo, CredentialStatusReply, Error, GrantRecord, LaunchReply, ListGrantsReply, ListGrantsRequest, LockReply,
    LoginReply, RevokeGrantReply, SessionStatus, SetCredentialsReply, SetThemeReply, State, StatusReply, StatusRequest,
};
use silica_protocols::ui::a11y::{self, Action as A11yAction, Error as A11yError};
use silica_protocols::ui::compositor::{self, CapGrantInfo, InstalledAppInfo, SurfaceRole, Telemetry, Theme as WireTheme};
use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, RECORD_SIZE, UiEvent};
use silica_protocols::ui::surface::{self, Rect as WireRect};
use silica_rt::ipc::{Channel, Handle, Listener, free_slot, release_slot};
use silica_rt::mem::{self, Lent, OwnedObject, SharedMemory};
use silica_rt::mmio::Mmio;
use silica_rt::ring;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_rt::{EXIT_LABEL, ProcessInfo, println, slots};
use silica_ui::a11y::A11yTree;
use silica_ui::chrome::{LoginFocus, LoginHits, LoginInteraction, draw_login_card_v3, render_wallpaper};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{ThemeKind, theme};

silica_rt::main!(main);

/// Grants from `init`: 0 our `silica.session.Manager` endpoint, 1..=13 `needs` in order
/// (matching `sessiond/Cargo.toml`), 14..=16 `files` (`terminal`, `files`, `settings`).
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
const COMPOSITOR_SURFACE: Cap = Cap(slots::FIRST_GRANT + 11);
const MIXER_PLAY: Cap = Cap(slots::FIRST_GRANT + 12);
const NET_TCP_CONNECT: Cap = Cap(slots::FIRST_GRANT + 13);
const FILE_TERMINAL: u64 = slots::FIRST_GRANT + 14;
const FILE_FILES: u64 = slots::FIRST_GRANT + 15;
const FILE_SETTINGS: u64 = slots::FIRST_GRANT + 16;

/// Directory and file scope bitmasks for `silica.fs.Directory` and `silica.fs.File`.
const DIR_RO_RIGHTS: u32 = 1 << 0;
const DIR_RW_RIGHTS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
const FILE_RO_RIGHTS: u32 = 1 << 0;
/// Inline `File::read` chunk size (`<= 4096` protocol limit).
const FILE_READ_CHUNK: usize = 3584;

/// Notification bits on `slots::EVENTS` (needs 0..=12 from `init`, plus local wakeups).
const SIG_COMPOSITOR_RESTART: u64 = 1 << 0;
const SIG_MIXER_RESTART: u64 = 1 << 1;
const SIG_NET_RESTART: u64 = 1 << 2;
const SIG_DEVMGR_RESTART: u64 = 1 << 3;
const SIG_PKGSTORE_RESTART: u64 = 1 << 7;
const SIG_FSD_RESTART: u64 = 1 << 8;
const SIG_SHELL_ACTION: u64 = 1 << 16;
const SIG_LOGIN_EVENTS: u64 = 1 << 17;
const SIG_TPM_CHANGED: u64 = 1 << 18;
const SIG_FS_CHANGED: u64 = 1 << 19;

/// Byte offset and magic header in `slots::KEEP` for restart-surviving credential cache
/// (authoritative persistent copy lives in `/system/session.cred` on `fsd`).
const KEEP_CRED_OFFSET: usize = 528;
const KEEP_CRED_MAGIC: [u8; 4] = *b"KCR1";
/// Directory and file names for sealed operator credentials on `fsd`.
const CRED_DIR: &str = "system";
const CRED_FILE: &str = "session.cred";
const CRED_TMP_FILE: &str = ".session.cred.tmp";

/// Badge partitioning on `ENDPOINT`:
/// - `1..BADGE_LOGIN_A11Y`: child app exit reports
/// - `badge & FAULT_BADGE != 0`: kernel fault reports for spawned children
/// - `BADGE_LOGIN_A11Y`: Login surface `silica.ui.A11y` requests from compositor
/// - `>= CLIENTS`: `silica.session.Manager` RPCs from `init`-badged callers
const BADGE_LOGIN_A11Y: u64 = 1 << 31;
const CLIENTS: u64 = 1 << 32;

/// Power-of-two capacity of the 4 KiB UI event ring (`64 + 128 * 16 = 2112 <= 4096`).
const UI_EVENT_RING_CAP: u32 = 128;

/// Preferred memory budget for each desktop application (`2^23 = 8 MiB`), with 4 MiB fallback.
const APP_MEM_BITS: u8 = 24;
const APP_MEM_FALLBACK_BITS: u8 = 23;

/// Magic header in `slots::KEEP` for persisted workspace state.
const KEEP_MAGIC: [u8; 4] = *b"SES1";

/// IPC call timeout for peer desktop services so a hung peer never blocks `sessiond`.
const SERVICE_CALL_LIMIT: u64 = 1_500_000_000;

const _: () = {
    assert!(session_mgr::scope::OBSERVE == scope::SESSION_OBSERVE);
    assert!(session_mgr::scope::CONTROL == scope::SESSION_CONTROL);
};

/// Rights required to send IPC calls carrying capabilities.
const fn call_rights() -> Rights {
    Rights(Rights::WRITE.0 | Rights::GRANT.0)
}

/// Derive a capability from `src` with `rights` and `badge` into a newly allocated slot.
fn derive_handle(src: Cap, rights: Rights, badge: u64) -> Option<Handle> {
    let slot = free_slot()?;
    if sys::cap_derive(slots::SPACE, slot, src, rights, badge).is_err() {
        release_slot(slot);
        return None;
    }
    Some(Handle::new(Cap(slot)))
}

/// Read an ELF file frame granted by `init` (`files = [...]`) into a temporary vector.
fn read_app_image(slot: u64) -> Option<Vec<u8>> {
    let info = sys::inspect_slot(slots::SPACE, slot).ok()??;
    if info.ty != ObjectType::Frame {
        return None;
    }
    let lent = Lent::map(Cap(slot), info.bits, Rights::READ).ok()?;
    let mut image = vec![0u8; lent.region().len()];
    lent.region().read_bytes(0, &mut image);
    Some(image)
}

/// Intermediate revocable CSpace slots backing one `GrantEntry`.
struct LiveGrant {
    grant_id: u64,
    gates: Vec<Handle>,
}

impl LiveGrant {
    /// Immediately revoke every derived capability held by the application in O(1).
    fn revoke_now(self) {
        for gate in &self.gates {
            let _ = gate.revoke();
        }
        // Dropping `self.gates` deletes each intermediate slot and releases it.
    }
}

/// One live spawned desktop application and its revocable capability gates.
struct RunningApp {
    target: LaunchTarget,
    child_id: u64,
    child: Child,
    /// Notification mapped to the child's `slots::EVENTS` (bit 0 = compositor restarted).
    events: OwnedObject,
    grants: Vec<LiveGrant>,
}

impl RunningApp {
    fn revoke_all_grants(&mut self) {
        for g in self.grants.drain(..) {
            g.revoke_now();
        }
    }
}

/// Active Login surface (`SurfaceRole::Login`), owned pixel/event buffers, and A11y tree.
struct LoginSurface {
    surface: surface::Client<Channel, Handle>,
    width: u32,
    height: u32,
    pixels_mem: SharedMemory,
    /// Kept alive for the lifetime of `events_consumer`.
    _event_ring_mem: SharedMemory,
    events_consumer: ring::Consumer<RECORD_SIZE>,
    /// Intermediate revocable gate for the compositor's `silica.ui.A11y` endpoint handle.
    a11y_gate: Option<Handle>,
    render_buf: Vec<u32>,
    wallpaper_buf: Vec<u32>,
    wallpaper_dark: bool,
    atlas: GlyphAtlas,
    a11y: A11yTree,
    hits: LoginHits,
    ui: LoginInteraction,
    focus: LoginFocus,
    armed_submit: bool,
    armed_theme: bool,
}

impl Drop for LoginSurface {
    fn drop(&mut self) {
        if let Some(gate) = self.a11y_gate.take() {
            let _ = gate.revoke();
        }
    }
}

/// Pending action returned from `LoginSurface` input or A11y dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginAction {
    None,
    Redraw,
    Submit,
    ToggleTheme,
}

/// `sessiond` service state.
struct SessionService {
    parent: Parent,
    core: SessionCore,
    compositor: compositor::Client<Channel, Handle>,
    mixer: mixer::Client<Channel, Handle>,
    net: tcp::Client<Channel, Handle>,
    devices: dev_mgr::Client<Channel, Handle>,
    volumes: volumes::Client<Channel, Handle>,
    pkgstore: pkg_store::Client<Channel, Handle>,
    fs_root: dir::Client<Channel, Handle>,
    entropy: entropy_src::Client<Channel, Handle>,
    keep: Option<Mmio>,
    salt_counter: u64,
    running: Vec<RunningApp>,
    restarts: [Restarts; 3],
    pkg_restarts: Vec<(String, Restarts)>,
    next_child_id: u64,
    login_surface: Option<LoginSurface>,
    pass_buf: String,
    login_error: Option<&'static str>,
    last_telemetry: Option<TelemetrySnapshot>,
    last_grants_sig: Vec<(u64, bool)>,
    net_driver_label: &'static str,
    /// Scratch storage for built-in fallback `Server` trait methods.
    status_apps: [AppInfo<'static>; 3],
    listed_grants: Vec<GrantRecord<'static>>,
}

impl SessionService {
    fn new(parent: Parent) -> Self {
        let keep = mem::peer(slots::KEEP, 12, Rights(Rights::READ.0 | Rights::WRITE.0)).ok();
        let mut core = SessionCore::new();
        if let Some(ref k) = keep {
            load_workspace_state(k, &mut core);
            load_kept_credential(k, &mut core);
        }
        let status_apps = [
            AppInfo { app_id: "terminal", name: "Terminal", running: false, restarts: 0 },
            AppInfo { app_id: "files", name: "Files", running: false, restarts: 0 },
            AppInfo { app_id: "settings", name: "Settings", running: false, restarts: 0 },
        ];
        Self {
            parent,
            core,
            compositor: compositor::Client::from(Channel::within(COMPOSITOR, SERVICE_CALL_LIMIT)),
            mixer: mixer::Client::from(Channel::within(MIXER, SERVICE_CALL_LIMIT)),
            net: tcp::Client::from(Channel::within(NET_TCP, SERVICE_CALL_LIMIT)),
            devices: dev_mgr::Client::from(Channel::within(DEVICES, SERVICE_CALL_LIMIT)),
            volumes: volumes::Client::from(Channel::within(VOLUMES, SERVICE_CALL_LIMIT)),
            pkgstore: pkg_store::Client::from(Channel::within(PKG_STORE, SERVICE_CALL_LIMIT)),
            fs_root: dir::Client::from(Channel::within(FS_ROOT, SERVICE_CALL_LIMIT)),
            entropy: entropy_src::Client::from(Channel::within(ENTROPY, SERVICE_CALL_LIMIT)),
            keep,
            salt_counter: 1,
            running: Vec::new(),
            restarts: [Restarts::default(); 3],
            pkg_restarts: Vec::new(),
            next_child_id: 1,
            login_surface: None,
            pass_buf: String::new(),
            login_error: None,
            last_telemetry: None,
            last_grants_sig: Vec::new(),
            net_driver_label: "1G",
            status_apps,
            listed_grants: Vec::new(),
        }
    }

    /// Discover installed third-party desktop applications from `silica.pkg.Store`
    /// by inspecting each bundle's read-only root directory for `silica-app.toml`.
    ///
    /// Fail-closed: any manifest that fails syntax, memory-bound, path, or
    /// allowlist validation is logged and skipped cleanly.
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

        let mut discovered: Vec<([u8; PKG_DIGEST], AppManifest)> = Vec::new();
        for (bundle_id, bundle_name) in bundles {
            let Ok(opened) = self.pkgstore.open(&bundle_id) else { continue };
            let mut root = dir::Client::<Channel, Handle>::from(Channel::owned_within(opened.root, SERVICE_CALL_LIMIT));
            let Ok(file_rep) = root.open_file(MANIFEST_FILE, FILE_RO_RIGHTS) else {
                // Non-app bundle (library/assets); skip quietly.
                continue;
            };
            let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(file_rep.file, SERVICE_CALL_LIMIT));
            let Some(raw) = read_file_bounded(&mut f, MAX_MANIFEST_BYTES) else {
                println!("sessiond: skipping bundle '{}': {} unreadable or > {} bytes", bundle_name, MANIFEST_FILE, MAX_MANIFEST_BYTES);
                continue;
            };
            match AppManifest::parse_bytes(&raw) {
                Ok(manifest) => {
                    discovered.push((bundle_id, manifest));
                }
                Err(e) => {
                    println!("sessiond: skipping bundle '{}': invalid {}: {}", bundle_name, MANIFEST_FILE, e);
                }
            }
        }
        self.core.sync_pkg_apps(discovered);
        self.push_installed_apps();
    }

    /// Push all currently discovered `pkgstore` desktop applications to the compositor so
    /// the Dock and Command Prism stay in sync without hardcoding any third-party app.
    fn push_installed_apps(&mut self) {
        let wire_apps: Vec<InstalledAppInfo<'_>> = self
            .core
            .pkg_apps()
            .iter()
            .map(|p| InstalledAppInfo {
                app_id: p.manifest.id.as_str(),
                name: p.manifest.name.as_str(),
                version: p.manifest.version.as_str(),
            })
            .collect();
        let _ = self.compositor.set_installed_apps(Array::new(&wire_apps));
    }

    /// Watch `fsd`'s root directory so late volume mounts wake `sessiond` cleanly (zero polling).
    fn watch_fs(&mut self) {
        if !matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return;
        }
        if let Some(note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_FS_CHANGED) {
            let _ = self.fs_root.watch(note);
        }
    }

    /// Load `/system/session.cred` from the sealed `fsd` volume if present.
    ///
    /// Returns `true` if a valid `CRD1` record was loaded and mirrored to `slots::KEEP`.
    fn try_load_credential(&mut self) -> bool {
        if !matches!(sys::inspect_slot(slots::SPACE, FS_ROOT.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint) {
            return false;
        }
        let Ok(sys_rep) = self.fs_root.open_dir(CRED_DIR, DIR_RO_RIGHTS) else {
            return false;
        };
        let mut sys_dir = dir::Client::<Channel, Handle>::from(Channel::owned_within(sys_rep.dir, SERVICE_CALL_LIMIT));
        let Ok(file_rep) = sys_dir.open_file(CRED_FILE, FILE_RO_RIGHTS) else {
            return false;
        };
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(file_rep.file, SERVICE_CALL_LIMIT));
        let Some(raw) = read_file_bounded(&mut f, MAX_CREDENTIAL_RECORD_BYTES) else {
            return false;
        };
        if self.core.load_credential(&raw) {
            self.save_kept_credential(&raw);
            return true;
        }
        false
    }

    /// Persist `CRD1` bytes atomically to `/system/session.cred` on `fsd` (and mirror to `slots::KEEP`).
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
        // Clean up any stale temp file before creating a fresh one.
        let _ = sys_dir.unlink(CRED_TMP_FILE);
        let Ok(created) = sys_dir.create_file(CRED_TMP_FILE) else {
            println!("sessiond: warning: could not create /system/{} on sealed volume", CRED_TMP_FILE);
            return;
        };
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(created.file, SERVICE_CALL_LIMIT));
        if f.write(0, bytes).is_err() || f.sync().is_err() {
            println!("sessiond: warning: failed writing /system/{}", CRED_TMP_FILE);
            let _ = sys_dir.unlink(CRED_TMP_FILE);
            return;
        }
        drop(f);
        if sys_dir.rename(CRED_TMP_FILE, CRED_FILE).is_err() || sys_dir.sync().is_err() {
            println!("sessiond: warning: failed atomically sealing /system/{}", CRED_FILE);
        }
    }

    /// Mirror encoded `CRD1` credential bytes into `slots::KEEP` so `sessiond` restarts
    /// preserve credentials even on diskless boots.
    fn save_kept_credential(&self, bytes: &[u8]) {
        let Some(ref k) = self.keep else { return };
        let len = bytes.len().min(MAX_CREDENTIAL_RECORD_BYTES);
        k.write_bytes(KEEP_CRED_OFFSET, &KEEP_CRED_MAGIC);
        k.write_bytes(KEEP_CRED_OFFSET + 4, &(len as u16).to_le_bytes());
        k.write_bytes(KEEP_CRED_OFFSET + 6, &bytes[..len]);
    }

    /// Obtain 16 random salt bytes from `silica.entropy.Source` (falling back to keyed
    /// BLAKE2s of monotonic/wall clocks + counter only if entropy is not yet seeded).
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

    /// Provision or rotate the sealed local operator credential.
    fn set_credentials_inner(&mut self, user: &str, current_passphrase: &str, new_passphrase: &str) -> Result<(), Error> {
        if !self.core.is_configured() {
            let _ = self.try_load_credential();
        }
        let salt = self.generate_salt();
        let rec = self.core.set_credentials(user, current_passphrase, new_passphrase, salt)?;
        let encoded = rec.encode();
        self.save_credential(&encoded);
        if self.core.state() == State::Locked {
            self.login_error = None;
            self.render_login_surface();
        }
        println!("sessiond: sealed local credentials for '{}'", self.core.credential_user());
        Ok(())
    }

    /// Open (creating if missing) `/apps/<app_id>/<dir_name>` on the primary writable
    /// data volume (`FS_ROOT`, falling back to `silica.fs.Volumes`) and return a
    /// capability-scoped `silica.fs.Directory` handle restricted to read-only (`!write`)
    /// or read-write (`write`). Never grants root!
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
        let scoped = cur.restrict(target_rights).ok()?.dir;
        Some(scoped)
    }

    fn pkg_restart_entry(&mut self, app_id: &str) -> &mut Restarts {
        if let Some(pos) = self.pkg_restarts.iter().position(|(id, _)| id == app_id) {
            return &mut self.pkg_restarts[pos].1;
        }
        self.pkg_restarts.push((String::from(app_id), Restarts::default()));
        &mut self.pkg_restarts.last_mut().expect("pushed").1
    }

    /// Persist `theme` and active `apps` into `slots::KEEP`.
    fn save_workspace_state(&self) {
        let Some(ref k) = self.keep else { return };
        let encoded = self.core.encode_state();
        let bytes = encoded.as_bytes();
        let len = bytes.len().min(MAX_WORKSPACE_STATE_BYTES);
        k.write_bytes(0, &KEEP_MAGIC);
        k.write_bytes(4, &(len as u16).to_le_bytes());
        k.write_bytes(6, &bytes[..len]);
    }

    /// Query `silica.device.Manager` truthfully for TPM2 and network interface speed.
    fn refresh_hardware_facts(&mut self) {
        let tpm_present = self.devices.list(dev_mgr::Class::Tpm, 0).is_ok_and(|r| !r.devices.is_empty());
        self.core.set_tpm_verified(tpm_present);

        if let Ok(net_devs) = self.devices.list(dev_mgr::Class::Network, 0) {
            self.net_driver_label = if net_devs.devices.iter().any(|d| d.driver.contains("i225")) {
                "2.5G"
            } else if !net_devs.devices.is_empty() {
                "1G"
            } else {
                "Offline"
            };
        }
    }

    /// Register `devmgr.watch(Class::Tpm, ...)` so late-starting TPM drivers update attestation.
    fn watch_tpm(&mut self) {
        if let Some(note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_TPM_CHANGED) {
            let _ = self.devices.watch(dev_mgr::Class::Tpm, note);
        }
    }

    /// Arm zero-poll shell actions with `compositor.poll_shell_action(Some(note))`,
    /// poll pending Audio popover changes via `compositor.poll_audio_action()`, and
    /// dispatch all queued FIFO actions immediately.
    fn drain_shell_actions(&mut self) {
        // 1. Poll live Audio popover volume/mute updates immediately (zero 60-second lag!).
        if let Ok(audio_rep) = self.compositor.poll_audio_action() {
            let (cur_vol, cur_muted) =
                self.last_telemetry.as_ref().map(|t| (t.audio_pct, t.audio_muted)).unwrap_or_else(|| match self.mixer.list_outputs() {
                    Ok(rep) => (rep.master_volume_pct.min(100), rep.muted),
                    Err(_) => (65, false),
                });
            if let Some((next_vol, next_muted)) = apply_audio_action(cur_vol, cur_muted, audio_rep.volume_pct, audio_rep.mute_action) {
                let _ = self.mixer.set_master_volume(next_vol, next_muted);
                self.push_telemetry(true);
            }
        }

        // 2. Drain all FIFO shell actions (re-arming wakeup notification on the final call).
        for _ in 0..32 {
            let note = derive_handle(slots::EVENTS, Rights::WRITE, SIG_SHELL_ACTION);
            let Ok(rep) = self.compositor.poll_shell_action(note) else { break };
            let launch_app = String::from(rep.launch_app);
            let revoke_id = rep.revoke_grant_id;
            let lock_req = rep.lock_requested;
            let toggle_theme = rep.toggle_theme;
            let had_any = !launch_app.is_empty() || revoke_id != 0 || lock_req || toggle_theme;

            if toggle_theme {
                let next_dark = !self.core.dark_theme();
                self.apply_theme(next_dark);
            }
            if lock_req {
                self.enter_locked_state();
            }
            if revoke_id != 0 {
                let _ = self.revoke_grant_inner(revoke_id);
            }
            if !launch_app.is_empty() {
                let _ = self.launch_inner(&launch_app);
            }
            if !had_any {
                break;
            }
        }
    }

    /// Sync theme to compositor, persist to `slots::KEEP`, and redraw Login screen if visible.
    fn apply_theme(&mut self, dark: bool) {
        self.core.set_dark_theme(dark);
        let wire = if dark { WireTheme::DarkPrism } else { WireTheme::DaylightQuartz };
        let _ = self.compositor.set_theme(wire);
        self.save_workspace_state();
        if self.core.state() == State::Locked {
            self.render_login_surface();
        }
    }

    /// Collect truthful live telemetry from wall clock, audio mixer, network stack, and grants.
    fn sample_telemetry(&mut self) -> TelemetrySnapshot {
        let wall_secs = silica_rt::time::now().map(|w| w.ns / 1_000_000_000);
        let uptime_secs = silica_rt::clock().now() / 1_000_000_000;

        let (audio_pct, audio_muted) = match self.mixer.list_outputs() {
            Ok(rep) => (rep.master_volume_pct.min(100), rep.muted),
            Err(_) => (0, true),
        };

        let net_up = self.net.inspect().is_ok_and(|rep| rep.ipv4 != 0);
        let speed_label = if net_up { self.net_driver_label } else { "Offline" };

        self.core.format_telemetry(wall_secs, uptime_secs, net_up, speed_label, audio_pct, audio_muted)
    }

    /// Push live telemetry and active grants to the compositor only when state changed (or forced).
    fn push_telemetry(&mut self, force: bool) {
        self.push_telemetry_inner(force, true);
    }

    fn push_telemetry_inner(&mut self, force: bool, allow_login_redraw: bool) {
        let snap = self.sample_telemetry();
        let grants_sig: Vec<(u64, bool)> = self.core.active_grants().map(|g| (g.grant_id, g.revocable)).collect();
        let changed = force || self.last_telemetry.as_ref() != Some(&snap) || self.last_grants_sig != grants_sig;
        if !changed {
            return;
        }
        let clock_changed =
            self.last_telemetry.as_ref().is_none_or(|prev| prev.clock_hm != snap.clock_hm || prev.date_short != snap.date_short);
        self.last_telemetry = Some(snap.clone());
        self.last_grants_sig = grants_sig;

        let wire_tel = Telemetry {
            clock_hm: snap.clock_hm.as_str(),
            date_short: snap.date_short.as_str(),
            net_label: snap.net_label.as_str(),
            net_up: snap.net_up,
            audio_pct: snap.audio_pct,
            audio_muted: snap.audio_muted,
            active_grants: snap.active_grants,
        };
        let wire_grants: Vec<CapGrantInfo<'_>> = self
            .core
            .active_grants()
            .map(|g| CapGrantInfo {
                grant_id: g.grant_id,
                app_name: g.app.display_name(),
                scope_label: g.scope_label.as_str(),
                revocable: g.revocable,
            })
            .collect();
        let _ = self.compositor.set_telemetry(wire_tel, Array::new(&wire_grants));

        if allow_login_redraw && clock_changed && self.core.state() == State::Locked {
            self.render_login_surface();
        }
    }

    /// Choose a Login surface resolution that fits display geometry and current free memory.
    fn pick_login_dimensions(&mut self) -> (u32, u32) {
        let (disp_w, disp_h) = match self.compositor.displays() {
            Ok(rep) => rep
                .displays
                .iter()
                .find(|d| d.primary)
                .or_else(|| rep.displays.iter().next())
                .map_or((1280, 800), |d| (d.width.max(480), d.height.max(460))),
            Err(_) => (1280, 800),
        };
        let avail = mem::available();
        if avail >= (16 << 20) {
            (disp_w.min(1920), disp_h.min(1080))
        } else if avail >= (12 << 20) {
            (disp_w.min(1280), disp_h.min(800))
        } else if avail >= (5 << 20) {
            (disp_w.min(640), disp_h.min(480))
        } else {
            (480, 460)
        }
    }

    /// Create and attach the `SurfaceRole::Login` surface if not already present.
    fn ensure_login_surface(&mut self) {
        if self.login_surface.is_some() {
            return;
        }
        let (w, h) = self.pick_login_dimensions();
        let byte_len = (w as usize).saturating_mul(h as usize).saturating_mul(4);
        let pix_bits = byte_len.next_power_of_two().trailing_zeros().max(12) as u8;

        let Ok(created) = self.compositor.create_surface("Session Login", "sessiond", SurfaceRole::Login, w, h) else {
            return;
        };
        let mut surface = surface::Client::<Channel, Handle>::from(Channel::owned_within(created.surface, SERVICE_CALL_LIMIT));

        let Ok(pixels_mem) = SharedMemory::new(pix_bits) else { return };
        let Ok(event_ring_mem) = SharedMemory::new(12) else { return };

        let Some(ro_pixels) = derive_handle(pixels_mem.frame(), Rights::READ, 0) else { return };
        if surface.attach(ro_pixels, w, h, w).is_err() {
            return;
        }

        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let Some(ring_cap) = derive_handle(event_ring_mem.frame(), rw, 0) else { return };
        let Some(ev_note) = derive_handle(slots::EVENTS, Rights::WRITE, SIG_LOGIN_EVENTS) else { return };
        if let Ok(att) = surface.attach_events(ring_cap, ev_note) {
            let _ = surface.ack_configure(att.configure.serial);
        }

        let Some(mut events_consumer) = ring::Consumer::<RECORD_SIZE>::new(event_ring_mem.shared(), UI_EVENT_RING_CAP) else {
            return;
        };
        let _ = events_consumer.sleep();

        // Register revocable Login A11y endpoint on `ENDPOINT` badged `BADGE_LOGIN_A11Y`.
        let a11y_gate = derive_handle(ENDPOINT, call_rights(), 0);
        if let Some(ref gate) = a11y_gate
            && let Some(a11y_cap) = derive_handle(gate.cap(), call_rights(), BADGE_LOGIN_A11Y)
        {
            let _ = surface.set_a11y(a11y_cap);
        }

        let dark = self.core.dark_theme();
        let px_count = (w as usize) * (h as usize);
        let mut wallpaper_buf = vec![0u32; px_count];
        render_wallpaper(&mut wallpaper_buf, w, h, if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz });

        self.login_surface = Some(LoginSurface {
            surface,
            width: w,
            height: h,
            pixels_mem,
            _event_ring_mem: event_ring_mem,
            events_consumer,
            a11y_gate,
            render_buf: vec![0u32; px_count],
            wallpaper_buf,
            wallpaper_dark: dark,
            atlas: GlyphAtlas::new(),
            a11y: A11yTree::new(),
            hits: LoginHits::default(),
            ui: LoginInteraction::default(),
            focus: LoginFocus::Passphrase,
            armed_submit: false,
            armed_theme: false,
        });
        self.render_login_surface();
    }

    /// Render the 12 px Prism Login / first-boot setup card into the Login surface.
    fn render_login_surface(&mut self) {
        let snap = self.last_telemetry.clone().unwrap_or_else(|| self.sample_telemetry());
        let dark = self.core.dark_theme();
        let setup_mode = !self.core.is_configured();
        let user = String::from(self.core.user());
        let pass_len = self.pass_buf.chars().count();
        let tpm_verified = self.core.tpm_verified();
        let err = self.login_error;

        let Some(ls) = self.login_surface.as_mut() else { return };
        if ls.wallpaper_dark != dark {
            render_wallpaper(
                &mut ls.wallpaper_buf,
                ls.width,
                ls.height,
                if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz },
            );
            ls.wallpaper_dark = dark;
        }
        ls.render_buf.copy_from_slice(&ls.wallpaper_buf);
        ls.a11y.clear();

        let th = theme(if dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz });
        let mut canvas = Canvas::new(&mut ls.render_buf, ls.width, ls.height, ls.width);
        ls.hits = draw_login_card_v3(
            &mut canvas,
            &mut ls.atlas,
            th,
            ls.width,
            ls.height,
            &snap.clock_hm,
            &snap.date_long,
            &user,
            pass_len,
            tpm_verified,
            err,
            dark,
            ls.ui,
            ls.focus,
            setup_mode,
            &mut ls.a11y,
        );
        let full = Rect::new(0, 0, ls.width, ls.height);
        canvas.copy_to_mmio(&ls.pixels_mem.shared(), ls.width, full);

        let damage = [WireRect { x: 0, y: 0, width: ls.width, height: ls.height }];
        let _ = ls.surface.commit(Array::new(&damage), None, 0);
    }

    /// Drain all pending input/configure events from the Login surface ring and act on them.
    fn handle_login_events(&mut self) {
        let mut pending = Vec::new();
        if let Some(ls) = self.login_surface.as_mut() {
            loop {
                match ls.events_consumer.pop() {
                    Ok(Some(raw)) => {
                        if let Some(ev) = UiEvent::decode(&raw) {
                            pending.push(ev);
                        }
                    }
                    Ok(None) => {
                        if ls.events_consumer.sleep() {
                            break;
                        }
                    }
                    Err(_) => {
                        ls.events_consumer.skip();
                    }
                }
            }
        }

        let mut action = LoginAction::None;
        let mut theme_override: Option<bool> = None;

        if let Some(ls) = self.login_surface.as_mut() {
            for ev in pending {
                match ev {
                    UiEvent::Key { usage, pressed: true, mods, ch } => {
                        let non_text_mod = (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) != 0;
                        if usage == 0x28 || usage == 0x58 || ch == b'\r' as u32 || ch == b'\n' as u32 {
                            action = match ls.focus {
                                LoginFocus::ThemeToggle => LoginAction::ToggleTheme,
                                LoginFocus::Passphrase | LoginFocus::Submit => LoginAction::Submit,
                            };
                            break;
                        } else if usage == 0x2C && ls.focus != LoginFocus::Passphrase {
                            action = match ls.focus {
                                LoginFocus::ThemeToggle => LoginAction::ToggleTheme,
                                LoginFocus::Submit => LoginAction::Submit,
                                LoginFocus::Passphrase => LoginAction::None,
                            };
                            break;
                        } else if usage == 0x2A || ch == 0x08 || ch == 0x7F {
                            ls.focus = LoginFocus::Passphrase;
                            if self.pass_buf.pop().is_some() {
                                self.login_error = None;
                                action = LoginAction::Redraw;
                            }
                        } else if usage == 0x29 {
                            ls.focus = LoginFocus::Passphrase;
                            wipe_string(&mut self.pass_buf);
                            self.login_error = None;
                            action = LoginAction::Redraw;
                        } else if usage == 0x2B {
                            ls.focus = if (mods & MOD_SHIFT) != 0 {
                                match ls.focus {
                                    LoginFocus::Passphrase => LoginFocus::ThemeToggle,
                                    LoginFocus::Submit => LoginFocus::Passphrase,
                                    LoginFocus::ThemeToggle => LoginFocus::Submit,
                                }
                            } else {
                                match ls.focus {
                                    LoginFocus::Passphrase => LoginFocus::Submit,
                                    LoginFocus::Submit => LoginFocus::ThemeToggle,
                                    LoginFocus::ThemeToggle => LoginFocus::Passphrase,
                                }
                            };
                            action = LoginAction::Redraw;
                        } else if !non_text_mod {
                            let scalar = if ch >= 0x20 && ch != 0x7F {
                                char::from_u32(ch)
                            } else {
                                hid_usage_to_ascii(usage, (mods & MOD_SHIFT) != 0)
                            };
                            if let Some(c) = scalar
                                && self.pass_buf.len() + c.len_utf8() <= MAX_PASSPHRASE_BYTES
                            {
                                ls.focus = LoginFocus::Passphrase;
                                self.pass_buf.push(c);
                                self.login_error = None;
                                action = LoginAction::Redraw;
                            }
                        }
                    }
                    UiEvent::PointerMove { x, y, .. } => {
                        let hov_sub = ls.hits.submit_btn.contains(x, y);
                        let hov_thm = ls.hits.theme_toggle.contains(x, y);
                        let next = LoginInteraction {
                            hovered_submit: hov_sub,
                            pressed_submit: ls.armed_submit && hov_sub,
                            hovered_theme: hov_thm,
                            hovered_input: ls.hits.pass_input.contains(x, y),
                        };
                        if next != ls.ui {
                            ls.ui = next;
                            if action == LoginAction::None {
                                action = LoginAction::Redraw;
                            }
                        }
                    }
                    UiEvent::PointerLeave => {
                        let next =
                            LoginInteraction { hovered_submit: false, pressed_submit: false, hovered_theme: false, hovered_input: false };
                        if next != ls.ui {
                            ls.ui = next;
                            if action == LoginAction::None {
                                action = LoginAction::Redraw;
                            }
                        }
                    }
                    UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => {
                        if ls.hits.submit_btn.contains(x, y) {
                            ls.armed_submit = true;
                            ls.armed_theme = false;
                            ls.ui.hovered_submit = true;
                            ls.ui.pressed_submit = true;
                            ls.focus = LoginFocus::Submit;
                            if action == LoginAction::None {
                                action = LoginAction::Redraw;
                            }
                        } else if ls.hits.theme_toggle.contains(x, y) {
                            ls.armed_theme = true;
                            ls.armed_submit = false;
                            ls.ui.hovered_theme = true;
                            ls.focus = LoginFocus::ThemeToggle;
                            if action == LoginAction::None {
                                action = LoginAction::Redraw;
                            }
                        } else if ls.hits.pass_input.contains(x, y) {
                            ls.armed_submit = false;
                            ls.armed_theme = false;
                            ls.focus = LoginFocus::Passphrase;
                            if action == LoginAction::None {
                                action = LoginAction::Redraw;
                            }
                        }
                    }
                    UiEvent::PointerButton { button: 1, pressed: false, x, y, .. } => {
                        let was_sub = core::mem::take(&mut ls.armed_submit);
                        let was_thm = core::mem::take(&mut ls.armed_theme);
                        let hov_sub = ls.hits.submit_btn.contains(x, y);
                        let hov_thm = ls.hits.theme_toggle.contains(x, y);
                        ls.ui.pressed_submit = false;
                        ls.ui.hovered_submit = hov_sub;
                        ls.ui.hovered_theme = hov_thm;
                        if was_sub && hov_sub {
                            action = LoginAction::Submit;
                            break;
                        } else if was_thm && hov_thm {
                            action = LoginAction::ToggleTheme;
                            break;
                        } else if (was_sub || was_thm) && action == LoginAction::None {
                            action = LoginAction::Redraw;
                        }
                    }
                    UiEvent::Theme { dark } => {
                        theme_override = Some(dark);
                    }
                    UiEvent::Configure { flags, .. } => {
                        theme_override = Some((flags & 2) != 0);
                    }
                    _ => {}
                }
            }
        }

        let mut theme_applied = false;
        if let Some(dark) = theme_override
            && dark != self.core.dark_theme()
        {
            self.apply_theme(dark);
            theme_applied = true;
        }

        match action {
            LoginAction::None => {}
            LoginAction::Redraw => {
                if !theme_applied {
                    self.render_login_surface();
                }
            }
            LoginAction::ToggleTheme => {
                let next = !self.core.dark_theme();
                self.apply_theme(next);
            }
            LoginAction::Submit => self.submit_login_from_ui(),
        }
    }

    /// Submit the typed passphrase from the Login / first-boot setup card UI, always wiping `pass_buf`.
    fn submit_login_from_ui(&mut self) {
        let user = String::from(self.core.user());
        let mut pass = core::mem::take(&mut self.pass_buf);
        let setup_mode = !self.core.is_configured();
        let res = if setup_mode {
            self.set_credentials_inner(&user, "", &pass).and_then(|()| self.login_inner(&user, &pass))
        } else {
            self.login_inner(&user, &pass)
        };
        wipe_string(&mut pass);
        if res.is_err() {
            self.login_error = Some(if setup_mode { "Enter a valid passphrase" } else { "Incorrect passphrase" });
            if let Some(ls) = self.login_surface.as_mut() {
                ls.focus = LoginFocus::Passphrase;
            }
            self.render_login_surface();
        }
    }

    /// Enter `Locked` state: wipe sensitive input buffer, notify compositor, present Login card
    /// with strictly one full render (zero redundant double/triple redraws).
    fn enter_locked_state(&mut self) {
        wipe_string(&mut self.pass_buf);
        self.login_error = None;
        let _ = self.core.lock();
        let _ = self.compositor.set_locked(true);
        self.push_telemetry_inner(true, false);
        if self.login_surface.is_none() {
            self.ensure_login_surface();
        } else {
            self.render_login_surface();
        }
    }

    /// Authenticate and unlock the desktop session, reclaiming Login surface memory before
    /// restoring any persisted workspace apps.
    fn login_inner(&mut self, user: &str, passphrase: &str) -> Result<(), Error> {
        if !self.core.is_configured() {
            let _ = self.try_load_credential();
        }
        let to_restore = self.core.login(user, passphrase)?;
        wipe_string(&mut self.pass_buf);
        self.login_error = None;

        // Release Login surface frames and trim heap before spawning apps so full 24+ MiB is free.
        self.login_surface = None;
        let _ = mem::trim();

        let _ = self.compositor.set_locked(false);
        let wire = if self.core.dark_theme() { WireTheme::DarkPrism } else { WireTheme::DaylightQuartz };
        let _ = self.compositor.set_theme(wire);

        for app_id in to_restore {
            let _ = self.spawn_app(app_id, 0);
        }
        self.push_telemetry(true);
        println!("sessiond: unlocked desktop session for {}", self.core.user());
        Ok(())
    }

    /// Launch or focus a built-in (`"terminal"`, `"files"`, `"settings"`, `"settings:audio"`,
    /// `"settings:network"`) or installed `pkgstore` application.
    fn launch_inner(&mut self, app_name: &str) -> Result<(), Error> {
        let (_base_name, sub_arg) = parse_launch_spec(app_name);
        let resolved = match self.core.launch_target(app_name) {
            Ok(res) => res,
            Err(Error::UnknownApp) => {
                // Re-scan pkgstore in case a new bundle was imported since startup.
                self.discover_pkg_apps();
                self.core.launch_target(app_name)?
            }
            Err(e) => return Err(e),
        };
        let (target, needs_spawn) = resolved;
        if !needs_spawn {
            return Ok(());
        }
        match target {
            LaunchTarget::Builtin(app_id) => {
                let initial_tab = if app_id == AppId::Settings { settings_tab_arg(sub_arg) } else { 0 };
                self.spawn_app(app_id, initial_tab)?;
                self.save_workspace_state();
            }
            LaunchTarget::Package(pkg_id) => {
                self.spawn_pkg_app(&pkg_id)?;
            }
        }
        self.push_telemetry(true);
        Ok(())
    }

    /// Spawn `app_id` from its boot-archive file frame with dedicated intermediate revocable
    /// CSpace slots for every declared capability grant.
    fn spawn_app(&mut self, app_id: AppId, initial_tab: u64) -> Result<(), Error> {
        if self.running.iter().any(|r| r.target == LaunchTarget::Builtin(app_id)) {
            return Ok(());
        }
        let file_slot = match app_id {
            AppId::Terminal => FILE_TERMINAL,
            AppId::Files => FILE_FILES,
            AppId::Settings => FILE_SETTINGS,
        };
        let Some(image) = read_app_image(file_slot) else {
            println!("sessiond: app '{}' binary missing from boot archive", app_id.as_str());
            return Err(Error::SpawnFailed);
        };
        let Ok(events) = OwnedObject::new(ObjectType::Notification, 0) else {
            return Err(Error::SpawnFailed);
        };

        let rights = call_rights();
        let observe_badge = CLIENTS | (scope::SESSION_OBSERVE << scope::SHIFT);

        // Mint dedicated intermediate revocable CSpace slots matching `app_id.capability_templates()`.
        let mut template_gates: Vec<Vec<Handle>> = Vec::new();
        let mut child_grants: Vec<Grant> = Vec::new();

        match app_id {
            AppId::Terminal => {
                // Templates: ["Surface", "A11y", "Terminal"]
                let g_surface = derive_handle(COMPOSITOR_SURFACE, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_a11y = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_term = derive_handle(SYSTEM, rights, 0).ok_or(Error::SpawnFailed)?;
                child_grants.push(Grant::lend(g_surface.cap(), rights));
                child_grants.push(Grant::lend(g_term.cap(), rights));
                child_grants.push(Grant::badged(g_a11y.cap(), rights, observe_badge));
                template_gates.push(vec![g_surface]);
                template_gates.push(vec![g_a11y]);
                template_gates.push(vec![g_term]);
            }
            AppId::Files => {
                // Templates: ["Surface", "A11y", "Home Vault (RW)", "Volumes"]
                // Chain `VOLUMES -> g_volumes -> g_home_vault -> child` so revoking EITHER
                // "Home Vault (RW)" or "Volumes" revokes the child's volume access in O(1).
                let g_surface = derive_handle(COMPOSITOR_SURFACE, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_a11y = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_volumes = derive_handle(VOLUMES, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_home_vault = derive_handle(g_volumes.cap(), rights, 0).ok_or(Error::SpawnFailed)?;
                child_grants.push(Grant::lend(g_surface.cap(), rights));
                child_grants.push(Grant::lend(g_home_vault.cap(), rights));
                child_grants.push(Grant::badged(g_a11y.cap(), rights, observe_badge));
                template_gates.push(vec![g_surface]);
                template_gates.push(vec![g_a11y]);
                template_gates.push(vec![g_home_vault]);
                template_gates.push(vec![g_volumes]);
            }
            AppId::Settings => {
                // Templates: ["Surface", "A11y", "Device Observe", "Audio Control", "Network Observe", "System Observe"]
                let g_surface = derive_handle(COMPOSITOR_SURFACE, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_a11y = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_dev = derive_handle(DEVICES, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_audio = derive_handle(MIXER, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_net = derive_handle(NET_TCP, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_sys = derive_handle(SYSTEM, rights, 0).ok_or(Error::SpawnFailed)?;
                let g_slots = derive_handle(SLOTS, rights, 0).ok_or(Error::SpawnFailed)?;
                child_grants.push(Grant::lend(g_surface.cap(), rights));
                child_grants.push(Grant::lend(g_dev.cap(), rights));
                child_grants.push(Grant::lend(g_audio.cap(), rights));
                child_grants.push(Grant::lend(g_net.cap(), rights));
                child_grants.push(Grant::lend(g_sys.cap(), rights));
                child_grants.push(Grant::lend(g_slots.cap(), rights));
                let settings_session_badge = CLIENTS | ((scope::SESSION_OBSERVE | scope::SESSION_CONTROL) << scope::SHIFT);
                child_grants.push(Grant::badged(g_a11y.cap(), rights, settings_session_badge));
                template_gates.push(vec![g_surface]);
                template_gates.push(vec![g_a11y]);
                template_gates.push(vec![g_dev]);
                template_gates.push(vec![g_audio]);
                template_gates.push(vec![g_net]);
                template_gates.push(vec![g_sys, g_slots]);
            }
        }

        let child_id = self.next_child_id;
        self.next_child_id = self.next_child_id.wrapping_add(1).max(1);
        if self.next_child_id >= BADGE_LOGIN_A11Y {
            self.next_child_id = 1;
        }

        let mut args = [0u64; 8];
        args[0] = u64::from(self.core.dark_theme());
        args[1] = initial_tab;

        let mut prog =
            Program { mem_bits: APP_MEM_BITS, grants: &child_grants, events: Some(events.cap()), args, ..Program::new(&image, child_id) };
        let spawned = match spawn(&self.parent, &prog) {
            Ok(c) => Ok(c),
            Err(silica_proc::SpawnError::Kernel(sys::Error::NoMemory)) => {
                prog.mem_bits = APP_MEM_FALLBACK_BITS;
                spawn(&self.parent, &prog)
            }
            Err(e) => Err(e),
        };
        drop(image);
        let _ = mem::trim();

        let child = match spawned {
            Ok(c) => c,
            Err(e) => {
                println!("sessiond: failed to spawn '{}': {e:?}", app_id.as_str());
                return Err(Error::SpawnFailed);
            }
        };

        let minted = self.core.on_app_spawned(app_id);
        let mut live_grants = Vec::with_capacity(minted.len());
        for (entry, gates) in minted.into_iter().zip(template_gates) {
            live_grants.push(LiveGrant { grant_id: entry.grant_id, gates });
        }

        self.restarts[app_id.index()].started(silica_rt::clock().now());
        self.running.push(RunningApp { target: LaunchTarget::Builtin(app_id), child_id, child, events, grants: live_grants });
        println!("sessiond: launched '{}' (child {})", app_id.as_str(), child_id);
        Ok(())
    }

    /// Spawn a discovered third-party `pkgstore` application from its bundle's read-only
    /// `Directory`, bounded by `manifest.memory_bits`, with dedicated intermediate revocable
    /// CSpace handles for every capability declared in `manifest.caps`.
    fn spawn_pkg_app(&mut self, app_id: &str) -> Result<(), Error> {
        if self.running.iter().any(|r| r.target.as_str() == app_id) {
            return Ok(());
        }
        let Some(rec) = self.core.pkg_app(app_id) else {
            return Err(Error::UnknownApp);
        };
        let bundle_id = rec.bundle_id;
        let manifest = rec.manifest.clone();

        // Open the binary file read-only from the immutable `pkgstore` bundle directory.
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
        let mut f = file::Client::<Channel, Handle>::from(Channel::owned_within(bin_file.file, SERVICE_CALL_LIMIT));
        // Bound the ELF image size to half of the child's declared Untyped memory budget.
        let max_elf_bytes = (1usize << manifest.memory_bits) / 2;
        let Some(image) = read_file_bounded(&mut f, max_elf_bytes) else {
            println!("sessiond: pkg app '{}' binary '{}' unreadable or exceeds budget", manifest.id, manifest.bin);
            return Err(Error::SpawnFailed);
        };

        let Ok(events) = OwnedObject::new(ObjectType::Notification, 0) else {
            return Err(Error::SpawnFailed);
        };

        let rights = call_rights();
        let observe_badge = CLIENTS | (scope::SESSION_OBSERVE << scope::SHIFT);

        // Mint dedicated intermediate revocable CSpace slots in canonical SDK slot order:
        // 0=Compositor:surface, 1=Session:observe, 2=Audio:play, 3=Dns, 4=Tcp:connect, 5=Bundle(RO),
        // 6..=per-app sandboxed Directories.
        let dir_count = manifest.dir_caps().count();
        let mut child_grants = vec![Grant::none(); (SLOT_FIRST_DIR as usize) + dir_count];
        let mut scope_labels: Vec<String> = Vec::new();
        let mut template_gates: Vec<Vec<Handle>> = Vec::new();
        let mut dir_names: Vec<String> = Vec::new();
        let mut next_dir_idx = 0usize;

        for cap in &manifest.caps {
            match cap {
                AppCap::Ui => {
                    let g = derive_handle(COMPOSITOR_SURFACE, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_COMPOSITOR as usize] = Grant::lend(g.cap(), rights);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::SessionObserve => {
                    let g = derive_handle(ENDPOINT, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_SESSION as usize] = Grant::badged(g.cap(), rights, observe_badge);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
                }
                AppCap::AudioPlay => {
                    let g = derive_handle(MIXER_PLAY, rights, 0).ok_or(Error::SpawnFailed)?;
                    child_grants[SLOT_AUDIO as usize] = Grant::lend(g.cap(), rights);
                    scope_labels.push(cap.scope_label());
                    template_gates.push(vec![g]);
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
                    if let Some(g) = derive_handle(NET_TCP_CONNECT, rights, 0) {
                        child_grants[SLOT_TCP as usize] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g]);
                    }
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
                AppCap::Dir { name, write } => {
                    let slot_idx = (SLOT_FIRST_DIR as usize) + next_dir_idx;
                    next_dir_idx += 1;
                    dir_names.push(name.clone());
                    if let Some(dir_handle) = self.open_app_sandbox_dir(&manifest.id, name, *write)
                        && let Some(g) = derive_handle(dir_handle.cap(), rights, 0)
                    {
                        child_grants[slot_idx] = Grant::lend(g.cap(), rights);
                        scope_labels.push(cap.scope_label());
                        template_gates.push(vec![g, dir_handle]);
                    }
                }
            }
        }

        let child_id = self.next_child_id;
        self.next_child_id = self.next_child_id.wrapping_add(1).max(1);
        if self.next_child_id >= BADGE_LOGIN_A11Y {
            self.next_child_id = 1;
        }

        let mut args = [0u64; 8];
        args[0] = u64::from(self.core.dark_theme());
        let mut options = format!("app_id={}", manifest.id);
        if !dir_names.is_empty() {
            options.push_str(" dirs=");
            for (i, name) in dir_names.iter().enumerate() {
                if i > 0 {
                    options.push(',');
                }
                options.push_str(name);
            }
        }

        let aspace_bits = if manifest.memory_bits >= 30 {
            22
        } else if manifest.memory_bits >= 29 {
            21
        } else if manifest.memory_bits >= 28 {
            20
        } else if manifest.memory_bits >= 26 {
            19
        } else if manifest.memory_bits >= 24 {
            18
        } else {
            16
        };
        let space_bits = if manifest.memory_bits >= 26 { 12 } else { 10 };
        let stack_bits = if manifest.memory_bits >= 26 { 20 } else { 18 };
        let mut prog = Program {
            mem_bits: manifest.memory_bits,
            aspace_bits,
            space_bits,
            stack_bits,
            grants: &child_grants,
            events: Some(events.cap()),
            args,
            options: options.as_bytes(),
            ..Program::new(&image, child_id)
        };
        let spawned = match spawn(&self.parent, &prog) {
            Ok(c) => Ok(c),
            Err(silica_proc::SpawnError::Kernel(sys::Error::NoMemory)) if prog.mem_bits > MIN_MEMORY_BITS => {
                prog.mem_bits = prog.mem_bits.saturating_sub(1).max(MIN_MEMORY_BITS);
                spawn(&self.parent, &prog)
            }
            Err(e) => Err(e),
        };
        drop(image);
        let _ = mem::trim();

        let child = match spawned {
            Ok(c) => c,
            Err(e) => {
                println!("sessiond: failed to spawn pkg app '{}': {e:?}", manifest.id);
                return Err(Error::SpawnFailed);
            }
        };

        let minted = self.core.on_pkg_app_spawned(&manifest.id, &scope_labels);
        let mut live_grants = Vec::with_capacity(minted.len());
        for (entry, gates) in minted.into_iter().zip(template_gates) {
            live_grants.push(LiveGrant { grant_id: entry.grant_id, gates });
        }

        let now = silica_rt::clock().now();
        self.pkg_restart_entry(&manifest.id).started(now);
        self.running.push(RunningApp { target: LaunchTarget::Package(manifest.id.clone()), child_id, child, events, grants: live_grants });
        println!("sessiond: launched pkg app '{}' v{} (child {})", manifest.id, manifest.version, child_id);
        Ok(())
    }

    /// Revoke `grant_id` in O(1) via `Handle::revoke` (`sys::cap_revoke`) + slot deletion.
    fn revoke_grant_inner(&mut self, grant_id: u64) -> Result<(), Error> {
        let entry = self.core.revoke_grant(grant_id)?;
        for app in &mut self.running {
            if let Some(pos) = app.grants.iter().position(|g| g.grant_id == grant_id) {
                let live = app.grants.swap_remove(pos);
                live.revoke_now();
                break;
            }
        }
        println!("sessiond: revoked grant {} ({} / {})", entry.grant_id, entry.app.display_name(), entry.scope_label);
        self.push_telemetry(true);
        Ok(())
    }

    /// Handle a compositor restart (bit 0 of `slots::EVENTS`): re-sync lock/theme/telemetry,
    /// recreate Login surface if locked, re-arm shell actions, and notify running apps.
    fn handle_compositor_restarted(&mut self) {
        let _running_builtins = self.core.on_compositor_restarted();
        println!("sessiond: compositor restarted (#{}); re-syncing desktop state", self.core.compositor_restarts());

        let locked = self.core.state() == State::Locked;
        let wire = if self.core.dark_theme() { WireTheme::DarkPrism } else { WireTheme::DaylightQuartz };
        let _ = self.compositor.set_theme(wire);
        let _ = self.compositor.set_locked(locked);
        self.push_installed_apps();

        if locked {
            self.login_surface = None;
            let _ = mem::trim();
            self.push_telemetry_inner(true, false);
            self.ensure_login_surface();
        } else {
            self.push_telemetry(true);
        }

        // Notify every running desktop app (built-in and pkgstore) on bit 0 of `slots::EVENTS`.
        for app in &self.running {
            if let Some(sig_cap) = derive_handle(app.events.cap(), Rights::WRITE, SIG_COMPOSITOR_RESTART) {
                let _ = sys::signal(sig_cap.cap());
            }
        }

        self.drain_shell_actions();
    }

    /// Handle a child exit message or kernel fault report arriving on `ENDPOINT`.
    fn handle_child_report(&mut self, msg: &sys::Message) {
        let child_id = msg.badge & !FAULT_BADGE;
        let Some(pos) = self.running.iter().position(|r| r.child_id == child_id) else {
            return;
        };

        let crashed = if msg.badge & FAULT_BADGE != 0 {
            if self.running[pos].child.answer_peer_fault(msg) {
                return;
            }
            println!(
                "sessiond: app '{}' faulted (ip={:#x}, addr={:#x}); reclaiming",
                self.running[pos].target.as_str(),
                msg.words[0],
                msg.words[1]
            );
            true
        } else if msg.info.label() == EXIT_LABEL {
            let status = msg.words[0] as i64;
            println!("sessiond: app '{}' exited with status {}", self.running[pos].target.as_str(), status);
            status != 0
        } else {
            return;
        };

        let mut app = self.running.swap_remove(pos);
        let target = app.target.clone();
        app.revoke_all_grants();
        if app.child.destroy().is_err() {
            println!("sessiond: warning: '{}' memory did not reclaim cleanly", target.as_str());
        }
        let _ = mem::trim();

        match target {
            LaunchTarget::Builtin(app_id) => {
                let should_restart = self.core.on_app_exited(app_id, crashed);
                if should_restart {
                    let now = silica_rt::clock().now();
                    let due = self.restarts[app_id.index()].failed(now);
                    if due <= now {
                        let _ = self.spawn_app(app_id, 0);
                    }
                } else {
                    self.restarts[app_id.index()].cancel();
                    self.save_workspace_state();
                }
            }
            LaunchTarget::Package(pkg_id) => {
                let should_restart = self.core.on_pkg_app_exited(&pkg_id, crashed);
                if should_restart {
                    let now = silica_rt::clock().now();
                    let due = self.pkg_restart_entry(&pkg_id).failed(now);
                    if due <= now {
                        let _ = self.spawn_pkg_app(&pkg_id);
                    }
                } else {
                    self.pkg_restart_entry(&pkg_id).cancel();
                }
            }
        }
        self.push_telemetry(true);
    }

    /// Spawn any crashed app whose `Restarts` backoff deadline has elapsed.
    fn run_due_restarts(&mut self) {
        if self.core.state() != State::Active {
            return;
        }
        let now = silica_rt::clock().now();
        for app_id in AppId::ALL {
            let idx = app_id.index();
            let due = self.restarts[idx].due;
            if due != 0 && due <= now && self.core.app(app_id).should_run && !self.core.app(app_id).running {
                if self.spawn_app(app_id, 0).is_err() {
                    let _ = self.restarts[idx].failed(now);
                }
                self.push_telemetry(true);
            }
        }
        let due_pkgs: Vec<String> = self
            .pkg_restarts
            .iter()
            .filter(|(id, r)| r.due != 0 && r.due <= now && self.core.pkg_app(id).is_some_and(|rec| rec.should_run && !rec.running))
            .map(|(id, _)| id.clone())
            .collect();
        for pkg_id in due_pkgs {
            if self.spawn_pkg_app(&pkg_id).is_err() {
                let _ = self.pkg_restart_entry(&pkg_id).failed(now);
            }
            self.push_telemetry(true);
        }
    }

    /// Compute the next exact wakeup deadline (earliest pending restart backoff or next
    /// clock minute boundary — never busy polling!).
    fn next_wait(&self) -> Wait {
        let now = silica_rt::clock().now();
        let sec_in_min = match silica_rt::time::now() {
            Some(w) => (w.ns / 1_000_000_000) % 60,
            None => (now / 1_000_000_000) % 60,
        };
        let to_next_min = (60 - sec_in_min).max(1).saturating_mul(1_000_000_000);
        let mut deadline = now.saturating_add(to_next_min);

        if self.core.state() == State::Active {
            for r in &self.restarts {
                if r.due != 0 {
                    deadline = deadline.min(r.due);
                }
            }
            for (_, r) in &self.pkg_restarts {
                if r.due != 0 {
                    deadline = deadline.min(r.due);
                }
            }
        }
        Wait::Until(deadline)
    }

    /// Dispatch a `silica.session.Manager` request with full scope enforcement,
    /// handling `status` (ordinal 1) and `list_grants` (ordinal 5) directly so
    /// dynamically discovered `pkgstore` apps and their revocable grants borrow
    /// straight from `self.core`.
    fn answer_session_rpc(
        &mut self,
        caller: Caller,
        request: &[u8],
        caps: CapList<Handle>,
        reply: &mut [u8],
        reply_caps: &mut CapList<Handle>,
    ) -> usize {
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
                    let mut apps: Vec<AppInfo<'_>> = Vec::with_capacity(3 + self.core.pkg_apps().len());
                    for rec in self.core.apps() {
                        apps.push(AppInfo {
                            app_id: rec.app_id.as_str(),
                            name: rec.app_id.display_name(),
                            running: rec.running,
                            restarts: rec.restarts,
                        });
                    }
                    for rec in self.core.pkg_apps() {
                        apps.push(AppInfo {
                            app_id: rec.manifest.id.as_str(),
                            name: rec.manifest.name.as_str(),
                            running: rec.running,
                            restarts: rec.restarts,
                        });
                    }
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
                            app_id: g.app.as_str(),
                            app_name: g.app.display_name(),
                            scope_label: g.scope_label.as_str(),
                            active: g.active,
                        })
                        .collect();
                    let rep = ListGrantsReply { grants: Array::new(&grants) };
                    return rep.encode_message(reply, reply_caps).unwrap_or_else(|_| {
                        status_reply(reply, reply_caps, ListGrantsRequest::ORDINAL, session_mgr::VERSION, Status::ReplyTooLarge)
                    });
                }
                _ => {}
            }
        }
        session_mgr::dispatch_scoped(self, caller, request, caps, reply, reply_caps)
    }

    /// Answer `silica.ui.A11y` requests for the Login surface (`BADGE_LOGIN_A11Y`).
    fn answer_login_a11y(&mut self, request: &[u8], caps: CapList<Handle>, reply: &mut [u8], reply_caps: &mut CapList<Handle>) -> usize {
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
                if let Some(ref ls) = self.login_surface {
                    let (page, total, generation) = ls.a11y.snapshot_page(req.start_index, 3200);
                    let wire_nodes: Vec<a11y::Node<'_>> = page.iter().map(|n| n.to_wire()).collect();
                    let rep = a11y::SnapshotReply { nodes: Array::new(&wire_nodes), total, generation };
                    match rep.encode_message(reply, reply_caps) {
                        Ok(n) => n,
                        Err(_) => status_reply(reply, reply_caps, 1, a11y::VERSION, Status::ReplyTooLarge),
                    }
                } else {
                    let rep = a11y::SnapshotReply { nodes: Array::new(&[]), total: 0, generation: 0 };
                    rep.encode_message(reply, reply_caps).unwrap_or(0)
                }
            }
            2 => {
                let req = match a11y::PerformRequest::decode_message(request, caps) {
                    Ok(r) => r,
                    Err(e) => return status_reply(reply, reply_caps, 2, a11y::VERSION, refusal(e)),
                };
                let mut action = LoginAction::None;
                let res: Result<a11y::PerformReply, A11yError> = match self.login_surface.as_mut() {
                    Some(ls) => match ls.a11y.find(req.node_id) {
                        None => Err(A11yError::UnknownNode),
                        Some(node) => {
                            let name = node.name.clone();
                            match req.action {
                                A11yAction::Focus => {
                                    ls.a11y.set_focus(Some(req.node_id));
                                    if name == "Theme Toggle" {
                                        ls.focus = LoginFocus::ThemeToggle;
                                    } else if name == "Unlock Session" || name == "Set Passphrase & Unlock" {
                                        ls.focus = LoginFocus::Submit;
                                    } else if name == "Passphrase" {
                                        ls.focus = LoginFocus::Passphrase;
                                    }
                                    action = LoginAction::Redraw;
                                    Ok(a11y::PerformReply {})
                                }
                                A11yAction::Activate => {
                                    if name == "Unlock Session" || name == "Set Passphrase & Unlock" {
                                        action = LoginAction::Submit;
                                        Ok(a11y::PerformReply {})
                                    } else if name == "Theme Toggle" {
                                        action = LoginAction::ToggleTheme;
                                        Ok(a11y::PerformReply {})
                                    } else {
                                        Err(A11yError::UnsupportedAction)
                                    }
                                }
                                _ => Err(A11yError::UnsupportedAction),
                            }
                        }
                    },
                    None => Err(A11yError::UnknownNode),
                };
                let n = match res {
                    Ok(rep) => rep.encode_message(reply, reply_caps),
                    Err(err) => silica_idl_rt::encode_error_reply(reply, reply_caps, 2, a11y::VERSION, &err),
                };
                match action {
                    LoginAction::Redraw => self.render_login_surface(),
                    LoginAction::Submit => self.submit_login_from_ui(),
                    LoginAction::ToggleTheme => {
                        let next = !self.core.dark_theme();
                        self.apply_theme(next);
                    }
                    LoginAction::None => {}
                }
                n.unwrap_or_else(|_| status_reply(reply, reply_caps, 2, a11y::VERSION, Status::ReplyTooLarge))
            }
            _ => status_reply(reply, reply_caps, ordinal, a11y::VERSION, Status::UnknownMethod),
        }
    }

    /// Handle signals arriving on `slots::EVENTS`.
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
            self.push_telemetry_inner(false, false);
            if self.core.state() == State::Locked {
                self.render_login_surface();
            }
        }
        if bits & SIG_TPM_CHANGED != 0 {
            self.refresh_hardware_facts();
            if self.core.state() == State::Locked {
                self.render_login_surface();
            }
        }
        if bits & (SIG_MIXER_RESTART | SIG_NET_RESTART) != 0 {
            self.push_telemetry(false);
        }
        if bits & SIG_PKGSTORE_RESTART != 0 {
            self.discover_pkg_apps();
        }
        if bits & SIG_FSD_RESTART != 0 {
            self.watch_fs();
            if !self.core.is_configured() && self.try_load_credential() && self.core.state() == State::Locked {
                self.render_login_surface();
            }
        }
        if bits & SIG_FS_CHANGED != 0 && !self.core.is_configured() && self.try_load_credential() && self.core.state() == State::Locked {
            self.render_login_surface();
        }
        if bits & SIG_SHELL_ACTION != 0 {
            self.drain_shell_actions();
        }
        if bits & SIG_LOGIN_EVENTS != 0 {
            self.handle_login_events();
        }
    }

    /// Clean shutdown on `silica_rt::END`: wipe passphrases, persist workspace, stop apps, exit 0.
    fn shutdown(&mut self) -> ! {
        wipe_string(&mut self.pass_buf);
        self.save_workspace_state();
        self.login_surface = None;
        for mut app in self.running.drain(..) {
            app.revoke_all_grants();
            let _ = app.child.destroy();
        }
        silica_rt::exit(0)
    }
}

impl session_mgr::Server<Handle> for SessionService {
    fn status<'a>(&'a mut self) -> StatusReply<'a> {
        for (slot, rec) in self.status_apps.iter_mut().zip(self.core.apps().iter()) {
            *slot = AppInfo { app_id: rec.app_id.as_str(), name: rec.app_id.display_name(), running: rec.running, restarts: rec.restarts };
        }
        StatusReply {
            status: SessionStatus {
                state: self.core.state(),
                user: self.core.user(),
                dark_theme: self.core.dark_theme(),
                tpm_verified: self.core.tpm_verified(),
                compositor_restarts: self.core.compositor_restarts(),
                apps: Array::new(&self.status_apps),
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
        self.launch_inner(app_id)?;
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
}

/// Read up to `max_bytes` from an open `silica.fs.File`, rejecting empty or oversized files.
fn read_file_bounded(f: &mut file::Client<Channel, Handle>, max_bytes: usize) -> Option<Vec<u8>> {
    let size = f.stat().ok()?.stat.size as usize;
    if size == 0 || size > max_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(size.min(64 * 1024));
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

/// Load persisted workspace state from `slots::KEEP` if the magic header and length are valid.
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

/// Load restart-cached `CRD1` credential from `slots::KEEP` if present.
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

fn main(info: &'static ProcessInfo) -> i64 {
    let Some(scratch) = mem::reserve(1 << 20, 1 << 21) else {
        println!("ERROR: sessiond: no address space for child spawning");
        return 1;
    };
    let parent = Parent { fault: ENDPOINT, ..Parent::of(info, ENDPOINT, scratch) };
    let mut service = SessionService::new(parent);

    // Load sealed credentials (watching fsd for late volume mounts), probe hardware facts,
    // and discover + publish installed pkgstore apps to the compositor.
    service.watch_fs();
    let _ = service.try_load_credential();
    service.watch_tpm();
    service.refresh_hardware_facts();
    service.discover_pkg_apps();

    // Sync initial theme, lock state, shell-action wakeups, telemetry, and Login screen.
    let wire_theme = if service.core.dark_theme() { WireTheme::DarkPrism } else { WireTheme::DaylightQuartz };
    let _ = service.compositor.set_theme(wire_theme);
    let _ = service.compositor.set_locked(true);
    service.drain_shell_actions();
    service.push_telemetry(true);
    service.ensure_login_surface();

    println!(
        "sessiond: ready (configured={}, tpm_verified={}, theme={})",
        service.core.is_configured(),
        service.core.tpm_verified(),
        if service.core.dark_theme() { "dark" } else { "light" }
    );

    let mut listener = Listener::new(ENDPOINT);
    loop {
        let wait = service.next_wait();
        match listener.recv_listening(slots::EVENTS, wait) {
            Ok(msg) => {
                if let Some(bits) = msg.signals() {
                    service.handle_signals(bits);
                    continue;
                }
                let badge = msg.badge;
                if badge & FAULT_BADGE != 0 || badge < BADGE_LOGIN_A11Y {
                    service.handle_child_report(&msg);
                } else if badge == BADGE_LOGIN_A11Y {
                    listener.answer(&msg, |req, caps, reply, reply_caps| service.answer_login_a11y(req, caps, reply, reply_caps));
                } else {
                    let caller = Caller::new(scope::of(badge));
                    listener.answer(&msg, |req, caps, reply, reply_caps| service.answer_session_rpc(caller, req, caps, reply, reply_caps));
                }
            }
            Err(sys::Error::Timeout) => {
                service.run_due_restarts();
                service.push_telemetry(false);
            }
            Err(_) => {
                println!("ERROR: sessiond: service endpoint lost");
                return 1;
            }
        }
    }
}
