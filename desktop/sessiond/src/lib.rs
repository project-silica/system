//! Pure `#![no_std]` session, authentication, capability-grant ledger,
//! telemetry formatting, and workspace-state persistence core for `sessiond`
//! (`silica.session.Manager`).
//!
//! Kept free of kernel syscalls and `unsafe` so the entire state machine,
//! constant-time credential verification, revocation ledger, compositor
//! restart recovery, and workspace serialization can be verified directly
//! on the host with `cargo test`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use silica_formats::blake2s::Blake2s;
use silica_pkg::DIGEST as PKG_DIGEST;
use silica_pkg::app::{AppManifest, RESERVED_IDS};
use silica_protocols::session::manager::{Error, State};
use silica_rt::time::Civil;

/// Suggested default username shown on first-boot setup (no hardcoded passphrase exists).
pub const DEFAULT_USER: &str = "silica";
/// Maximum accepted username length in UTF-8 bytes.
pub const MAX_USER_BYTES: usize = 32;
/// Maximum accepted passphrase length in UTF-8 bytes.
pub const MAX_PASSPHRASE_BYTES: usize = 64;
/// Maximum serialized workspace state bytes persisted in `slots::KEEP`.
pub const MAX_WORKSPACE_STATE_BYTES: usize = 512;
/// Maximum number of third-party `pkgstore` desktop applications tracked at once.
pub const MAX_PKG_APPS: usize = 32;
/// Size of the per-credential cryptographic salt in bytes.
pub const CREDENTIAL_SALT_LEN: usize = 16;
/// Default iterated BLAKE2s-256 KDF rounds for local operator credentials.
pub const DEFAULT_KDF_ROUNDS: u32 = 4096;
/// Minimum accepted KDF rounds when decoding a persisted credential record.
pub const MIN_KDF_ROUNDS: u32 = 1024;
/// Maximum accepted KDF rounds when decoding a persisted credential record (DoS bound).
pub const MAX_KDF_ROUNDS: u32 = 262_144;
/// Maximum serialized size of a `CRD1` credential record on disk.
pub const MAX_CREDENTIAL_RECORD_BYTES: usize = 4 + 4 + CREDENTIAL_SALT_LEN + 32 + 1 + MAX_USER_BYTES;

/// Domain-separation key for constant-time salted credential derivation.
const AUTH_DOMAIN: &[u8] = b"silica.sessiond.auth.v2";
/// On-disk magic header for serialized [`CredentialRecord`] files (`/system/session.cred`).
const CRED_MAGIC: [u8; 4] = *b"CRD1";

/// Desktop applications supervised by `sessiond`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AppId {
    Terminal,
    Files,
    Settings,
}

impl AppId {
    /// All known desktop applications in canonical Dock / manifest order.
    pub const ALL: [AppId; 3] = [AppId::Terminal, AppId::Files, AppId::Settings];

    /// Parse a canonical application identifier (`"terminal"`, `"files"`, `"settings"`).
    pub fn parse(s: &str) -> Option<AppId> {
        match s {
            "terminal" => Some(AppId::Terminal),
            "files" => Some(AppId::Files),
            "settings" => Some(AppId::Settings),
            _ => None,
        }
    }

    /// Zero-based index into [`AppId::ALL`].
    pub const fn index(self) -> usize {
        match self {
            AppId::Terminal => 0,
            AppId::Files => 1,
            AppId::Settings => 2,
        }
    }

    /// Canonical identifier matching `files = [...]` and `silica.session.Manager::launch`.
    pub const fn as_str(self) -> &'static str {
        match self {
            AppId::Terminal => "terminal",
            AppId::Files => "files",
            AppId::Settings => "settings",
        }
    }

    /// Human-readable application title shown in the Capability Shield and status views.
    pub const fn display_name(self) -> &'static str {
        match self {
            AppId::Terminal => "Terminal",
            AppId::Files => "Files",
            AppId::Settings => "Settings",
        }
    }

    /// Exact scoped capability templates minted for this application on spawn.
    pub const fn capability_templates(self) -> &'static [&'static str] {
        match self {
            AppId::Terminal => &["Surface", "A11y", "Terminal"],
            AppId::Files => &["Surface", "A11y", "Home Vault (RW)", "Volumes"],
            AppId::Settings => &["Surface", "A11y", "Device Observe", "Audio Control", "Network Observe", "System Observe"],
        }
    }
}

/// Wipe a byte slice so temporary credential or digest material is not left in memory.
#[inline(never)]
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
}

/// Wipe a `String`'s backing buffer before clearing it.
#[inline(never)]
pub fn wipe_string(s: &mut String) {
    // Clearing via a temporary Vec<u8> owns the same allocation without `unsafe`.
    let mut bytes = core::mem::take(s).into_bytes();
    wipe_bytes(&mut bytes);
    bytes.clear();
}

/// Constant-time 32-byte equality comparison.
#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= core::hint::black_box(a[i]) ^ core::hint::black_box(b[i]);
    }
    core::hint::black_box(diff) == 0
}

/// Validate a local desktop username: non-empty, `<= MAX_USER_BYTES`, printable ASCII without
/// whitespace or control characters.
pub fn is_valid_username(user: &str) -> bool {
    !user.is_empty() && user.len() <= MAX_USER_BYTES && user.bytes().all(|b| b.is_ascii_graphic())
}

/// Derive a 32-byte domain-separated, salted, iterated BLAKE2s-256 credential digest.
///
/// Always performs `rounds` keyed BLAKE2s-256 iterations and wipes intermediate state.
pub fn derive_credential_digest(user: &str, pass: &str, salt: &[u8; CREDENTIAL_SALT_LEN], rounds: u32) -> [u8; 32] {
    let mut h0 = {
        let mut hasher = Blake2s::keyed(AUTH_DOMAIN);
        hasher.update(salt);
        hasher.update(&rounds.to_le_bytes());
        hasher.update(&(user.len() as u64).to_le_bytes());
        hasher.update(user.as_bytes());
        hasher.update(&(pass.len() as u64).to_le_bytes());
        hasher.update(pass.as_bytes());
        hasher.finish()
    };
    let mut acc = h0;
    let iters = rounds.max(1);
    for i in 1..iters {
        let mut hasher = Blake2s::keyed(&acc);
        hasher.update(salt);
        hasher.update(&i.to_le_bytes());
        hasher.update(&h0);
        let next = hasher.finish();
        wipe_bytes(&mut acc);
        acc = next;
    }
    wipe_bytes(&mut h0);
    acc
}

/// Persisted salted credential record (`CRD1` format) stored on the sealed `fsd` volume
/// (`/system/session.cred`).
///
/// Format (little-endian):
/// `[magic: "CRD1" (4)][rounds: u32 (4)][salt: 16][digest: 32][user_len: u8 (1)][user: user_len]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRecord {
    pub user: String,
    pub salt: [u8; CREDENTIAL_SALT_LEN],
    pub rounds: u32,
    pub digest: [u8; 32],
}

impl CredentialRecord {
    /// Create a new credential record for `(user, pass)` using caller-supplied cryptographic `salt`.
    pub fn create(user: &str, pass: &str, salt: [u8; CREDENTIAL_SALT_LEN], rounds: u32) -> Result<Self, Error> {
        if !is_valid_username(user)
            || pass.is_empty()
            || pass.len() > MAX_PASSPHRASE_BYTES
            || !(MIN_KDF_ROUNDS..=MAX_KDF_ROUNDS).contains(&rounds)
        {
            return Err(Error::BadCredentials);
        }
        let digest = derive_credential_digest(user, pass, &salt, rounds);
        Ok(Self { user: String::from(user), salt, rounds, digest })
    }

    /// Verify `(user, pass)` in constant time against this record, wiping temporary digests.
    pub fn verify(&self, user: &str, pass: &str) -> bool {
        let valid_shape = is_valid_username(user) && !pass.is_empty() && pass.len() <= MAX_PASSPHRASE_BYTES;
        let mut candidate = derive_credential_digest(user, pass, &self.salt, self.rounds);
        let matches = ct_eq_32(&candidate, &self.digest);
        wipe_bytes(&mut candidate);
        valid_shape && matches
    }

    /// Serialize to canonical `CRD1` binary bytes.
    pub fn encode(&self) -> Vec<u8> {
        let user_bytes = self.user.as_bytes();
        let mut out = Vec::with_capacity(4 + 4 + CREDENTIAL_SALT_LEN + 32 + 1 + user_bytes.len());
        out.extend_from_slice(&CRED_MAGIC);
        out.extend_from_slice(&self.rounds.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.digest);
        out.push(user_bytes.len() as u8);
        out.extend_from_slice(user_bytes);
        out
    }

    /// Decode a `CRD1` binary record, failing closed on any bad magic, round bound, or truncation.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        const HEADER_LEN: usize = 4 + 4 + CREDENTIAL_SALT_LEN + 32 + 1;
        if bytes.len() < HEADER_LEN || bytes.len() > MAX_CREDENTIAL_RECORD_BYTES {
            return None;
        }
        if bytes[0..4] != CRED_MAGIC {
            return None;
        }
        let rounds = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if !(MIN_KDF_ROUNDS..=MAX_KDF_ROUNDS).contains(&rounds) {
            return None;
        }
        let mut salt = [0u8; CREDENTIAL_SALT_LEN];
        salt.copy_from_slice(&bytes[8..24]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[24..56]);
        let user_len = bytes[56] as usize;
        if user_len == 0 || user_len > MAX_USER_BYTES || bytes.len() != HEADER_LEN + user_len {
            return None;
        }
        let user = core::str::from_utf8(&bytes[57..57 + user_len]).ok()?;
        if !is_valid_username(user) {
            return None;
        }
        Some(Self { user: String::from(user), salt, rounds, digest })
    }
}

/// Identifies either a built-in desktop application or a dynamically discovered
/// `pkgstore` application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppTarget {
    /// Core built-in desktop application (`terminal`, `files`, `settings`).
    Builtin(AppId),
    /// Third-party application discovered from `pkgstore` via `silica-app.toml`.
    Package { id: String, name: String },
}

impl AppTarget {
    /// Canonical lowercase identifier (`app_id`).
    pub fn as_str(&self) -> &str {
        match self {
            Self::Builtin(id) => id.as_str(),
            Self::Package { id, .. } => id.as_str(),
        }
    }

    /// Human-readable display title shown in Capability Shield and `status`.
    pub fn display_name(&self) -> &str {
        match self {
            Self::Builtin(id) => id.display_name(),
            Self::Package { name, .. } => name.as_str(),
        }
    }
}

/// Launch target resolved from `silica.session.Manager::launch(app_id)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchTarget {
    Builtin(AppId),
    Package(String),
}

impl LaunchTarget {
    /// Canonical application identifier string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Builtin(id) => id.as_str(),
            Self::Package(id) => id.as_str(),
        }
    }
}

/// Runtime tracking record for one third-party `pkgstore` application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgAppRecord {
    pub bundle_id: [u8; PKG_DIGEST],
    pub manifest: AppManifest,
    pub running: bool,
    pub restarts: u32,
    pub should_run: bool,
}

/// One live (or revoked) capability grant held by a desktop application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantEntry {
    pub grant_id: u64,
    pub app: AppTarget,
    pub scope_label: String,
    pub active: bool,
    pub revocable: bool,
}

/// Runtime tracking record for one desktop application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppRecord {
    pub app_id: AppId,
    pub running: bool,
    pub restarts: u32,
    pub should_run: bool,
}

impl AppRecord {
    const fn new(app_id: AppId) -> Self {
        Self { app_id, running: false, restarts: 0, should_run: false }
    }
}

/// Formatted live telemetry ready for `silica.ui.Compositor::set_telemetry` and the Login card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub clock_hm: String,
    pub date_short: String,
    pub date_long: String,
    pub net_label: String,
    pub net_up: bool,
    pub audio_pct: u32,
    pub audio_muted: bool,
    pub active_grants: u32,
}

/// Persisted workspace preferences restored across `sessiond` restarts and reboots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceState {
    pub dark_theme: bool,
    pub apps: Vec<AppId>,
}

/// Pure session, authentication, grant-ledger, and workspace state machine.
#[derive(Clone, Debug)]
pub struct SessionCore {
    state: State,
    user: String,
    credential: Option<CredentialRecord>,
    dark_theme: bool,
    tpm_verified: bool,
    compositor_restarts: u32,
    apps: [AppRecord; 3],
    pkg_apps: Vec<PkgAppRecord>,
    grants: Vec<GrantEntry>,
    next_grant_id: u64,
}

impl Default for SessionCore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionCore {
    /// Create a fresh locked, unconfigured session with truthful initial telemetry
    /// (`tpm_verified = false`, no hardcoded passphrase).
    pub fn new() -> Self {
        Self {
            state: State::Locked,
            user: String::from(DEFAULT_USER),
            credential: None,
            dark_theme: false,
            tpm_verified: false,
            compositor_restarts: 0,
            apps: [AppRecord::new(AppId::Terminal), AppRecord::new(AppId::Files), AppRecord::new(AppId::Settings)],
            pkg_apps: Vec::new(),
            grants: Vec::new(),
            next_grant_id: 1,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    /// Whether a sealed local operator credential has been loaded or provisioned.
    pub fn is_configured(&self) -> bool {
        self.credential.is_some()
    }

    /// Configured operator username, or `""` when no credential has been provisioned yet.
    pub fn credential_user(&self) -> &str {
        self.credential.as_ref().map_or("", |c| c.user.as_str())
    }

    /// Load a previously sealed `CRD1` credential record from persistent storage.
    pub fn load_credential(&mut self, bytes: &[u8]) -> bool {
        let Some(rec) = CredentialRecord::decode(bytes) else {
            return false;
        };
        self.user = rec.user.clone();
        self.credential = Some(rec);
        true
    }

    /// Provision initial local operator credentials (when unconfigured) or rotate them
    /// (requiring valid `current_passphrase` when already configured).
    ///
    /// Returns the new [`CredentialRecord`] so the service binary can persist it atomically
    /// to sealed storage.
    pub fn set_credentials(
        &mut self,
        user: &str,
        current_passphrase: &str,
        new_passphrase: &str,
        salt: [u8; CREDENTIAL_SALT_LEN],
    ) -> Result<CredentialRecord, Error> {
        if let Some(ref existing) = self.credential
            && !existing.verify(&existing.user, current_passphrase)
        {
            return Err(Error::BadCredentials);
        }
        let rec = CredentialRecord::create(user, new_passphrase, salt, DEFAULT_KDF_ROUNDS)?;
        self.user = rec.user.clone();
        self.credential = Some(rec.clone());
        Ok(rec)
    }

    pub fn dark_theme(&self) -> bool {
        self.dark_theme
    }

    pub fn set_dark_theme(&mut self, dark: bool) {
        self.dark_theme = dark;
    }

    pub fn tpm_verified(&self) -> bool {
        self.tpm_verified
    }

    pub fn set_tpm_verified(&mut self, verified: bool) {
        self.tpm_verified = verified;
    }

    pub fn compositor_restarts(&self) -> u32 {
        self.compositor_restarts
    }

    pub fn apps(&self) -> &[AppRecord; 3] {
        &self.apps
    }

    pub fn app(&self, id: AppId) -> &AppRecord {
        &self.apps[id.index()]
    }

    /// Discovered third-party `pkgstore` applications.
    pub fn pkg_apps(&self) -> &[PkgAppRecord] {
        &self.pkg_apps
    }

    /// Look up one discovered third-party `pkgstore` application by manifest `id`.
    pub fn pkg_app(&self, id: &str) -> Option<&PkgAppRecord> {
        self.pkg_apps.iter().find(|p| p.manifest.id == id)
    }

    /// Register or refresh one discovered third-party `pkgstore` application.
    ///
    /// Rejects reserved built-in IDs and enforces [`MAX_PKG_APPS`].
    pub fn register_pkg_app(&mut self, bundle_id: [u8; PKG_DIGEST], manifest: AppManifest) -> bool {
        if RESERVED_IDS.contains(&manifest.id.as_str()) {
            return false;
        }
        if let Some(existing) = self.pkg_apps.iter_mut().find(|p| p.manifest.id == manifest.id) {
            existing.bundle_id = bundle_id;
            existing.manifest = manifest;
            return true;
        }
        if self.pkg_apps.len() >= MAX_PKG_APPS {
            return false;
        }
        self.pkg_apps.push(PkgAppRecord { bundle_id, manifest, running: false, restarts: 0, should_run: false });
        true
    }

    /// Replace the discovered `pkgstore` application table with `discovered`,
    /// preserving runtime state for still-present or currently-running apps.
    pub fn sync_pkg_apps(&mut self, discovered: Vec<([u8; PKG_DIGEST], AppManifest)>) {
        let mut next = Vec::new();
        for (bundle_id, manifest) in discovered {
            if RESERVED_IDS.contains(&manifest.id.as_str()) {
                continue;
            }
            if next.iter().any(|p: &PkgAppRecord| p.manifest.id == manifest.id) {
                continue;
            }
            if next.len() >= MAX_PKG_APPS {
                break;
            }
            let prev = self.pkg_apps.iter().find(|p| p.manifest.id == manifest.id);
            next.push(PkgAppRecord {
                bundle_id,
                manifest,
                running: prev.is_some_and(|p| p.running),
                restarts: prev.map_or(0, |p| p.restarts),
                should_run: prev.is_some_and(|p| p.should_run),
            });
        }
        // Keep any still-running package app in the table until it exits.
        for prev in &self.pkg_apps {
            if prev.running && !next.iter().any(|p| p.manifest.id == prev.manifest.id) && next.len() < MAX_PKG_APPS {
                next.push(prev.clone());
            }
        }
        self.pkg_apps = next;
    }

    /// All currently running third-party package app IDs.
    pub fn running_pkg_apps(&self) -> Vec<String> {
        self.pkg_apps.iter().filter(|p| p.running).map(|p| p.manifest.id.clone()).collect()
    }

    /// All grant entries currently tracked in the ledger.
    pub fn grants(&self) -> &[GrantEntry] {
        &self.grants
    }

    /// Iterator over currently active grants.
    pub fn active_grants(&self) -> impl Iterator<Item = &GrantEntry> {
        self.grants.iter().filter(|g| g.active)
    }

    /// Count of currently active capability grants.
    pub fn active_grant_count(&self) -> u32 {
        self.grants.iter().filter(|g| g.active).count() as u32
    }

    /// Authenticate `(user, passphrase)` in constant time against the sealed credential
    /// and transition `Locked -> Active`.
    ///
    /// Fails closed with `Error::BadCredentials` when no credential has been configured yet.
    /// Returns the list of workspace applications marked `should_run` that are not yet running
    /// so the supervisor can restore them immediately upon unlock.
    pub fn login(&mut self, user: &str, passphrase: &str) -> Result<Vec<AppId>, Error> {
        if self.state == State::Active {
            return Err(Error::AlreadyActive);
        }
        let Some(ref cred) = self.credential else {
            return Err(Error::BadCredentials);
        };
        if !cred.verify(user, passphrase) {
            return Err(Error::BadCredentials);
        }
        self.user.clear();
        self.user.push_str(user);
        self.state = State::Active;
        Ok(self.apps.iter().filter(|a| a.should_run && !a.running).map(|a| a.app_id).collect())
    }

    /// Lock the desktop session immediately (idempotent if already locked).
    pub fn lock(&mut self) -> Result<(), Error> {
        self.state = State::Locked;
        Ok(())
    }

    /// Validate `Active` state and request launching `app_id`.
    ///
    /// Returns `Ok(true)` if the application needs to be spawned, or `Ok(false)` if it is
    /// already running (idempotent single-instance launch).
    pub fn launch(&mut self, app_id: AppId) -> Result<bool, Error> {
        if self.state != State::Active {
            return Err(Error::Locked);
        }
        let rec = &mut self.apps[app_id.index()];
        rec.should_run = true;
        Ok(!rec.running)
    }

    /// Parse `app_id` and call [`SessionCore::launch`]. Refuses with `Error::Locked` first
    /// whenever the session is locked.
    pub fn launch_by_name(&mut self, app_id: &str) -> Result<(AppId, bool), Error> {
        if self.state != State::Active {
            return Err(Error::Locked);
        }
        let id = AppId::parse(app_id).ok_or(Error::UnknownApp)?;
        let needs_spawn = self.launch(id)?;
        Ok((id, needs_spawn))
    }

    /// Resolve `app_id` (including optional sub-target like `"settings:audio"` or
    /// `"settings:network"`) against both built-in apps and discovered `pkgstore` apps.
    ///
    /// Refuses with `Error::Locked` whenever the session is locked, and returns
    /// `Ok((target, needs_spawn))` with idempotent single-instance tracking.
    pub fn launch_target(&mut self, app_id: &str) -> Result<(LaunchTarget, bool), Error> {
        if self.state != State::Active {
            return Err(Error::Locked);
        }
        let (base_id, _) = parse_launch_spec(app_id);
        if let Some(builtin) = AppId::parse(base_id) {
            let needs_spawn = self.launch(builtin)?;
            return Ok((LaunchTarget::Builtin(builtin), needs_spawn));
        }
        let Some(rec) = self.pkg_apps.iter_mut().find(|p| p.manifest.id == base_id) else {
            return Err(Error::UnknownApp);
        };
        rec.should_run = true;
        Ok((LaunchTarget::Package(rec.manifest.id.clone()), !rec.running))
    }

    /// Record that `app_id` has been spawned and mint its fresh scoped [`GrantEntry`] records.
    pub fn on_app_spawned(&mut self, app_id: AppId) -> Vec<GrantEntry> {
        let rec = &mut self.apps[app_id.index()];
        rec.running = true;
        rec.should_run = true;
        // Drop any stale inactive grants for this app before minting fresh ones.
        self.grants.retain(|g| g.app != AppTarget::Builtin(app_id));
        let mut minted = Vec::new();
        for &scope_label in app_id.capability_templates() {
            let grant_id = self.next_grant_id;
            self.next_grant_id = self.next_grant_id.saturating_add(1);
            let entry = GrantEntry {
                grant_id,
                app: AppTarget::Builtin(app_id),
                scope_label: String::from(scope_label),
                active: true,
                revocable: true,
            };
            self.grants.push(entry.clone());
            minted.push(entry);
        }
        minted
    }

    /// Record that third-party package app `app_id` has been spawned and mint fresh
    /// revocable [`GrantEntry`] records for each granted scope label.
    pub fn on_pkg_app_spawned(&mut self, app_id: &str, scope_labels: &[String]) -> Vec<GrantEntry> {
        let Some(rec) = self.pkg_apps.iter_mut().find(|p| p.manifest.id == app_id) else {
            return Vec::new();
        };
        rec.running = true;
        rec.should_run = true;
        let target = AppTarget::Package { id: rec.manifest.id.clone(), name: rec.manifest.name.clone() };
        self.grants.retain(|g| g.app.as_str() != app_id);
        let mut minted = Vec::with_capacity(scope_labels.len());
        for label in scope_labels {
            let grant_id = self.next_grant_id;
            self.next_grant_id = self.next_grant_id.saturating_add(1);
            let entry = GrantEntry { grant_id, app: target.clone(), scope_label: label.clone(), active: true, revocable: true };
            self.grants.push(entry.clone());
            minted.push(entry);
        }
        minted
    }

    /// Record that `app_id` exited (cleanly or due to a crash/fault).
    ///
    /// Deactivates and removes all capability grants held by `app_id`, increments its
    /// restart counter on crash, and returns whether the supervisor should restart it.
    pub fn on_app_exited(&mut self, app_id: AppId, crashed: bool) -> bool {
        let rec = &mut self.apps[app_id.index()];
        rec.running = false;
        if crashed {
            rec.restarts = rec.restarts.saturating_add(1);
        } else {
            rec.should_run = false;
        }
        self.grants.retain(|g| g.app != AppTarget::Builtin(app_id));
        rec.should_run && self.state == State::Active
    }

    /// Stop restarting built-in `app_id`: it crashed again soon after each
    /// start ([`keeps_crashing`]). It stays closed until launched again.
    pub fn give_up_app(&mut self, app_id: AppId) {
        self.apps[app_id.index()].should_run = false;
    }

    /// Stop restarting package app `app_id`, as [`SessionCore::give_up_app`].
    pub fn give_up_pkg_app(&mut self, app_id: &str) {
        if let Some(rec) = self.pkg_apps.iter_mut().find(|p| p.manifest.id == app_id) {
            rec.should_run = false;
        }
    }

    /// Record that third-party package app `app_id` exited (cleanly or crashed).
    pub fn on_pkg_app_exited(&mut self, app_id: &str, crashed: bool) -> bool {
        self.grants.retain(|g| g.app.as_str() != app_id);
        let Some(rec) = self.pkg_apps.iter_mut().find(|p| p.manifest.id == app_id) else {
            return false;
        };
        rec.running = false;
        if crashed {
            rec.restarts = rec.restarts.saturating_add(1);
        } else {
            rec.should_run = false;
        }
        rec.should_run && self.state == State::Active
    }

    /// Mark `grant_id` inactive and return its [`GrantEntry`] so the service binary can
    /// invoke O(1) kernel capability revocation (`cap_revoke` / `cap_delete`).
    ///
    /// Idempotent: revoking an unknown or already-revoked `grant_id` returns `Err(Error::UnknownGrant)`.
    pub fn revoke_grant(&mut self, grant_id: u64) -> Result<GrantEntry, Error> {
        let entry = self.grants.iter_mut().find(|g| g.grant_id == grant_id && g.active).ok_or(Error::UnknownGrant)?;
        entry.active = false;
        Ok(entry.clone())
    }

    /// Handle a compositor restart notification: increments `compositor_restarts`, transitions
    /// briefly through `State::Restoring` before returning to the previous state, and returns
    /// the list of running apps to notify/re-sync.
    pub fn on_compositor_restarted(&mut self) -> Vec<AppId> {
        let prev = self.state;
        self.state = State::Restoring;
        self.compositor_restarts = self.compositor_restarts.saturating_add(1);
        let running: Vec<AppId> = self.apps.iter().filter(|a| a.running).map(|a| a.app_id).collect();
        self.state = prev;
        running
    }

    /// Format live telemetry bound to this session's active grant count.
    pub fn format_telemetry(
        &self,
        wall_secs: Option<u64>,
        uptime_secs: u64,
        net_up: bool,
        net_speed_label: &str,
        audio_pct: u32,
        audio_muted: bool,
    ) -> TelemetrySnapshot {
        format_telemetry(wall_secs, uptime_secs, net_up, net_speed_label, audio_pct, audio_muted, self.active_grant_count())
    }

    /// Snapshot current workspace preferences (`theme` and active `should_run` apps).
    pub fn workspace_state(&self) -> WorkspaceState {
        WorkspaceState { dark_theme: self.dark_theme, apps: self.apps.iter().filter(|a| a.should_run).map(|a| a.app_id).collect() }
    }

    /// Encode current workspace preferences as compact `key=value` text.
    pub fn encode_state(&self) -> String {
        encode_state(&self.workspace_state())
    }

    /// Apply a decoded [`WorkspaceState`] onto this session (restoring theme and app list).
    pub fn apply_workspace_state(&mut self, ws: &WorkspaceState) {
        self.dark_theme = ws.dark_theme;
        for rec in &mut self.apps {
            rec.should_run = ws.apps.contains(&rec.app_id);
        }
    }
}

const MONTHS_SHORT: [&str; 12] = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"];
const MONTHS_LONG: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/// Format UTC wall-clock (or monotonic uptime fallback), network link label, audio level,
/// and active capability grant count for the bottom Telemetry Rail and Login screen.
pub fn format_telemetry(
    wall_secs: Option<u64>,
    uptime_secs: u64,
    net_up: bool,
    net_speed_label: &str,
    audio_pct: u32,
    audio_muted: bool,
    active_grants: u32,
) -> TelemetrySnapshot {
    let (clock_hm, date_short, date_long) = match wall_secs {
        Some(secs) => {
            let civil = Civil::from_unix(secs);
            let m_idx = (civil.month.saturating_sub(1) as usize).min(11);
            // 1970-01-01 was Thursday (index 4 when Sunday = 0).
            let dow = ((secs / 86_400).wrapping_add(4) % 7) as usize;
            (
                format!("{:02}:{:02}", civil.hour, civil.minute),
                format!("{} {}", MONTHS_SHORT[m_idx], civil.day),
                format!("{}, {} {}", WEEKDAYS[dow], MONTHS_LONG[m_idx], civil.day),
            )
        }
        None => {
            let days = uptime_secs / 86_400;
            let hours = (uptime_secs / 3600) % 24;
            let mins = (uptime_secs / 60) % 60;
            (format!("{:02}:{:02}", hours, mins), format!("UP {}d", days), format!("Uptime {}d {:02}h {:02}m", days, hours, mins))
        }
    };

    let net_label = if net_up && !net_speed_label.is_empty() { String::from(net_speed_label) } else { String::from("Offline") };

    TelemetrySnapshot { clock_hm, date_short, date_long, net_label, net_up, audio_pct: audio_pct.min(100), audio_muted, active_grants }
}

/// Serialize a [`WorkspaceState`] into compact `key=value` text:
/// ```text
/// theme=dark
/// apps=terminal,files
/// ```
pub fn encode_state(state: &WorkspaceState) -> String {
    let theme_val = if state.dark_theme { "dark" } else { "light" };
    let mut apps_str = String::new();
    for (i, app) in state.apps.iter().enumerate() {
        if i > 0 {
            apps_str.push(',');
        }
        apps_str.push_str(app.as_str());
    }
    format!("theme={theme_val}\napps={apps_str}\n")
}

/// Decode a [`WorkspaceState`] from `key=value` text.
///
/// Totally resilient to truncated, empty, malformed, oversized, or hostile input:
/// ignores unknown keys/apps, deduplicates apps, and never panics.
pub fn decode_state(input: &str) -> WorkspaceState {
    let mut out = WorkspaceState::default();
    let bounded = match input.get(..MAX_WORKSPACE_STATE_BYTES) {
        Some(prefix) => prefix,
        None => input,
    };
    for raw_line in bounded.lines().take(32) {
        let line = raw_line.trim();
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim();
        let value = value.trim();
        match key {
            "theme" => match value {
                "dark" => out.dark_theme = true,
                "light" => out.dark_theme = false,
                _ => {}
            },
            "apps" => {
                out.apps.clear();
                for token in value.split(',').take(8) {
                    if let Some(app) = AppId::parse(token.trim())
                        && !out.apps.contains(&app)
                    {
                        out.apps.push(app);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether an app that has crashed `streak` times in a row, each soon after
/// it started (`silica_proc::Restarts::streak`), is left closed rather than
/// started again: it is restarted once, so a passing failure costs the user
/// nothing, and not twice, so one that fails the same way each time does not
/// open and close its window over and over (Servo out of memory on its
/// first web page, 2026-12-11: started six times in a row, without end).
pub fn keeps_crashing(streak: u32) -> bool {
    streak > 1
}

/// Split a launch specification such as `"settings:audio"` into `(base_app_id, optional_sub_arg)`.
#[inline]
pub fn parse_launch_spec(spec: &str) -> (&str, Option<&str>) {
    match spec.split_once(':') {
        Some((base, sub)) if !sub.is_empty() => (base, Some(sub)),
        Some((base, _)) => (base, None),
        None => (spec, None),
    }
}

/// Map a `settings:<tab>` sub-target name to its numeric tab argument (`args[1]`).
#[inline]
pub fn settings_tab_arg(sub: Option<&str>) -> u64 {
    match sub {
        Some(s) if s.eq_ignore_ascii_case("audio") => 1,
        Some(s) if s.eq_ignore_ascii_case("input") => 2,
        Some(s) if s.eq_ignore_ascii_case("network") => 3,
        Some(s) if s.eq_ignore_ascii_case("system") => 4,
        _ => 0,
    }
}

/// Resolve a `Compositor::poll_audio_action` reply against current `(volume_pct, muted)` state.
///
/// Returns `Some((next_vol, next_muted))` when either `volume_pct != 0xFFFF_FFFF` or
/// `mute_action != 0` (`1` = unmute, `2` = mute); returns `None` when unchanged.
#[inline]
pub fn apply_audio_action(cur_vol: u32, cur_muted: bool, volume_pct: u32, mute_action: u32) -> Option<(u32, bool)> {
    if volume_pct == 0xFFFF_FFFF && mute_action == 0 {
        return None;
    }
    let next_vol = if volume_pct != 0xFFFF_FFFF { volume_pct.min(100) } else { cur_vol.min(100) };
    let next_muted = match mute_action {
        1 => false,
        2 => true,
        _ => cur_muted,
    };
    Some((next_vol, next_muted))
}

/// Decode a USB HID keyboard usage (page 7) into an ASCII printable character when
/// a surface event carries `ch == 0` (e.g. raw HID key injection).
pub fn hid_usage_to_ascii(usage: u16, shift: bool) -> Option<char> {
    let ch = match usage {
        0x04..=0x1D => {
            let base = if shift { b'A' } else { b'a' };
            (base + (usage as u8 - 0x04)) as char
        }
        0x1E => {
            if shift {
                '!'
            } else {
                '1'
            }
        }
        0x1F => {
            if shift {
                '@'
            } else {
                '2'
            }
        }
        0x20 => {
            if shift {
                '#'
            } else {
                '3'
            }
        }
        0x21 => {
            if shift {
                '$'
            } else {
                '4'
            }
        }
        0x22 => {
            if shift {
                '%'
            } else {
                '5'
            }
        }
        0x23 => {
            if shift {
                '^'
            } else {
                '6'
            }
        }
        0x24 => {
            if shift {
                '&'
            } else {
                '7'
            }
        }
        0x25 => {
            if shift {
                '*'
            } else {
                '8'
            }
        }
        0x26 => {
            if shift {
                '('
            } else {
                '9'
            }
        }
        0x27 => {
            if shift {
                ')'
            } else {
                '0'
            }
        }
        0x2C => ' ',
        0x2D => {
            if shift {
                '_'
            } else {
                '-'
            }
        }
        0x2E => {
            if shift {
                '+'
            } else {
                '='
            }
        }
        0x2F => {
            if shift {
                '{'
            } else {
                '['
            }
        }
        0x30 => {
            if shift {
                '}'
            } else {
                ']'
            }
        }
        0x31 => {
            if shift {
                '|'
            } else {
                '\\'
            }
        }
        0x33 => {
            if shift {
                ':'
            } else {
                ';'
            }
        }
        0x34 => {
            if shift {
                '"'
            } else {
                '\''
            }
        }
        0x35 => {
            if shift {
                '~'
            } else {
                '`'
            }
        }
        0x36 => {
            if shift {
                '<'
            } else {
                ','
            }
        }
        0x37 => {
            if shift {
                '>'
            } else {
                '.'
            }
        }
        0x38 => {
            if shift {
                '?'
            } else {
                '/'
            }
        }
        _ => return None,
    };
    Some(ch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const TEST_USER: &str = "operator";
    const TEST_PASS: &str = "correct-horse-battery";
    const TEST_SALT: [u8; CREDENTIAL_SALT_LEN] = [0x42; CREDENTIAL_SALT_LEN];

    fn configured_core() -> SessionCore {
        let mut core = SessionCore::new();
        core.set_credentials(TEST_USER, "", TEST_PASS, TEST_SALT).expect("provision initial credential");
        core
    }

    #[test]
    fn salted_credential_record_verification_and_binary_roundtrip() {
        let rec = CredentialRecord::create(TEST_USER, TEST_PASS, TEST_SALT, DEFAULT_KDF_ROUNDS).expect("create");
        assert!(rec.verify(TEST_USER, TEST_PASS));
        assert!(!rec.verify(TEST_USER, "wrong"));
        assert!(!rec.verify(TEST_USER, "correct-horse-battery "));
        assert!(!rec.verify("OPERATOR", TEST_PASS));
        assert!(!rec.verify("root", TEST_PASS));
        assert!(!rec.verify("", TEST_PASS));
        assert!(!rec.verify(TEST_USER, ""));
        assert!(!rec.verify("", ""));
        // Overlong passphrase rejected cleanly
        let long = "a".repeat(MAX_PASSPHRASE_BYTES + 1);
        assert!(!rec.verify(TEST_USER, &long));

        // Different salt produces distinct digest for identical credentials
        let rec2 = CredentialRecord::create(TEST_USER, TEST_PASS, [0x99; CREDENTIAL_SALT_LEN], DEFAULT_KDF_ROUNDS).expect("create2");
        assert_ne!(rec.digest, rec2.digest);

        // CRD1 encode/decode round-trip
        let raw = rec.encode();
        assert_eq!(CredentialRecord::decode(&raw), Some(rec.clone()));

        // Hostile / corrupted / out-of-range CRD1 bytes fail closed
        assert_eq!(CredentialRecord::decode(&[]), None);
        assert_eq!(CredentialRecord::decode(&raw[..raw.len() - 1]), None);
        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert_eq!(CredentialRecord::decode(&bad_magic), None);
        let mut bad_rounds = raw.clone();
        bad_rounds[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(CredentialRecord::decode(&bad_rounds), None);
        let mut huge_rounds = raw.clone();
        huge_rounds[4..8].copy_from_slice(&(MAX_KDF_ROUNDS + 1).to_le_bytes());
        assert_eq!(CredentialRecord::decode(&huge_rounds), None);
        let mut trailing = raw.clone();
        trailing.push(0);
        assert_eq!(CredentialRecord::decode(&trailing), None);
    }

    #[test]
    fn locked_session_refuses_launch_and_login_unlocks() {
        let mut core = configured_core();
        assert_eq!(core.state(), State::Locked);
        assert_eq!(core.launch(AppId::Terminal), Err(Error::Locked));
        assert_eq!(core.launch_by_name("terminal"), Err(Error::Locked));
        assert_eq!(core.launch_by_name("bogus"), Err(Error::Locked));

        // Bad credentials stay locked
        assert_eq!(core.login(TEST_USER, "badpass"), Err(Error::BadCredentials));
        assert_eq!(core.state(), State::Locked);

        // Valid login unlocks
        let restore = core.login(TEST_USER, TEST_PASS).expect("valid login");
        assert!(restore.is_empty());
        assert_eq!(core.state(), State::Active);
        assert_eq!(core.user(), TEST_USER);

        // Second login returns AlreadyActive
        assert_eq!(core.login(TEST_USER, TEST_PASS), Err(Error::AlreadyActive));

        // Active session allows known apps and rejects unknown ones
        assert_eq!(core.launch_by_name("unknown"), Err(Error::UnknownApp));
        assert_eq!(core.launch(AppId::Terminal), Ok(true));
        assert!(core.app(AppId::Terminal).should_run);

        // Lock transitions back to Locked and is idempotent
        assert_eq!(core.lock(), Ok(()));
        assert_eq!(core.state(), State::Locked);
        assert_eq!(core.lock(), Ok(()));
        assert_eq!(core.launch(AppId::Files), Err(Error::Locked));
    }

    #[test]
    fn grant_creation_listing_and_o1_revocation() {
        let mut core = configured_core();
        core.login(TEST_USER, TEST_PASS).unwrap();

        let term_grants = core.on_app_spawned(AppId::Terminal);
        assert_eq!(term_grants.len(), 3);
        assert_eq!(term_grants.iter().map(|g| g.scope_label.as_str()).collect::<Vec<_>>(), vec!["Surface", "A11y", "Terminal"]);
        assert_eq!(core.active_grant_count(), 3);

        let files_grants = core.on_app_spawned(AppId::Files);
        assert_eq!(files_grants.len(), 4);
        assert_eq!(
            files_grants.iter().map(|g| g.scope_label.as_str()).collect::<Vec<_>>(),
            vec!["Surface", "A11y", "Home Vault (RW)", "Volumes"]
        );

        let settings_grants = core.on_app_spawned(AppId::Settings);
        assert_eq!(settings_grants.len(), 6);
        assert_eq!(
            settings_grants.iter().map(|g| g.scope_label.as_str()).collect::<Vec<_>>(),
            vec!["Surface", "A11y", "Device Observe", "Audio Control", "Network Observe", "System Observe"]
        );
        assert_eq!(core.active_grant_count(), 13);

        // Idempotent launch of already-running app returns Ok(false)
        assert_eq!(core.launch(AppId::Files), Ok(false));

        // Revoke one grant and verify second revoke is idempotent UnknownGrant
        let target_id = files_grants[2].grant_id;
        let revoked = core.revoke_grant(target_id).expect("revoke active grant");
        assert_eq!(revoked.app, AppTarget::Builtin(AppId::Files));
        assert_eq!(revoked.scope_label, "Home Vault (RW)");
        assert!(!revoked.active);
        assert_eq!(core.active_grant_count(), 12);
        assert_eq!(core.revoke_grant(target_id), Err(Error::UnknownGrant));
        assert_eq!(core.revoke_grant(999_999), Err(Error::UnknownGrant));

        // Crash exit removes app's grants, bumps restart count, and asks to restart
        assert!(core.on_app_exited(AppId::Terminal, true));
        assert!(!core.app(AppId::Terminal).running);
        assert_eq!(core.app(AppId::Terminal).restarts, 1);
        assert_eq!(core.active_grant_count(), 9);

        // Clean exit (window closed) clears should_run and does not restart
        assert!(!core.on_app_exited(AppId::Settings, false));
        assert!(!core.app(AppId::Settings).should_run);
        assert_eq!(core.app(AppId::Settings).restarts, 0);
        assert_eq!(core.active_grant_count(), 3);
    }

    #[test]
    fn compositor_restart_recovery_tracks_count_and_running_apps() {
        let mut core = configured_core();
        core.login(TEST_USER, TEST_PASS).unwrap();
        core.on_app_spawned(AppId::Terminal);
        core.on_app_spawned(AppId::Files);

        let to_resync = core.on_compositor_restarted();
        assert_eq!(core.compositor_restarts(), 1);
        assert_eq!(core.state(), State::Active);
        assert_eq!(to_resync, vec![AppId::Terminal, AppId::Files]);

        // Compositor restart while locked preserves Locked state
        core.lock().unwrap();
        let locked_resync = core.on_compositor_restarted();
        assert_eq!(core.compositor_restarts(), 2);
        assert_eq!(core.state(), State::Locked);
        assert_eq!(locked_resync, vec![AppId::Terminal, AppId::Files]);
    }

    #[test]
    fn telemetry_formatting_wall_clock_and_uptime() {
        // 2026-12-09T03:45:00Z -> Wednesday, December 9
        // Days from 1970-01-01 to 2026-12-09:
        // 2026-11-24T01:23:45Z is 1_795_483_425 (verified in silica_rt::time::tests).
        // 2026-11-24T00:00:00Z = 1_795_483_425 - (1*3600 + 23*60 + 45) = 1_795_478_400.
        // + 15 days (Nov 24 -> Dec 9) = 1_795_478_400 + 15 * 86_400 = 1_796_774_400.
        // + 3h 45m = 13_500 -> 1_796_787_900.
        let dec9_0345 = 1_796_787_900u64;
        let t = format_telemetry(Some(dec9_0345), 120, true, "2.5G", 65, false, 3);
        assert_eq!(t.clock_hm, "03:45");
        assert_eq!(t.date_short, "DEC 9");
        assert_eq!(t.date_long, "Wednesday, December 9");
        assert_eq!(t.net_label, "2.5G");
        assert!(t.net_up);
        assert_eq!(t.audio_pct, 65);
        assert!(!t.audio_muted);
        assert_eq!(t.active_grants, 3);

        // Offline network & clamped volume & uptime fallback
        let off = format_telemetry(None, 3 * 3600 + 12 * 60 + 5, false, "1G", 250, true, 0);
        assert_eq!(off.clock_hm, "03:12");
        assert_eq!(off.date_short, "UP 0d");
        assert_eq!(off.net_label, "Offline");
        assert!(!off.net_up);
        assert_eq!(off.audio_pct, 100);
        assert!(off.audio_muted);
        assert_eq!(off.active_grants, 0);
    }

    #[test]
    fn workspace_state_roundtrip_and_hostile_input_resilience() {
        let mut core = configured_core();
        core.set_dark_theme(true);
        core.login(TEST_USER, TEST_PASS).unwrap();
        core.launch(AppId::Terminal).unwrap();
        core.launch(AppId::Files).unwrap();

        let encoded = core.encode_state();
        assert_eq!(encoded, "theme=dark\napps=terminal,files\n");

        let decoded = decode_state(&encoded);
        assert!(decoded.dark_theme);
        assert_eq!(decoded.apps, vec![AppId::Terminal, AppId::Files]);

        // Applying restored workspace state restores apps upon login
        let mut restored = configured_core();
        restored.apply_workspace_state(&decoded);
        assert!(restored.dark_theme());
        let to_launch = restored.login(TEST_USER, TEST_PASS).unwrap();
        assert_eq!(to_launch, vec![AppId::Terminal, AppId::Files]);

        // Hostile, truncated, duplicate, garbage inputs never panic and stay clean
        assert_eq!(decode_state(""), WorkspaceState::default());
        assert_eq!(
            decode_state("theme=garbage\napps=evil,../bin,terminal,terminal,files"),
            WorkspaceState { dark_theme: false, apps: vec![AppId::Terminal, AppId::Files] }
        );
        assert_eq!(decode_state("no_equals_at_all\n=\n==\n\0\0\0"), WorkspaceState::default());
        let huge = "theme=dark\napps=settings\n".repeat(100);
        let parsed_huge = decode_state(&huge);
        assert!(parsed_huge.dark_theme);
        assert_eq!(parsed_huge.apps, vec![AppId::Settings]);
    }

    #[test]
    fn hid_usage_fallback_decodes_ascii() {
        assert_eq!(hid_usage_to_ascii(0x16, false), Some('s'));
        assert_eq!(hid_usage_to_ascii(0x16, true), Some('S'));
        assert_eq!(hid_usage_to_ascii(0x1E, false), Some('1'));
        assert_eq!(hid_usage_to_ascii(0x1E, true), Some('!'));
        assert_eq!(hid_usage_to_ascii(0x2C, false), Some(' '));
        assert_eq!(hid_usage_to_ascii(0xFF, false), None);
    }

    #[test]
    fn pkgstore_app_registration_launch_and_o1_revocation() {
        use silica_pkg::app::{AppManifest, AppManifestError};

        let mut core = configured_core();

        // Forbidden capability manifest is rejected at parse time (fail closed).
        let evil = r#"
[app]
id = "evil-app"
name = "Evil"
version = "1.0"
bin = "bin/evil"
caps = ["ui", "system:power"]
"#;
        assert_eq!(AppManifest::parse(evil), Err(AppManifestError::ForbiddenCap(String::from("system:power"))));

        // Valid third-party manifest registers cleanly.
        let notepad_toml = r#"
[app]
id = "notepad"
name = "Notepad"
version = "0.2.0"
bin = "bin/notepad"
memory_bits = 24
caps = ["ui", "session:observe", "dir:notes:rw"]
"#;
        let manifest = AppManifest::parse(notepad_toml).expect("valid manifest");
        assert!(core.register_pkg_app([0xAB; PKG_DIGEST], manifest.clone()));
        assert_eq!(core.pkg_apps().len(), 1);
        assert_eq!(core.pkg_app("notepad").unwrap().manifest.name, "Notepad");

        // Reserved built-in ID cannot hijack built-in apps even if forged.
        let mut spoofed = manifest.clone();
        spoofed.id = String::from("terminal");
        assert!(!core.register_pkg_app([0xCD; PKG_DIGEST], spoofed));

        // Locked session refuses third-party launch.
        assert_eq!(core.launch_target("notepad"), Err(Error::Locked));

        core.login(TEST_USER, TEST_PASS).unwrap();
        assert_eq!(core.launch_target("notepad"), Ok((LaunchTarget::Package(String::from("notepad")), true)));
        assert_eq!(core.launch_target("unknown-pkg"), Err(Error::UnknownApp));

        // Spawn mints exact capability shield grant entries.
        let labels: Vec<String> = manifest.caps.iter().map(|c| c.scope_label()).collect();
        let minted = core.on_pkg_app_spawned("notepad", &labels);
        assert_eq!(minted.len(), 3);
        assert_eq!(minted[0].app.as_str(), "notepad");
        assert_eq!(minted[0].app.display_name(), "Notepad");
        assert_eq!(minted[2].scope_label, "Dir notes (RW)");
        assert_eq!(core.active_grant_count(), 3);

        // Idempotent second launch while running returns needs_spawn = false.
        assert_eq!(core.launch_target("notepad"), Ok((LaunchTarget::Package(String::from("notepad")), false)));
        assert_eq!(core.running_pkg_apps(), vec![String::from("notepad")]);

        // O(1) grant revocation marks the third-party grant inactive and is idempotent.
        let dir_grant_id = minted[2].grant_id;
        let revoked = core.revoke_grant(dir_grant_id).expect("revoke third-party dir grant");
        assert_eq!(revoked.app.as_str(), "notepad");
        assert_eq!(revoked.scope_label, "Dir notes (RW)");
        assert!(!revoked.active);
        assert_eq!(core.active_grant_count(), 2);
        assert_eq!(core.revoke_grant(dir_grant_id), Err(Error::UnknownGrant));

        // Crash exit removes remaining grants, bumps restarts, and requests restart.
        assert!(core.on_pkg_app_exited("notepad", true));
        assert_eq!(core.pkg_app("notepad").unwrap().restarts, 1);
        assert_eq!(core.active_grant_count(), 0);

        // Clean exit clears should_run and does not restart.
        core.on_pkg_app_spawned("notepad", &labels);
        assert!(!core.on_pkg_app_exited("notepad", false));
        assert!(!core.pkg_app("notepad").unwrap().should_run);
        assert_eq!(core.active_grant_count(), 0);

        // An app that crashes again soon after its restart is left closed
        // until launched again, and a launch starts it.
        assert_eq!(core.launch_target("notepad"), Ok((LaunchTarget::Package(String::from("notepad")), true)));
        core.on_pkg_app_spawned("notepad", &labels);
        assert!(core.on_pkg_app_exited("notepad", true));
        assert!(!keeps_crashing(1), "the first crash in a row is restarted");
        core.on_pkg_app_spawned("notepad", &labels);
        assert!(core.on_pkg_app_exited("notepad", true));
        assert!(keeps_crashing(2), "the second crash in a row is not");
        core.give_up_pkg_app("notepad");
        assert!(!core.pkg_app("notepad").unwrap().should_run);
        assert_eq!(core.launch_target("notepad"), Ok((LaunchTarget::Package(String::from("notepad")), true)));
        assert!(core.pkg_app("notepad").unwrap().should_run);
    }

    #[test]
    fn settings_sub_targets_and_audio_popover_actions_resolve_cleanly() {
        assert_eq!(parse_launch_spec("settings:audio"), ("settings", Some("audio")));
        assert_eq!(parse_launch_spec("settings:network"), ("settings", Some("network")));
        assert_eq!(parse_launch_spec("terminal"), ("terminal", None));
        assert_eq!(settings_tab_arg(Some("audio")), 1);
        assert_eq!(settings_tab_arg(Some("network")), 3);
        assert_eq!(settings_tab_arg(None), 0);

        let mut core = configured_core();
        core.login(TEST_USER, TEST_PASS).unwrap();
        assert_eq!(core.launch_target("settings:audio"), Ok((LaunchTarget::Builtin(AppId::Settings), true)));
        core.on_app_spawned(AppId::Settings);
        assert_eq!(core.launch_target("settings:network"), Ok((LaunchTarget::Builtin(AppId::Settings), false)));

        assert_eq!(apply_audio_action(65, false, 0xFFFF_FFFF, 0), None);
        assert_eq!(apply_audio_action(65, false, 88, 0), Some((88, false)));
        assert_eq!(apply_audio_action(65, false, 0xFFFF_FFFF, 2), Some((65, true)));
        assert_eq!(apply_audio_action(65, true, 120, 1), Some((100, false)));
    }

    #[test]
    fn attack_unconfigured_session_refuses_hardcoded_silica_login() {
        let mut core = SessionCore::new();
        assert!(!core.is_configured());
        assert_eq!(core.credential_user(), "");
        assert_eq!(
            core.login("silica", "silica"),
            Err(Error::BadCredentials),
            "fresh unconfigured session must never accept hardcoded silica/silica credentials"
        );
        assert_eq!(core.state(), State::Locked);
    }

    #[test]
    fn credential_provisioning_rotation_persistence_and_hijack_rejection() {
        let mut core = SessionCore::new();
        assert!(!core.is_configured());

        // First-boot provisioning succeeds with empty current_passphrase.
        let rec1 = core.set_credentials("alice", "", "alpha-pass-1", [0x11; CREDENTIAL_SALT_LEN]).expect("first boot setup");
        assert!(core.is_configured());
        assert_eq!(core.credential_user(), "alice");

        // Attack: attempting to overwrite credentials with empty or wrong current_passphrase fails closed.
        assert_eq!(core.set_credentials("mallory", "", "pwned", [0x22; CREDENTIAL_SALT_LEN]), Err(Error::BadCredentials));
        assert_eq!(core.set_credentials("alice", "wrong-pass", "pwned", [0x22; CREDENTIAL_SALT_LEN]), Err(Error::BadCredentials));
        assert_eq!(core.credential_user(), "alice");

        // Persisting and reloading into a fresh SessionCore preserves authentication.
        let encoded = rec1.encode();
        let mut rebooted = SessionCore::new();
        assert!(rebooted.load_credential(&encoded));
        assert!(rebooted.is_configured());
        assert_eq!(rebooted.credential_user(), "alice");
        assert_eq!(rebooted.login("alice", "wrong"), Err(Error::BadCredentials));
        rebooted.login("alice", "alpha-pass-1").expect("login after reload");
        rebooted.lock().unwrap();

        // Authorized rotation invalidates old passphrase and accepts new passphrase.
        let rec2 =
            rebooted.set_credentials("alice", "alpha-pass-1", "beta-pass-2", [0x33; CREDENTIAL_SALT_LEN]).expect("authorized rotation");
        assert_ne!(rec1.digest, rec2.digest);
        assert_eq!(rebooted.login("alice", "alpha-pass-1"), Err(Error::BadCredentials));
        rebooted.login("alice", "beta-pass-2").expect("login with rotated passphrase");
    }

    #[test]
    fn attack_observe_scope_refused_set_credentials_at_dispatch_scoped() {
        use silica_idl_rt::{Array, Caller, CapList, Header, NoCap, Status, encode_request};
        use silica_protocols::session::manager::{
            self as session_mgr, CredentialStatusReply, CredentialStatusRequest, LaunchReply, ListGrantsReply, LockReply, LoginReply,
            RevokeGrantReply, SessionStatus, SetCredentialsReply, SetCredentialsRequest, SetThemeReply, StatusReply,
        };

        struct DummySession {
            set_calls: usize,
            status_calls: usize,
        }

        impl session_mgr::Server<NoCap> for DummySession {
            fn status<'a>(&'a mut self) -> StatusReply<'a> {
                StatusReply {
                    status: SessionStatus {
                        state: State::Locked,
                        user: "",
                        dark_theme: false,
                        tpm_verified: false,
                        compositor_restarts: 0,
                        apps: Array::new(&[]),
                    },
                }
            }
            fn login<'a>(&'a mut self, _u: &'a str, _p: &'a str) -> Result<LoginReply, Error> {
                Err(Error::BadCredentials)
            }
            fn lock(&mut self) -> Result<LockReply, Error> {
                Ok(LockReply {})
            }
            fn launch<'a>(&'a mut self, _a: &'a str) -> Result<LaunchReply, Error> {
                Err(Error::Locked)
            }
            fn list_grants<'a>(&'a mut self) -> ListGrantsReply<'a> {
                ListGrantsReply { grants: Array::new(&[]) }
            }
            fn revoke_grant(&mut self, _id: u64) -> Result<RevokeGrantReply, Error> {
                Err(Error::UnknownGrant)
            }
            fn set_theme(&mut self, _d: bool) -> Result<SetThemeReply, Error> {
                Ok(SetThemeReply {})
            }
            fn credential_status<'a>(&'a mut self) -> CredentialStatusReply<'a> {
                self.status_calls += 1;
                CredentialStatusReply { configured: false, user: "" }
            }
            fn set_credentials<'a>(&'a mut self, _u: &'a str, _c: &'a str, _n: &'a str) -> Result<SetCredentialsReply, Error> {
                self.set_calls += 1;
                Ok(SetCredentialsReply {})
            }
        }

        let mut srv = DummySession { set_calls: 0, status_calls: 0 };
        let mut req_buf = [0u8; 512];
        let mut reply_buf = [0u8; 256];

        // Attack: observe-only caller tries set_credentials -> Status::PermissionDenied
        let mut req_caps = CapList::<NoCap>::new();
        let req = SetCredentialsRequest { user: "evil", current_passphrase: "", new_passphrase: "pwned" };
        let req_len = encode_request(&mut req_buf, &mut req_caps, SetCredentialsRequest::ORDINAL, session_mgr::VERSION, req).unwrap();
        let mut reply_caps = CapList::<NoCap>::new();
        let n = session_mgr::dispatch_scoped(
            &mut srv,
            Caller::new(session_mgr::scope::OBSERVE),
            &req_buf[..req_len],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        assert_eq!(Header::decode(&reply_buf[..n]).unwrap().status, Status::PermissionDenied);
        assert_eq!(srv.set_calls, 0);

        // Authorized: control caller succeeds
        let mut reply_caps = CapList::<NoCap>::new();
        let n = session_mgr::dispatch_scoped(
            &mut srv,
            Caller::new(session_mgr::scope::CONTROL),
            &req_buf[..req_len],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        assert_eq!(Header::decode(&reply_buf[..n]).unwrap().status, Status::Ok);
        assert_eq!(srv.set_calls, 1);

        // Observe caller is permitted to query credential_status
        let mut req_caps = CapList::<NoCap>::new();
        let sreq = CredentialStatusRequest {};
        let sreq_len = encode_request(&mut req_buf, &mut req_caps, CredentialStatusRequest::ORDINAL, session_mgr::VERSION, sreq).unwrap();
        let mut reply_caps = CapList::<NoCap>::new();
        let n = session_mgr::dispatch_scoped(
            &mut srv,
            Caller::new(session_mgr::scope::OBSERVE),
            &req_buf[..sreq_len],
            CapList::new(),
            &mut reply_buf[..],
            &mut reply_caps,
        );
        assert_eq!(Header::decode(&reply_buf[..n]).unwrap().status, Status::Ok);
        assert_eq!(srv.status_calls, 1);
    }
}
