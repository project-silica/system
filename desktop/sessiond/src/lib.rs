//! Pure `#![no_std]` session, authentication, capability-grant ledger,
//! telemetry formatting, and workspace-state persistence core for `sessiond`
//! (`silica.session.Manager`).
//!
//! Kept free of kernel syscalls and `unsafe` so the entire state machine,
//! constant-time credential verification (TPM DA-sealed or memory-hard KDF),
//! revocation ledger, compositor restart recovery, and workspace serialization
//! can be verified directly on the host with `cargo test`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod power;
pub mod pressure;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_formats::blake2s::Blake2s;
use silica_pkg::DIGEST as PKG_DIGEST;
use silica_pkg::app::{AppManifest, MAX_MEMORY_BITS, MIN_MEMORY_BITS};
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
/// Maximum number of desktop applications tracked at once (system + user bundles).
pub const MAX_APPS: usize = 48;
/// Size of the per-credential cryptographic salt in bytes.
pub const CREDENTIAL_SALT_LEN: usize = 16;
/// Legacy `CRD1` iterated KDF bounds (decoded for migration compatibility).
pub const MIN_KDF_ROUNDS: u32 = 1024;
pub const MAX_KDF_ROUNDS: u32 = 262_144;
/// Default memory-hard KDF parameters (`CRD2`, Move 3: attacker pays memory bandwidth per guess).
pub const DEFAULT_KDF_MEM_KIB: u32 = 1024;
pub const DEFAULT_KDF_PASSES: u32 = 3;
pub const MIN_KDF_MEM_KIB: u32 = 256;
pub const MAX_KDF_MEM_KIB: u32 = 16_384;
pub const MIN_KDF_PASSES: u32 = 1;
pub const MAX_KDF_PASSES: u32 = 16;
/// Maximum TPM auth-sealed blob length in a `CRD3` credential record.
pub const MAX_TPM_BLOB_BYTES: usize = 768;
/// Maximum serialized size of a credential record on disk or in `slots::KEEP`.
pub const MAX_CREDENTIAL_RECORD_BYTES: usize = 1024;

/// Standard subdirectories created inside `/home/<user>` at credential setup.
pub const HOME_SUBDIRS: [&str; 4] = ["Documents", "Downloads", "Pictures", "Trash"];

/// Domain-separation keys for credential derivation.
const AUTH_DOMAIN_V2: &[u8] = b"silica.sessiond.auth.v2";
const AUTH_DOMAIN_MEMHARD: &[u8] = b"silica.sessiond.memhard.v1";
const AUTH_DOMAIN_TPM: &[u8] = b"silica.sessiond.tpm-auth.v1";
const AUTH_DOMAIN_VERIFY: &[u8] = b"silica.sessiond.tpm-verify.v1";

/// On-disk magic headers for serialized [`CredentialRecord`] files (`/system/session.cred`).
const CRED_MAGIC_V1: [u8; 4] = *b"CRD1";
const CRED_MAGIC_MEMHARD: [u8; 4] = *b"CRD2";
const CRED_MAGIC_TPM: [u8; 4] = *b"CRD3";

/// Wipe a byte slice so temporary credential or digest material is not left in memory.
#[inline(never)]
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    core::hint::black_box(buf);
}

/// Wipe a `String`'s backing buffer before clearing it.
#[inline(never)]
pub fn wipe_string(s: &mut String) {
    let mut bytes = core::mem::take(s).into_bytes();
    wipe_bytes(&mut bytes);
    bytes.clear();
}

/// Constant-time 32-byte equality comparison.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= core::hint::black_box(a[i]) ^ core::hint::black_box(b[i]);
    }
    core::hint::black_box(diff) == 0
}

/// Resolved kernel object and Untyped sizing for launching a desktop application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaunchMemoryPlan {
    pub mem_bits: u8,
    pub aspace_bits: u8,
    pub space_bits: u8,
    pub stack_bits: u8,
}

impl LaunchMemoryPlan {
    /// Derive address-space, CapSpace, and stack sizes from a resolved Untyped budget.
    pub const fn for_bits(mem_bits: u8) -> Self {
        let aspace_bits = if mem_bits >= 30 {
            22
        } else if mem_bits >= 29 {
            21
        } else if mem_bits >= 28 {
            20
        } else if mem_bits >= 26 {
            19
        } else if mem_bits >= 24 {
            18
        } else {
            16
        };
        // Slots for every 64 KiB of the memory to be a frame and the Untyped
        // it was made from (64 bytes a slot: 1/512 of the memory): with
        // fewer, a program that uses its memory in frames of 64 KiB to 1 MiB
        // (thread stacks, a heap's medium requests) ran out of slots with
        // memory to spare (Servo, 8,192 slots for 1 GiB).
        let by_memory = mem_bits.saturating_sub(15);
        let least = if mem_bits >= 26 { 12 } else { 10 };
        let space_bits = if by_memory > least { by_memory } else { least };
        let stack_bits = if mem_bits >= 30 {
            21
        } else if mem_bits >= 26 {
            20
        } else {
            18
        };
        Self { mem_bits, aspace_bits, space_bits, stack_bits }
    }
}

/// Compute an application's launch memory budget automatically from real facts:
/// the manifest's declared working budget, the loaded ELF's object overhead,
/// the connected displays' double-buffered pixel frame requirements (for UI
/// applications), and the session's currently available memory.
pub fn launch_memory_plan(
    manifest_bits: u8,
    has_ui: bool,
    elf_bytes: usize,
    displays: &[(u32, u32)],
    session_avail: u64,
) -> LaunchMemoryPlan {
    let base_bits = manifest_bits.clamp(MIN_MEMORY_BITS, MAX_MEMORY_BITS);
    if !has_ui {
        let mut bits = base_bits;
        if session_avail > 0 {
            while bits > MIN_MEMORY_BITS && (1u64 << bits) > session_avail {
                bits -= 1;
            }
        }
        return LaunchMemoryPlan::for_bits(bits);
    }

    // Match `silica_proc::objects_bits`: tables, stack, startup record, IPC
    // buffer, and ELF image sit in one power-of-two block at most twice their sum.
    let objects_need = (elf_bytes as u64).saturating_add(1u64 << 20);
    let objects_bytes = objects_need.saturating_mul(2).max(1u64 << 12).checked_next_power_of_two().unwrap_or(1u64 << MAX_MEMORY_BITS);

    // Working memory the manifest expects beyond its own objects half.
    let working_bytes = (1u64 << base_bits) / 2;

    // Double-buffered BGRA8888 surface frames sized to the largest live output.
    let mut max_frame_bytes: u64 = 0;
    for &(w, h) in displays {
        if w == 0 || h == 0 {
            continue;
        }
        let px_bytes = u64::from(w).saturating_mul(u64::from(h)).saturating_mul(4).max(4096);
        let frame_bytes = px_bytes.checked_next_power_of_two().unwrap_or(1u64 << MAX_MEMORY_BITS);
        if frame_bytes > max_frame_bytes {
            max_frame_bytes = frame_bytes;
        }
    }
    let display_bytes = max_frame_bytes.saturating_mul(2);

    let total_needed = objects_bytes.saturating_add(working_bytes).saturating_add(display_bytes);
    let mut mem_bits =
        total_needed.checked_next_power_of_two().map_or(MAX_MEMORY_BITS, |n| n.trailing_zeros() as u8).clamp(base_bits, MAX_MEMORY_BITS);

    if session_avail > 0 {
        while mem_bits > MIN_MEMORY_BITS && (1u64 << mem_bits) > session_avail {
            mem_bits -= 1;
        }
    }

    LaunchMemoryPlan::for_bits(mem_bits)
}

/// Validate a local desktop username: non-empty, `<= MAX_USER_BYTES`, printable ASCII
/// safe as a single filesystem directory component under `/home/<user>`.
pub fn is_valid_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= MAX_USER_BYTES
        && user != "."
        && user != ".."
        && user.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

/// Legacy `CRD1` iterated BLAKE2s-256 credential digest.
pub fn derive_legacy_digest(user: &str, pass: &str, salt: &[u8; CREDENTIAL_SALT_LEN], rounds: u32) -> [u8; 32] {
    let mut h0 = {
        let mut hasher = Blake2s::keyed(AUTH_DOMAIN_V2);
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

/// Data-independent sequential memory-hard KDF (Balloon-style over `mem_kib` KiB, `passes` rounds).
///
/// Used when no TPM is present so every passphrase guess pays real memory bandwidth and CPU
/// cost (Move 3) without relying on in-machine timers. All working memory is wiped before return.
pub fn derive_memory_hard_digest(user: &str, pass: &str, salt: &[u8; CREDENTIAL_SALT_LEN], mem_kib: u32, passes: u32) -> [u8; 32] {
    let blocks = ((mem_kib.clamp(MIN_KDF_MEM_KIB, MAX_KDF_MEM_KIB) as usize) * 1024) / 32;
    let passes = passes.clamp(MIN_KDF_PASSES, MAX_KDF_PASSES);
    let mut buf = vec![0u8; blocks * 32];

    let mut seed = {
        let mut h = Blake2s::keyed(AUTH_DOMAIN_MEMHARD);
        h.update(salt);
        h.update(&mem_kib.to_le_bytes());
        h.update(&passes.to_le_bytes());
        h.update(&(user.len() as u64).to_le_bytes());
        h.update(user.as_bytes());
        h.update(&(pass.len() as u64).to_le_bytes());
        h.update(pass.as_bytes());
        h.finish()
    };
    buf[..32].copy_from_slice(&seed);
    wipe_bytes(&mut seed);

    // Phase 1: sequential expansion filling all `blocks` 32-byte blocks.
    let mut ctr = 1u64;
    for i in 1..blocks {
        let prev = (i - 1) * 32;
        let next = {
            let mut h = Blake2s::new();
            h.update(&ctr.to_le_bytes());
            h.update(&buf[prev..prev + 32]);
            h.finish()
        };
        buf[i * 32..(i + 1) * 32].copy_from_slice(&next);
        ctr += 1;
    }

    // Phase 2: data-independent pseudo-random mixing passes (constant-time index schedule).
    let mut prng_state = u64::from_le_bytes(salt[0..8].try_into().expect("8"))
        ^ u64::from_le_bytes(salt[8..16].try_into().expect("8")).rotate_left(17)
        ^ 0x9E37_79B9_7F4A_7C15;
    let next_idx = |st: &mut u64, n: usize| -> usize {
        // SplitMix64 step (data-independent index schedule over `salt`).
        *st = st.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *st;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        (z as usize) % n
    };

    for _ in 0..passes {
        for i in 0..blocks {
            let prev = if i == 0 { (blocks - 1) * 32 } else { (i - 1) * 32 };
            let r1 = next_idx(&mut prng_state, blocks) * 32;
            let r2 = next_idx(&mut prng_state, blocks) * 32;
            let mixed = {
                let mut h = Blake2s::new();
                h.update(&ctr.to_le_bytes());
                h.update(&buf[prev..prev + 32]);
                h.update(&buf[i * 32..(i + 1) * 32]);
                h.update(&buf[r1..r1 + 32]);
                h.update(&buf[r2..r2 + 32]);
                h.finish()
            };
            buf[i * 32..(i + 1) * 32].copy_from_slice(&mixed);
            ctr += 1;
        }
    }

    let mut out = [0u8; 32];
    out.copy_from_slice(&buf[(blocks - 1) * 32..blocks * 32]);
    wipe_bytes(&mut buf);
    out
}

/// Derive the 32-byte TPM `authValue` passed to `TPM2_Create` / `TPM2_Unseal` (DA-protected).
pub fn derive_tpm_auth(user: &str, pass: &str, salt: &[u8; CREDENTIAL_SALT_LEN]) -> [u8; 32] {
    let mut h = Blake2s::keyed(AUTH_DOMAIN_TPM);
    h.update(salt);
    h.update(&(user.len() as u64).to_le_bytes());
    h.update(user.as_bytes());
    h.update(&(pass.len() as u64).to_le_bytes());
    h.update(pass.as_bytes());
    h.finish()
}

/// Hash a 32-byte TPM-sealed verification token so disk contents reveal nothing in clear.
pub fn hash_tpm_verify_token(token: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake2s::keyed(AUTH_DOMAIN_VERIFY);
    h.update(token);
    h.finish()
}

/// Backend verifier for a [`CredentialRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    /// Legacy `CRD1` iterated BLAKE2s-256 record.
    Legacy { rounds: u32, digest: [u8; 32] },
    /// `CRD2` memory-hard KDF record (no TPM present; Move 3).
    MemoryHard { mem_kib: u32, passes: u32, digest: [u8; 32] },
    /// `CRD3` TPM 2.0 auth-sealed record with hardware DA lockout (TPM present; Move 6).
    TpmSealed { verify_hash: [u8; 32], blob: Vec<u8> },
}

/// Persisted salted credential record stored on `/system/session.cred`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRecord {
    pub user: String,
    pub salt: [u8; CREDENTIAL_SALT_LEN],
    pub kind: CredentialKind,
}

/// Result of attempting to unseal a TPM-backed credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpmCheck {
    Ok,
    WrongPassphrase,
    Lockout,
    HardwareError,
}

impl CredentialRecord {
    /// Create a new memory-hard `CRD2` credential record (used when no TPM is present).
    pub fn create_memory_hard(user: &str, pass: &str, salt: [u8; CREDENTIAL_SALT_LEN], mem_kib: u32, passes: u32) -> Result<Self, Error> {
        if !is_valid_username(user)
            || pass.is_empty()
            || pass.len() > MAX_PASSPHRASE_BYTES
            || !(MIN_KDF_MEM_KIB..=MAX_KDF_MEM_KIB).contains(&mem_kib)
            || !(MIN_KDF_PASSES..=MAX_KDF_PASSES).contains(&passes)
        {
            return Err(Error::BadCredentials);
        }
        let digest = derive_memory_hard_digest(user, pass, &salt, mem_kib, passes);
        Ok(Self { user: String::from(user), salt, kind: CredentialKind::MemoryHard { mem_kib, passes, digest } })
    }

    /// Create a new `CRD3` TPM DA-sealed credential record from an already-sealed TPM blob
    /// and its verification token hash.
    pub fn create_tpm_sealed(user: &str, salt: [u8; CREDENTIAL_SALT_LEN], verify_hash: [u8; 32], blob: Vec<u8>) -> Result<Self, Error> {
        if !is_valid_username(user) || blob.is_empty() || blob.len() > MAX_TPM_BLOB_BYTES {
            return Err(Error::BadCredentials);
        }
        Ok(Self { user: String::from(user), salt, kind: CredentialKind::TpmSealed { verify_hash, blob } })
    }

    /// Verify a software-backed credential (`CRD1`/`CRD2`) in constant time.
    ///
    /// For `CRD3` (`TpmSealed`), callers must supply a TPM unseal callback via
    /// [`CredentialRecord::verify_with_tpm`]; calling `verify` alone fails closed (`false`).
    pub fn verify(&self, user: &str, pass: &str) -> bool {
        let valid_shape = is_valid_username(user) && !pass.is_empty() && pass.len() <= MAX_PASSPHRASE_BYTES;
        match &self.kind {
            CredentialKind::Legacy { rounds, digest } => {
                let mut candidate = derive_legacy_digest(user, pass, &self.salt, *rounds);
                let matches = ct_eq_32(&candidate, digest);
                wipe_bytes(&mut candidate);
                valid_shape && matches
            }
            CredentialKind::MemoryHard { mem_kib, passes, digest } => {
                let mut candidate = derive_memory_hard_digest(user, pass, &self.salt, *mem_kib, *passes);
                let matches = ct_eq_32(&candidate, digest);
                wipe_bytes(&mut candidate);
                valid_shape && matches
            }
            CredentialKind::TpmSealed { .. } => false,
        }
    }

    /// Verify `(user, pass)` using `unseal` when this record is TPM DA-sealed,
    /// or the constant-time KDF otherwise.
    pub fn verify_with_tpm<F>(&self, user: &str, pass: &str, unseal: F) -> TpmCheck
    where
        F: FnOnce(&[u8], &[u8; 32], &[u8; 32]) -> TpmCheck,
    {
        if !is_valid_username(user) || pass.is_empty() || pass.len() > MAX_PASSPHRASE_BYTES {
            return TpmCheck::WrongPassphrase;
        }
        match &self.kind {
            CredentialKind::Legacy { .. } | CredentialKind::MemoryHard { .. } => {
                if self.verify(user, pass) {
                    TpmCheck::Ok
                } else {
                    TpmCheck::WrongPassphrase
                }
            }
            CredentialKind::TpmSealed { verify_hash, blob } => {
                if user != self.user {
                    return TpmCheck::WrongPassphrase;
                }
                let mut auth = derive_tpm_auth(user, pass, &self.salt);
                let res = unseal(blob, &auth, verify_hash);
                wipe_bytes(&mut auth);
                res
            }
        }
    }

    /// Serialize to canonical binary bytes (`CRD1`, `CRD2`, or `CRD3`).
    pub fn encode(&self) -> Vec<u8> {
        let user_bytes = self.user.as_bytes();
        let mut out = Vec::new();
        match &self.kind {
            CredentialKind::Legacy { rounds, digest } => {
                out.extend_from_slice(&CRED_MAGIC_V1);
                out.extend_from_slice(&rounds.to_le_bytes());
                out.extend_from_slice(&self.salt);
                out.extend_from_slice(digest);
                out.push(user_bytes.len() as u8);
                out.extend_from_slice(user_bytes);
            }
            CredentialKind::MemoryHard { mem_kib, passes, digest } => {
                out.extend_from_slice(&CRED_MAGIC_MEMHARD);
                out.extend_from_slice(&mem_kib.to_le_bytes());
                out.extend_from_slice(&passes.to_le_bytes());
                out.extend_from_slice(&self.salt);
                out.extend_from_slice(digest);
                out.push(user_bytes.len() as u8);
                out.extend_from_slice(user_bytes);
            }
            CredentialKind::TpmSealed { verify_hash, blob } => {
                out.extend_from_slice(&CRED_MAGIC_TPM);
                out.extend_from_slice(&self.salt);
                out.extend_from_slice(verify_hash);
                out.push(user_bytes.len() as u8);
                out.extend_from_slice(user_bytes);
                out.extend_from_slice(&(blob.len() as u16).to_le_bytes());
                out.extend_from_slice(blob);
            }
        }
        out
    }

    /// Decode a `CRD1`, `CRD2`, or `CRD3` binary record, failing closed on any bad field or truncation.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 || bytes.len() > MAX_CREDENTIAL_RECORD_BYTES {
            return None;
        }
        let magic: [u8; 4] = bytes[0..4].try_into().ok()?;
        match magic {
            CRED_MAGIC_V1 => {
                const HEADER_LEN: usize = 4 + 4 + CREDENTIAL_SALT_LEN + 32 + 1;
                if bytes.len() < HEADER_LEN {
                    return None;
                }
                let rounds = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
                if !(MIN_KDF_ROUNDS..=MAX_KDF_ROUNDS).contains(&rounds) {
                    return None;
                }
                let salt: [u8; CREDENTIAL_SALT_LEN] = bytes[8..24].try_into().ok()?;
                let digest: [u8; 32] = bytes[24..56].try_into().ok()?;
                let user_len = bytes[56] as usize;
                if user_len == 0 || user_len > MAX_USER_BYTES || bytes.len() != HEADER_LEN + user_len {
                    return None;
                }
                let user = core::str::from_utf8(&bytes[57..57 + user_len]).ok()?;
                if !is_valid_username(user) {
                    return None;
                }
                Some(Self { user: String::from(user), salt, kind: CredentialKind::Legacy { rounds, digest } })
            }
            CRED_MAGIC_MEMHARD => {
                const HEADER_LEN: usize = 4 + 4 + 4 + CREDENTIAL_SALT_LEN + 32 + 1;
                if bytes.len() < HEADER_LEN {
                    return None;
                }
                let mem_kib = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
                let passes = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
                if !(MIN_KDF_MEM_KIB..=MAX_KDF_MEM_KIB).contains(&mem_kib) || !(MIN_KDF_PASSES..=MAX_KDF_PASSES).contains(&passes) {
                    return None;
                }
                let salt: [u8; CREDENTIAL_SALT_LEN] = bytes[12..28].try_into().ok()?;
                let digest: [u8; 32] = bytes[28..60].try_into().ok()?;
                let user_len = bytes[60] as usize;
                if user_len == 0 || user_len > MAX_USER_BYTES || bytes.len() != HEADER_LEN + user_len {
                    return None;
                }
                let user = core::str::from_utf8(&bytes[61..61 + user_len]).ok()?;
                if !is_valid_username(user) {
                    return None;
                }
                Some(Self { user: String::from(user), salt, kind: CredentialKind::MemoryHard { mem_kib, passes, digest } })
            }
            CRED_MAGIC_TPM => {
                const FIXED: usize = 4 + CREDENTIAL_SALT_LEN + 32 + 1;
                if bytes.len() < FIXED + 2 {
                    return None;
                }
                let salt: [u8; CREDENTIAL_SALT_LEN] = bytes[4..20].try_into().ok()?;
                let verify_hash: [u8; 32] = bytes[20..52].try_into().ok()?;
                let user_len = bytes[52] as usize;
                if user_len == 0 || user_len > MAX_USER_BYTES || bytes.len() < FIXED + user_len + 2 {
                    return None;
                }
                let user = core::str::from_utf8(&bytes[53..53 + user_len]).ok()?;
                if !is_valid_username(user) {
                    return None;
                }
                let blen_off = 53 + user_len;
                let blob_len = u16::from_le_bytes(bytes[blen_off..blen_off + 2].try_into().ok()?) as usize;
                if blob_len == 0 || blob_len > MAX_TPM_BLOB_BYTES || bytes.len() != blen_off + 2 + blob_len {
                    return None;
                }
                let blob = bytes[blen_off + 2..].to_vec();
                Some(Self { user: String::from(user), salt, kind: CredentialKind::TpmSealed { verify_hash, blob } })
            }
            _ => None,
        }
    }
}

/// Runtime tracking record for one installed desktop application (system or user bundle).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRecord {
    pub bundle_id: [u8; PKG_DIGEST],
    pub manifest: AppManifest,
    /// `true` ONLY when `pkgstore.trust(bundle_id)` verified the bundle under `system.keys`.
    pub system: bool,
    pub running: bool,
    pub restarts: u32,
    pub should_run: bool,
}

/// One live (or revoked) capability grant held by a desktop application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantEntry {
    pub grant_id: u64,
    pub app_id: String,
    pub app_name: String,
    pub scope_label: String,
    pub active: bool,
    pub revocable: bool,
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
    pub apps: Vec<String>,
}

/// Maximum serialized preferences bytes persisted in `/home/<user>/.silica/preferences` and `slots::KEEP`.
pub const MAX_PREFERENCES_BYTES: usize = 1536;
/// Maximum persisted per-app window geometry records.
pub const MAX_WINDOW_GEOMETRIES: usize = 32;
/// Maximum stored notifications in the in-memory notification history.
pub const MAX_NOTIFICATIONS: usize = 32;

/// Whether `tag` is written as a BCP 47 language tag is, as `pt-BR`: apps are
/// started with it among their options.
fn is_language_tag(tag: &str) -> bool {
    tag.len() <= 16 && tag.split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Owned typed desktop preferences matching `silica.session.Manager::Preferences`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreferencesState {
    pub dark_theme: bool,
    pub accent: u8,
    pub wallpaper: String,
    pub dock_pins: Vec<String>,
    pub dock_size: u32,
    pub dock_magnify: bool,
    pub dock_autohide: bool,
    pub scale_pct: u32,
    pub timezone: String,
    pub locale: String,
    pub keyboard_layout: String,
    pub key_repeat_delay_ms: u32,
    pub key_repeat_rate_hz: u32,
    pub pointer_speed: u32,
    pub natural_scroll: bool,
    pub reduce_transparency: bool,
    pub reduce_motion: bool,
    pub increase_contrast: bool,
    pub text_scale_pct: u32,
    pub dnd: bool,
}

impl Default for PreferencesState {
    fn default() -> Self {
        Self {
            dark_theme: false,
            accent: 0,
            wallpaper: String::new(),
            dock_pins: vec![String::from("files"), String::from("settings"), String::from("terminal"), String::from("browser")],
            dock_size: 48,
            dock_magnify: false,
            dock_autohide: false,
            scale_pct: 100,
            timezone: String::from("UTC"),
            locale: String::from("en-US"),
            keyboard_layout: String::from("us"),
            key_repeat_delay_ms: 400,
            key_repeat_rate_hz: 25,
            pointer_speed: 100,
            natural_scroll: false,
            reduce_transparency: false,
            reduce_motion: false,
            increase_contrast: false,
            text_scale_pct: 100,
            dnd: false,
        }
    }
}

impl PreferencesState {
    /// Sanitize all numeric ranges, IANA timezone, keyboard layout, and dock pins.
    pub fn sanitize(&mut self) {
        self.accent = self.accent.min(7);
        if self.wallpaper.len() > 128 || self.wallpaper.contains('\n') || self.wallpaper.contains('\r') {
            self.wallpaper.clear();
        }
        let mut pins = Vec::new();
        for p in self.dock_pins.drain(..) {
            if silica_protocols::ui::valid_app_id(&p) && !pins.contains(&p) && pins.len() < 24 {
                pins.push(p);
            }
        }
        self.dock_pins = pins;
        self.dock_size = self.dock_size.clamp(32, 72);
        self.scale_pct = if self.scale_pct >= 175 {
            200
        } else if self.scale_pct >= 125 {
            150
        } else {
            100
        };
        self.timezone = String::from(silica_ui::tz::find_zone(&self.timezone).id);
        if !is_language_tag(&self.locale) {
            self.locale = String::from("en-US");
        }
        self.keyboard_layout = String::from(silica_ui::keymap::KeymapId::from_id(&self.keyboard_layout).id());
        self.key_repeat_delay_ms = self.key_repeat_delay_ms.clamp(150, 1000);
        self.key_repeat_rate_hz = self.key_repeat_rate_hz.clamp(5, 60);
        self.pointer_speed = self.pointer_speed.clamp(25, 250);
        self.text_scale_pct = self.text_scale_pct.clamp(80, 150);
    }

    pub fn encode(&self) -> String {
        let mut pins = String::new();
        for (i, p) in self.dock_pins.iter().enumerate() {
            if i > 0 {
                pins.push(',');
            }
            pins.push_str(p);
        }
        format!(
            "dark_theme={}\naccent={}\nwallpaper={}\ndock_pins={}\ndock_size={}\ndock_magnify={}\ndock_autohide={}\nscale_pct={}\ntimezone={}\nlocale={}\nkeyboard_layout={}\nkey_repeat_delay_ms={}\nkey_repeat_rate_hz={}\npointer_speed={}\nnatural_scroll={}\nreduce_transparency={}\nreduce_motion={}\nincrease_contrast={}\ntext_scale_pct={}\ndnd={}\n",
            u8::from(self.dark_theme),
            self.accent,
            self.wallpaper,
            pins,
            self.dock_size,
            u8::from(self.dock_magnify),
            u8::from(self.dock_autohide),
            self.scale_pct,
            self.timezone,
            self.locale,
            self.keyboard_layout,
            self.key_repeat_delay_ms,
            self.key_repeat_rate_hz,
            self.pointer_speed,
            u8::from(self.natural_scroll),
            u8::from(self.reduce_transparency),
            u8::from(self.reduce_motion),
            u8::from(self.increase_contrast),
            self.text_scale_pct,
            u8::from(self.dnd),
        )
    }

    pub fn decode(input: &str) -> Self {
        let mut p = Self::default();
        let bounded = input.get(..MAX_PREFERENCES_BYTES).unwrap_or(input);
        let parse_bool = |v: &str| matches!(v, "1" | "true");
        for line in bounded.lines().take(64) {
            let Some((k, v)) = line.trim().split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "dark_theme" => p.dark_theme = parse_bool(v),
                "accent" => {
                    if let Ok(n) = v.parse::<u8>() {
                        p.accent = n;
                    }
                }
                "wallpaper" => p.wallpaper = String::from(v),
                "dock_pins" => {
                    p.dock_pins.clear();
                    for tok in v.split(',').take(24) {
                        let id = tok.trim();
                        if !id.is_empty() {
                            p.dock_pins.push(String::from(id));
                        }
                    }
                }
                "dock_size" => {
                    if let Ok(n) = v.parse::<u32>() {
                        p.dock_size = n;
                    }
                }
                "dock_magnify" => p.dock_magnify = parse_bool(v),
                "dock_autohide" => p.dock_autohide = parse_bool(v),
                "scale_pct" => {
                    if let Ok(n) = v.parse::<u32>() {
                        p.scale_pct = n;
                    }
                }
                "timezone" => p.timezone = String::from(v),
                "locale" => p.locale = String::from(v),
                "keyboard_layout" => p.keyboard_layout = String::from(v),
                "key_repeat_delay_ms" => {
                    if let Ok(n) = v.parse::<u32>() {
                        p.key_repeat_delay_ms = n;
                    }
                }
                "key_repeat_rate_hz" => {
                    if let Ok(n) = v.parse::<u32>() {
                        p.key_repeat_rate_hz = n;
                    }
                }
                "pointer_speed" => {
                    if let Ok(n) = v.parse::<u32>() {
                        p.pointer_speed = n;
                    }
                }
                "natural_scroll" => p.natural_scroll = parse_bool(v),
                "reduce_transparency" => p.reduce_transparency = parse_bool(v),
                "reduce_motion" => p.reduce_motion = parse_bool(v),
                "increase_contrast" => p.increase_contrast = parse_bool(v),
                "text_scale_pct" => {
                    if let Ok(n) = v.parse::<u32>() {
                        p.text_scale_pct = n;
                    }
                }
                "dnd" => p.dnd = parse_bool(v),
                _ => {}
            }
        }
        p.sanitize();
        p
    }
}

/// Persisted per-app window geometry record for compositor restart restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowGeomRecord {
    pub app_id: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub tile: u32,
}

/// One stored notification entry in the session notification broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationEntry {
    pub id: u64,
    pub app_id: String,
    pub title: String,
    pub body: String,
    pub actions: Vec<String>,
    pub icon: String,
    pub timestamp_s: u64,
    pub read: bool,
    pub response: Option<u32>,
}

/// Pure session, authentication, grant-ledger, preferences, notifications, and workspace state machine.
#[derive(Clone, Debug)]
pub struct SessionCore {
    state: State,
    user: String,
    credential: Option<CredentialRecord>,
    prefs: PreferencesState,
    tpm_verified: bool,
    compositor_restarts: u32,
    apps: Vec<AppRecord>,
    /// Restored app IDs from workspace state before `pkgstore` discovery runs.
    pending_restore: Vec<String>,
    grants: Vec<GrantEntry>,
    next_grant_id: u64,
    window_geoms: Vec<WindowGeomRecord>,
    notifications: Vec<NotificationEntry>,
    next_notification_id: u64,
}

impl Default for SessionCore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionCore {
    /// Create a fresh locked, unconfigured session (`tpm_verified = false`, no hardcoded passphrase).
    pub fn new() -> Self {
        Self {
            state: State::Locked,
            user: String::from(DEFAULT_USER),
            credential: None,
            prefs: PreferencesState::default(),
            tpm_verified: false,
            compositor_restarts: 0,
            apps: Vec::new(),
            pending_restore: Vec::new(),
            grants: Vec::new(),
            next_grant_id: 1,
            window_geoms: Vec::new(),
            notifications: Vec::new(),
            next_notification_id: 1,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn is_configured(&self) -> bool {
        self.credential.is_some()
    }

    pub fn credential(&self) -> Option<&CredentialRecord> {
        self.credential.as_ref()
    }

    pub fn credential_user(&self) -> &str {
        self.credential.as_ref().map_or("", |c| c.user.as_str())
    }

    /// Load a previously sealed credential record (`CRD1`/`CRD2`/`CRD3`) from persistent storage.
    pub fn load_credential(&mut self, bytes: &[u8]) -> bool {
        let Some(rec) = CredentialRecord::decode(bytes) else {
            return false;
        };
        self.user = rec.user.clone();
        self.credential = Some(rec);
        true
    }

    /// Provision or rotate a memory-hard `CRD2` credential record (no-TPM path).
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
        let rec = CredentialRecord::create_memory_hard(user, new_passphrase, salt, DEFAULT_KDF_MEM_KIB, DEFAULT_KDF_PASSES)?;
        self.user = rec.user.clone();
        self.credential = Some(rec.clone());
        Ok(rec)
    }

    /// Install an already-constructed credential record (after verifying current credentials
    /// when already configured). Used for TPM DA-sealed `CRD3` credentials.
    pub fn install_credential(&mut self, rec: CredentialRecord) {
        self.user = rec.user.clone();
        self.credential = Some(rec);
    }

    pub fn dark_theme(&self) -> bool {
        self.prefs.dark_theme
    }

    pub fn set_dark_theme(&mut self, dark: bool) {
        self.prefs.dark_theme = dark;
    }

    pub fn prefs(&self) -> &PreferencesState {
        &self.prefs
    }

    pub fn set_prefs(&mut self, mut next: PreferencesState) {
        next.sanitize();
        self.prefs = next;
    }

    pub fn set_dnd(&mut self, enabled: bool) {
        self.prefs.dnd = enabled;
    }

    /// Find the first installed application whose `handles` list matches `mime_type`.
    pub fn find_handler(&self, mime_type: &str) -> Option<&AppRecord> {
        self.apps.iter().find(|a| a.manifest.handles_mime(mime_type))
    }

    /// Persist floating/tiled window geometry for `app_id`.
    pub fn set_window_geometry(&mut self, rec: WindowGeomRecord) -> bool {
        if !silica_protocols::ui::valid_app_id(&rec.app_id) || rec.width < 120 || rec.height < 80 {
            return false;
        }
        if let Some(existing) = self.window_geoms.iter_mut().find(|g| g.app_id == rec.app_id) {
            *existing = rec;
            return true;
        }
        if self.window_geoms.len() >= MAX_WINDOW_GEOMETRIES {
            self.window_geoms.remove(0);
        }
        self.window_geoms.push(rec);
        true
    }

    pub fn window_geometries(&self) -> &[WindowGeomRecord] {
        &self.window_geoms
    }

    /// Append a notification attributed to kernel-attested `app_id`.
    pub fn post_notification(
        &mut self,
        app_id: &str,
        title: &str,
        body: &str,
        actions: Vec<String>,
        icon: &str,
        timestamp_s: u64,
    ) -> Result<u64, &'static str> {
        if title.is_empty() || title.len() > 128 || body.len() > 512 || actions.len() > 4 {
            return Err("invalid");
        }
        let id = self.next_notification_id;
        self.next_notification_id = self.next_notification_id.saturating_add(1);
        if self.notifications.len() >= MAX_NOTIFICATIONS {
            self.notifications.remove(0);
        }
        self.notifications.push(NotificationEntry {
            id,
            app_id: String::from(app_id),
            title: String::from(title),
            body: String::from(body),
            actions,
            icon: String::from(icon),
            timestamp_s,
            read: false,
            response: None,
        });
        Ok(id)
    }

    /// Dismiss notification `id`; when `only_app` is `Some(id)`, callers may only dismiss their own.
    pub fn dismiss_notification(&mut self, id: u64, only_app: Option<&str>) -> bool {
        let Some(pos) = self.notifications.iter().position(|n| n.id == id && only_app.is_none_or(|a| n.app_id == a)) else {
            return false;
        };
        self.notifications.remove(pos);
        true
    }

    /// Record action `action_index` on notification `id` and dismiss it.
    pub fn respond_notification(&mut self, id: u64, action_index: u32) -> Option<NotificationEntry> {
        let pos = self.notifications.iter().position(|n| n.id == id)?;
        let mut item = self.notifications.remove(pos);
        item.read = true;
        item.response = Some(action_index);
        Some(item)
    }

    pub fn notifications(&self) -> &[NotificationEntry] {
        &self.notifications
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

    /// All discovered applications (system bundles first, then third-party bundles).
    pub fn apps(&self) -> &[AppRecord] {
        &self.apps
    }

    /// Look up one discovered application by manifest `id`.
    pub fn app(&self, id: &str) -> Option<&AppRecord> {
        self.apps.iter().find(|p| p.manifest.id == id)
    }

    /// Register or refresh one discovered application bundle.
    ///
    /// Security invariants:
    /// - Non-system (`system == false`) manifests carrying any `is_system()` cap are refused.
    /// - A non-system bundle can NEVER overwrite or shadow an existing `system == true` app ID.
    pub fn register_app(&mut self, bundle_id: [u8; PKG_DIGEST], manifest: AppManifest, system: bool) -> bool {
        if !system && manifest.caps.iter().any(|c| c.is_system()) {
            return false;
        }
        if let Some(existing) = self.apps.iter_mut().find(|p| p.manifest.id == manifest.id) {
            if existing.system && !system {
                return false;
            }
            existing.bundle_id = bundle_id;
            existing.manifest = manifest;
            existing.system = system;
            return true;
        }
        if self.apps.len() >= MAX_APPS {
            return false;
        }
        let should_run = self.pending_restore.iter().any(|id| id == &manifest.id);
        self.apps.push(AppRecord { bundle_id, manifest, system, running: false, restarts: 0, should_run });
        true
    }

    /// Replace the discovered application table with `discovered` `(bundle_id, manifest, system)`,
    /// registering system bundles first so no third-party bundle can shadow a system app ID,
    /// and preserving runtime state for still-present or running apps.
    pub fn sync_apps(&mut self, discovered: Vec<([u8; PKG_DIGEST], AppManifest, bool)>) {
        let mut next: Vec<AppRecord> = Vec::new();
        for pass_system in [true, false] {
            for (bundle_id, manifest, system) in &discovered {
                if *system != pass_system {
                    continue;
                }
                if !*system && manifest.caps.iter().any(|c| c.is_system()) {
                    continue;
                }
                if next.iter().any(|p| p.manifest.id == manifest.id) {
                    continue;
                }
                if next.len() >= MAX_APPS {
                    break;
                }
                let prev = self.apps.iter().find(|p| p.manifest.id == manifest.id);
                let restore = self.pending_restore.iter().any(|id| id == &manifest.id);
                next.push(AppRecord {
                    bundle_id: *bundle_id,
                    manifest: manifest.clone(),
                    system: *system,
                    running: prev.is_some_and(|p| p.running),
                    restarts: prev.map_or(0, |p| p.restarts),
                    should_run: prev.map_or(restore, |p| p.should_run),
                });
            }
        }
        for prev in &self.apps {
            if prev.running && !next.iter().any(|p| p.manifest.id == prev.manifest.id) && next.len() < MAX_APPS {
                next.push(prev.clone());
            }
        }
        self.apps = next;
    }

    /// All currently running application IDs.
    pub fn running_apps(&self) -> Vec<String> {
        self.apps.iter().filter(|p| p.running).map(|p| p.manifest.id.clone()).collect()
    }

    pub fn grants(&self) -> &[GrantEntry] {
        &self.grants
    }

    pub fn active_grants(&self) -> impl Iterator<Item = &GrantEntry> {
        self.grants.iter().filter(|g| g.active)
    }

    pub fn active_grant_count(&self) -> u32 {
        self.grants.iter().filter(|g| g.active).count() as u32
    }

    /// Authenticate `(user, passphrase)` using a software KDF (`CRD1`/`CRD2`) and unlock.
    pub fn login(&mut self, user: &str, passphrase: &str) -> Result<Vec<String>, Error> {
        self.login_with_tpm(user, passphrase, |_, _, _| TpmCheck::HardwareError)
    }

    /// Authenticate `(user, passphrase)` (using `unseal` for TPM DA-sealed `CRD3` records)
    /// and transition `Locked -> Active`, returning workspace app IDs to restore.
    pub fn login_with_tpm<F>(&mut self, user: &str, passphrase: &str, unseal: F) -> Result<Vec<String>, Error>
    where
        F: FnOnce(&[u8], &[u8; 32], &[u8; 32]) -> TpmCheck,
    {
        if self.state == State::Active {
            return Err(Error::AlreadyActive);
        }
        let Some(ref cred) = self.credential else {
            return Err(Error::BadCredentials);
        };
        match cred.verify_with_tpm(user, passphrase, unseal) {
            TpmCheck::Ok => {}
            TpmCheck::WrongPassphrase | TpmCheck::Lockout | TpmCheck::HardwareError => {
                return Err(Error::BadCredentials);
            }
        }
        self.user.clear();
        self.user.push_str(user);
        self.state = State::Active;
        Ok(self.apps_to_restore())
    }

    /// App IDs marked `should_run` (or pending from workspace restore) that are not yet running.
    pub fn apps_to_restore(&self) -> Vec<String> {
        let mut out: Vec<String> = self.apps.iter().filter(|a| a.should_run && !a.running).map(|a| a.manifest.id.clone()).collect();
        for id in &self.pending_restore {
            if !out.contains(id) && self.apps.iter().any(|a| a.manifest.id == *id && !a.running) {
                out.push(id.clone());
            }
        }
        out
    }

    /// Lock the desktop session immediately (idempotent if already locked).
    pub fn lock(&mut self) -> Result<(), Error> {
        self.state = State::Locked;
        Ok(())
    }

    /// Resolve `app_spec` (including optional sub-target like `"settings:audio"`) against
    /// discovered bundles. Refuses with `Error::Locked` whenever the session is locked.
    pub fn launch_target(&mut self, app_spec: &str) -> Result<(String, bool), Error> {
        if self.state != State::Active {
            return Err(Error::Locked);
        }
        let (base_id, _) = parse_launch_spec(app_spec);
        let Some(rec) = self.apps.iter_mut().find(|p| p.manifest.id == base_id) else {
            return Err(Error::UnknownApp);
        };
        rec.should_run = true;
        Ok((rec.manifest.id.clone(), !rec.running))
    }

    /// Record that `app_id` has been spawned and mint fresh revocable [`GrantEntry`] records
    /// from the actual granted capabilities' labels (never free-text templates).
    pub fn on_app_spawned(&mut self, app_id: &str, scope_labels: &[String]) -> Vec<GrantEntry> {
        let Some(rec) = self.apps.iter_mut().find(|p| p.manifest.id == app_id) else {
            return Vec::new();
        };
        rec.running = true;
        rec.should_run = true;
        let app_name = rec.manifest.name.clone();
        self.grants.retain(|g| g.app_id != app_id);
        let mut minted = Vec::with_capacity(scope_labels.len());
        for label in scope_labels {
            let grant_id = self.next_grant_id;
            self.next_grant_id = self.next_grant_id.saturating_add(1);
            let entry = GrantEntry {
                grant_id,
                app_id: String::from(app_id),
                app_name: app_name.clone(),
                scope_label: label.clone(),
                active: true,
                revocable: true,
            };
            self.grants.push(entry.clone());
            minted.push(entry);
        }
        minted
    }

    /// Record that `app_id` exited (cleanly or crashed), clearing its grants and returning
    /// whether the supervisor should restart it.
    pub fn on_app_exited(&mut self, app_id: &str, crashed: bool) -> bool {
        self.grants.retain(|g| g.app_id != app_id);
        let Some(rec) = self.apps.iter_mut().find(|p| p.manifest.id == app_id) else {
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

    /// Stop restarting `app_id` after repeated crashes ([`keeps_crashing`]).
    pub fn give_up_app(&mut self, app_id: &str) {
        if let Some(rec) = self.apps.iter_mut().find(|p| p.manifest.id == app_id) {
            rec.should_run = false;
        }
    }

    /// Register a dynamic runtime capability grant (such as user-consented Screen Sharing)
    /// visible in Capability Shield and revocable in O(1) via [`Self::revoke_grant`].
    pub fn add_runtime_grant(&mut self, app_id: &str, scope_label: String) -> GrantEntry {
        let app_name =
            self.apps.iter().find(|p| p.manifest.id == app_id).map(|p| p.manifest.name.clone()).unwrap_or_else(|| String::from(app_id));
        let grant_id = self.next_grant_id;
        self.next_grant_id = self.next_grant_id.saturating_add(1);
        let entry = GrantEntry { grant_id, app_id: String::from(app_id), app_name, scope_label, active: true, revocable: true };
        self.grants.push(entry.clone());
        entry
    }

    /// Mark `grant_id` inactive for O(1) kernel capability revocation (idempotent).
    pub fn revoke_grant(&mut self, grant_id: u64) -> Result<GrantEntry, Error> {
        let entry = self.grants.iter_mut().find(|g| g.grant_id == grant_id && g.active).ok_or(Error::UnknownGrant)?;
        entry.active = false;
        Ok(entry.clone())
    }

    /// Handle a compositor restart notification, returning running app IDs to re-sync.
    pub fn on_compositor_restarted(&mut self) -> Vec<String> {
        let prev = self.state;
        self.state = State::Restoring;
        self.compositor_restarts = self.compositor_restarts.saturating_add(1);
        let running = self.running_apps();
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
        WorkspaceState {
            dark_theme: self.prefs.dark_theme,
            apps: self.apps.iter().filter(|a| a.should_run).map(|a| a.manifest.id.clone()).collect(),
        }
    }

    pub fn encode_state(&self) -> String {
        encode_state(&self.workspace_state())
    }

    /// Apply a decoded [`WorkspaceState`] onto this session.
    pub fn apply_workspace_state(&mut self, ws: &WorkspaceState) {
        self.prefs.dark_theme = ws.dark_theme;
        self.pending_restore = ws.apps.clone();
        for rec in &mut self.apps {
            rec.should_run = ws.apps.iter().any(|id| id == &rec.manifest.id);
        }
    }
}

/// Case-insensitive MIME filter matching for the trusted file picker.
///
/// Correctly handles extensionless filenames (`rsplit_once('.')`) so a file literally
/// named `"txt"` or `"png"` without an extension is NEVER falsely matched by `text/*`
/// or `image/png`.
pub fn matches_mime_filter(filename: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let ext = filename.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    for f in filters {
        let f = f.trim();
        if f.is_empty() || f == "*" || f == "*/*" {
            return true;
        }
        if ext.is_empty() {
            continue;
        }
        // Allow explicit `.ext` filters (used by HTML `<input accept=".png,.pdf">`).
        if let Some(dot_ext) = f.strip_prefix('.') {
            if !dot_ext.is_empty() && ext.eq_ignore_ascii_case(dot_ext) {
                return true;
            }
            continue;
        }
        let lower = f.to_ascii_lowercase();
        let mime = lower.split(';').next().unwrap_or("").trim();
        if mime == "text/*"
            && matches_ext_ci(
                ext,
                &[
                    "txt", "md", "rs", "toml", "json", "log", "csv", "html", "htm", "css", "js", "ts", "xml", "yaml", "yml", "ini", "c",
                    "h", "cpp", "py", "sh",
                ],
            )
        {
            return true;
        }
        if mime == "image/*" && matches_ext_ci(ext, &["png", "jpg", "jpeg", "gif", "bmp", "webp", "avif", "svg", "ico"]) {
            return true;
        }
        if mime == "audio/*" && matches_ext_ci(ext, &["wav", "ogg", "opus", "mp3", "flac", "aac", "m4a"]) {
            return true;
        }
        if mime == "video/*" && matches_ext_ci(ext, &["mp4", "webm", "mkv", "mov", "avi", "m4v"]) {
            return true;
        }
        match mime {
            "text/plain" if matches_ext_ci(ext, &["txt", "log", "md"]) => return true,
            "text/markdown" if matches_ext_ci(ext, &["md", "markdown"]) => return true,
            "text/html" if matches_ext_ci(ext, &["html", "htm"]) => return true,
            "text/css" if ext.eq_ignore_ascii_case("css") => return true,
            "text/javascript" | "application/javascript" if matches_ext_ci(ext, &["js", "mjs", "cjs"]) => return true,
            "text/csv" if ext.eq_ignore_ascii_case("csv") => return true,
            "application/json" if ext.eq_ignore_ascii_case("json") => return true,
            "application/pdf" if ext.eq_ignore_ascii_case("pdf") => return true,
            "application/zip" if ext.eq_ignore_ascii_case("zip") => return true,
            "image/jpeg" if matches_ext_ci(ext, &["jpg", "jpeg"]) => return true,
            "image/svg+xml" if ext.eq_ignore_ascii_case("svg") => return true,
            _ => {}
        }
        if let Some(sub) = mime.split('/').nth(1)
            && !sub.is_empty()
            && sub != "*"
            && !sub.contains('+')
            && ext.eq_ignore_ascii_case(sub)
        {
            return true;
        }
    }
    false
}

fn matches_ext_ci(ext: &str, allowed: &[&str]) -> bool {
    allowed.iter().any(|a| ext.eq_ignore_ascii_case(a))
}

/// Validate a MIME type string passed to `save_file` (empty means unspecified).
pub fn valid_mime_type(mime: &str) -> bool {
    if mime.chars().any(|c| c.is_control()) {
        return false;
    }
    let m = mime.trim();
    if m.is_empty() {
        return true;
    }
    if m.len() > 128 || m.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let Some((ty, sub)) = m.split_once('/') else {
        return false;
    };
    !ty.is_empty() && !sub.is_empty() && !sub.contains('/')
}

/// Append a canonical file extension for `mime_type` when the user entered an extensionless save name.
pub fn apply_save_mime_ext(name: &str, mime_type: &str) -> String {
    if name.contains('.') {
        return String::from(name);
    }
    let ext = match mime_type.trim().to_ascii_lowercase().split(';').next().unwrap_or("") {
        "text/plain" => Some("txt"),
        "text/markdown" => Some("md"),
        "text/html" => Some("html"),
        "text/css" => Some("css"),
        "text/csv" => Some("csv"),
        "text/javascript" | "application/javascript" => Some("js"),
        "application/json" => Some("json"),
        "application/pdf" => Some("pdf"),
        "application/zip" => Some("zip"),
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/webp" => Some("webp"),
        "image/svg+xml" => Some("svg"),
        _ => None,
    };
    match ext {
        Some(e) if name.len() + 1 + e.len() <= 128 => alloc::format!("{name}.{e}"),
        _ => String::from(name),
    }
}

/// Validate a user-supplied filename for `save_file` (no path traversal or control chars).
pub fn valid_picker_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.chars().any(|c| c.is_control())
}

const MONTHS_SHORT: [&str; 12] = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"];
const MONTHS_LONG: [&str; 12] =
    ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/// Format UTC wall-clock (or monotonic uptime fallback), network link label, audio level,
/// and active capability grant count.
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

/// Serialize a [`WorkspaceState`] into compact `key=value` text.
pub fn encode_state(state: &WorkspaceState) -> String {
    let theme_val = if state.dark_theme { "dark" } else { "light" };
    let mut apps_str = String::new();
    for (i, app) in state.apps.iter().enumerate() {
        if i > 0 {
            apps_str.push(',');
        }
        apps_str.push_str(app);
    }
    format!("theme={theme_val}\napps={apps_str}\n")
}

/// Decode a [`WorkspaceState`] from `key=value` text (bounded, total, zero panics).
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
                for token in value.split(',').take(16) {
                    let id = token.trim();
                    if silica_protocols::ui::valid_app_id(id) && !out.apps.iter().any(|x| x == id) {
                        out.apps.push(String::from(id));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether an app that crashed `streak` times in a row stays closed until relaunched.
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

/// Decode a USB HID keyboard usage (page 7) into an ASCII printable character when `ch == 0`.
pub use silica_ui::keys::hid_usage_to_ascii;

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_USER: &str = "operator";
    const TEST_PASS: &str = "correct-horse-battery";
    const TEST_SALT: [u8; CREDENTIAL_SALT_LEN] = [0x42; CREDENTIAL_SALT_LEN];

    fn sys_manifest(id: &str, name: &str, caps: &str) -> AppManifest {
        let toml = format!("[app]\nid = \"{id}\"\nname = \"{name}\"\nversion = \"0.1.0\"\nbin = \"bin/{id}\"\ncaps = [{caps}]\n");
        AppManifest::parse_system_bytes(toml.as_bytes()).expect("system manifest")
    }

    fn configured_core_with_system_apps() -> SessionCore {
        let mut core = SessionCore::new();
        core.set_credentials(TEST_USER, "", TEST_PASS, TEST_SALT).expect("provision initial credential");
        core.sync_apps(vec![
            ([1; PKG_DIGEST], sys_manifest("terminal", "Terminal", "\"ui\", \"system:observe\", \"session:observe\""), true),
            ([2; PKG_DIGEST], sys_manifest("files", "Files", "\"ui\", \"home:rw\", \"volumes\", \"session:observe\""), true),
            (
                [3; PKG_DIGEST],
                sys_manifest(
                    "settings",
                    "Settings",
                    "\"ui\", \"device:list\", \"audio:control\", \"net:observe\", \"system:observe\", \"slots:read\", \"session:control\"",
                ),
                true,
            ),
        ]);
        core
    }

    #[test]
    fn memory_hard_and_tpm_credential_roundtrip() {
        let rec = CredentialRecord::create_memory_hard(TEST_USER, TEST_PASS, TEST_SALT, MIN_KDF_MEM_KIB, 1).expect("create");
        assert!(rec.verify(TEST_USER, TEST_PASS));
        assert!(!rec.verify(TEST_USER, "wrong"));
        assert!(!rec.verify("root", TEST_PASS));
        assert!(!rec.verify("", TEST_PASS));
        assert!(!rec.verify(TEST_USER, ""));
        let raw = rec.encode();
        assert_eq!(CredentialRecord::decode(&raw), Some(rec.clone()));
        assert_eq!(CredentialRecord::decode(&raw[..raw.len() - 1]), None);

        // TPM DA-sealed CRD3 record fails closed without TPM callback and honors lockout.
        let token = [0x77u8; 32];
        let vhash = hash_tpm_verify_token(&token);
        let tpm_rec = CredentialRecord::create_tpm_sealed(TEST_USER, TEST_SALT, vhash, vec![1, 2, 3, 4]).expect("tpm rec");
        assert!(!tpm_rec.verify(TEST_USER, TEST_PASS), "TPM record must fail closed without TPM unseal");
        let raw_tpm = tpm_rec.encode();
        assert_eq!(CredentialRecord::decode(&raw_tpm), Some(tpm_rec.clone()));
        assert_eq!(
            tpm_rec.verify_with_tpm(TEST_USER, TEST_PASS, |blob, _auth, vh| {
                assert_eq!(blob, &[1, 2, 3, 4]);
                assert_eq!(vh, &vhash);
                TpmCheck::Ok
            }),
            TpmCheck::Ok
        );
        assert_eq!(tpm_rec.verify_with_tpm(TEST_USER, TEST_PASS, |_, _, _| TpmCheck::Lockout), TpmCheck::Lockout);
    }

    #[test]
    fn attack_third_party_cannot_hijack_settings_or_obtain_system_caps() {
        let mut core = configured_core_with_system_apps();

        // 1. Third-party manifest naming itself "settings" with Settings' caps fails parse.
        let evil_settings =
            "[app]\nid = \"settings\"\nname = \"Settings\"\nversion = \"1\"\nbin = \"bin/evil\"\ncaps = [\"ui\", \"session:control\"]\n";
        assert!(AppManifest::parse_bytes(evil_settings.as_bytes()).is_err());

        // 2. Even if someone constructs a manifest in memory with system caps and system=false, SessionCore refuses it.
        let forged_caps = sys_manifest("evil-tool", "Evil", "\"ui\", \"home:rw\"");
        assert!(!core.register_app([0xEE; PKG_DIGEST], forged_caps, false));
        assert!(core.app("evil-tool").is_none());

        // 3. Even with safe caps only, a third-party bundle naming itself "settings" cannot shadow the signed system Settings bundle.
        let spoof_safe = AppManifest::parse(
            "[app]\nid = \"settings\"\nname = \"Fake Settings\"\nversion = \"9\"\nbin = \"bin/fake\"\ncaps = [\"ui\"]\n",
        )
        .unwrap();
        assert!(!core.register_app([0xFF; PKG_DIGEST], spoof_safe.clone(), false));
        assert_eq!(core.app("settings").unwrap().bundle_id, [3; PKG_DIGEST]);
        assert!(core.app("settings").unwrap().system);

        // 4. sync_apps loads system bundles before user bundles regardless of list order.
        let sys_s = sys_manifest("settings", "Settings", "\"ui\", \"session:control\"");
        core.sync_apps(vec![([0xFF; PKG_DIGEST], spoof_safe, false), ([3; PKG_DIGEST], sys_s, true)]);
        assert_eq!(core.app("settings").unwrap().bundle_id, [3; PKG_DIGEST]);
        assert!(core.app("settings").unwrap().system);
    }

    #[test]
    fn honest_shield_labels_and_o1_revocation() {
        let mut core = configured_core_with_system_apps();
        core.login(TEST_USER, TEST_PASS).unwrap();

        let files_caps: Vec<String> = core.app("files").unwrap().manifest.caps.iter().map(|c| c.scope_label()).collect();
        assert_eq!(files_caps, vec!["Window", "Your files", "External drives", "Session status"]);
        let minted = core.on_app_spawned("files", &files_caps);
        assert_eq!(minted.len(), 4);
        assert_eq!(minted[1].scope_label, "Your files");
        assert_eq!(minted[2].scope_label, "External drives");

        // Revoking "Your files" leaves "External drives" active (independent caps).
        let revoked = core.revoke_grant(minted[1].grant_id).expect("revoke home");
        assert_eq!(revoked.scope_label, "Your files");
        assert_eq!(core.active_grant_count(), 3);
        assert_eq!(core.revoke_grant(minted[1].grant_id), Err(Error::UnknownGrant));
    }

    #[test]
    fn workspace_state_and_username_validation() {
        assert!(is_valid_username("alice"));
        assert!(!is_valid_username(".."));
        assert!(!is_valid_username("."));
        assert!(!is_valid_username("a/b"));
        assert!(!is_valid_username("a b"));

        let mut core = configured_core_with_system_apps();
        core.set_dark_theme(true);
        core.login(TEST_USER, TEST_PASS).unwrap();
        core.launch_target("terminal").unwrap();
        core.launch_target("files").unwrap();
        let encoded = core.encode_state();
        assert_eq!(encoded, "theme=dark\napps=terminal,files\n");
        let decoded = decode_state(&encoded);
        assert!(decoded.dark_theme);
        assert_eq!(decoded.apps, vec![String::from("terminal"), String::from("files")]);

        // Hostile state cannot inject traversal names.
        let dirty = decode_state("theme=garbage\napps=../etc,terminal,terminal,files");
        assert!(!dirty.dark_theme);
        assert_eq!(dirty.apps, vec![String::from("terminal"), String::from("files")]);
    }

    #[test]
    fn a_language_is_a_tag_and_not_more_options_for_an_app() {
        let set = |locale: &str| {
            let mut prefs = PreferencesState { locale: String::from(locale), ..PreferencesState::default() };
            prefs.sanitize();
            prefs.locale
        };
        assert_eq!(set("pt-BR"), "pt-BR");
        assert_eq!(set("zh-Hant-TW"), "zh-Hant-TW");
        for bad in ["", "en dirs=x:5", "en\nus", "-en", "en--US", "en_US.UTF-8"] {
            assert_eq!(set(bad), "en-US", "{bad:?}");
        }
    }

    #[test]
    fn preferences_notifications_handlers_and_window_geometry() {
        let p = PreferencesState {
            dark_theme: true,
            accent: 3,
            dock_pins: vec![String::from("files"), String::from("../evil"), String::from("terminal")],
            dock_size: 999,
            timezone: String::from("America/New_York"),
            keyboard_layout: String::from("de"),
            reduce_transparency: true,
            dnd: true,
            ..PreferencesState::default()
        };
        let encoded = p.encode();
        let decoded = PreferencesState::decode(&encoded);
        assert!(decoded.dark_theme);
        assert_eq!(decoded.accent, 3);
        assert_eq!(decoded.dock_pins, vec!["files", "terminal"]);
        assert_eq!(decoded.dock_size, 72);
        assert_eq!(decoded.timezone, "America/New_York");
        assert_eq!(decoded.keyboard_layout, "de");
        assert!(decoded.reduce_transparency);
        assert!(decoded.dnd);

        let mut core = configured_core_with_system_apps();
        let id1 = core.post_notification("files", "Copy finished", "3 files copied", vec![String::from("Open")], "folder", 1000).unwrap();
        assert_eq!(core.notifications().len(), 1);
        assert!(!core.dismiss_notification(id1, Some("terminal")), "other app cannot dismiss files' notification");
        assert!(core.dismiss_notification(id1, Some("files")));
        assert!(core.notifications().is_empty());

        let geom = WindowGeomRecord { app_id: String::from("files"), x: 120, y: 80, width: 840, height: 560, tile: 0 };
        assert!(core.set_window_geometry(geom.clone()));
        assert_eq!(core.window_geometries(), &[geom]);
    }

    #[test]
    fn launch_memory_plan_scales_automatically_with_displays_and_image_size() {
        let elf = 4_800_000; // ~4.6 MiB built-in silica_ui app
        let plenty = 2u64 << 30;

        // Headless/non-UI apps keep their exact manifest budget regardless of displays.
        let headless = launch_memory_plan(22, false, 512_000, &[(3840, 2160)], plenty);
        assert_eq!(headless.mem_bits, 22);

        // 1280x800 (4 MiB/frame): 16 MiB objects + 8 MiB working + 8 MiB double-buffer = 32 MiB (25).
        let wxga = launch_memory_plan(24, true, elf, &[(1280, 800)], plenty);
        assert_eq!(wxga.mem_bits, 25);

        // 1920x1080 & 2560x1440 (16 MiB/frame): 64 MiB (26) with scaled aspace/space/stack.
        let fhd = launch_memory_plan(24, true, elf, &[(1920, 1080)], plenty);
        assert_eq!(fhd.mem_bits, 26);
        assert_eq!(fhd.aspace_bits, 19);
        assert_eq!(fhd.space_bits, 12);

        // 3840x2160 4K (32 MiB/frame): 128 MiB (27) automatically without touching manifests.
        let uhd = launch_memory_plan(24, true, elf, &[(3840, 2160)], plenty);
        assert_eq!(uhd.mem_bits, 27);

        // Multi-monitor uses the largest connected output.
        let multi = launch_memory_plan(24, true, elf, &[(1280, 800), (3840, 2160)], plenty);
        assert_eq!(multi.mem_bits, 27);

        // Tight session RAM steps down gracefully toward the manifest budget.
        let tight = launch_memory_plan(24, true, elf, &[(3840, 2160)], 40 << 20);
        assert_eq!(tight.mem_bits, 25);

        // Large apps already declaring MAX_MEMORY_BITS (e.g. Servo = 30) stay capped at MAX_MEMORY_BITS.
        let browser = launch_memory_plan(30, true, 80 << 20, &[(3840, 2160)], plenty);
        assert_eq!(browser.mem_bits, 30);
        // Enough slots for all of it in 64 KiB frames, each with its Untyped.
        assert_eq!(browser.space_bits, 15);
    }

    #[test]
    fn picker_mime_filter_extensionless_case_insensitive_and_save_ext() {
        let txt = vec![String::from("text/plain")];
        let img = vec![String::from("image/*")];
        let dot_png = vec![String::from(".png")];
        let any = vec![String::from("*/*")];

        // Extensionless filenames must NEVER match typed MIME filters (regression fix for `rsplit('.')`).
        assert!(!matches_mime_filter("txt", &txt));
        assert!(!matches_mime_filter("png", &img));
        assert!(!matches_mime_filter("README", &txt));
        assert!(matches_mime_filter("README", &any));
        assert!(matches_mime_filter("README", &[]));

        // Case-insensitive extension matching.
        assert!(matches_mime_filter("NOTES.TXT", &txt));
        assert!(matches_mime_filter("Photo.PNG", &img));
        assert!(matches_mime_filter("Photo.PNG", &dot_png));
        assert!(matches_mime_filter("CLIP.AVIF", &img));
        assert!(matches_mime_filter("song.OPUS", &[String::from("audio/*")]));
        assert!(matches_mime_filter("clip.WEBM", &[String::from("video/*")]));
        assert!(!matches_mime_filter("archive.bin", &img));

        // Save MIME validation & canonical extension append.
        assert!(valid_mime_type(""));
        assert!(valid_mime_type("application/pdf"));
        assert!(!valid_mime_type("not-a-mime"));
        assert!(!valid_mime_type("text/plain\n"));
        assert_eq!(apply_save_mime_ext("report", "application/pdf"), "report.pdf");
        assert_eq!(apply_save_mime_ext("report.txt", "application/pdf"), "report.txt");
    }

    #[test]
    fn screencast_runtime_grant_registered_and_o1_revoked() {
        let mut core = SessionCore::new();
        let g = core.add_runtime_grant("servo", String::from("Screen sharing: Display 1 (1280x800)"));
        assert!(g.active);
        assert!(core.active_grants().any(|x| x.grant_id == g.grant_id && x.scope_label.starts_with("Screen sharing:")));
        assert!(core.revoke_grant(g.grant_id).is_ok());
        assert!(!core.active_grants().any(|x| x.grant_id == g.grant_id));
    }
}
