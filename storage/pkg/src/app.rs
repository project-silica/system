//! Declarative third-party application manifest (`silica-app.toml`).
//!
//! Every third-party GUI or background application packaged in `pkgstore`
//! carries a `silica-app.toml` file at the bundle root declaring its identity,
//! entry binary, bounded memory budget, and least-privilege capability list.
//!
//! Manifests are untrusted input parsed inside `sessiond` and host tooling
//! before any binary is loaded or capability is minted:
//! - Hard size ceiling: [`MAX_MANIFEST_BYTES`] (4 KiB).
//! - Memory budget strictly bounded to `20..=25` bits (1 MiB..=32 MiB; default
//!   `24` = 16 MiB) so an untrusted manifest can never request unbounded RAM.
//! - Capabilities drawn exclusively from an explicit safe allowlist ([`AppCap`]);
//!   privileged or unknown capabilities (such as `machine`, `system:power`,
//!   `device:block`, or `root`) are refused with [`AppManifestError::ForbiddenCap`].
//! - Zero `unsafe`, `#![no_std]` + `alloc`, total parser with zero panics on
//!   arbitrary bytes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Canonical filename of an application manifest inside a `pkgstore` bundle.
pub const MANIFEST_FILE: &str = "silica-app.toml";
/// Hard byte ceiling for a `silica-app.toml` file (4 KiB).
pub const MAX_MANIFEST_BYTES: usize = 4096;
/// Maximum number of capabilities one application manifest may declare.
pub const MAX_CAPS: usize = 16;
/// Minimum allowed `memory_bits` (`2^20` = 1 MiB).
pub const MIN_MEMORY_BITS: u8 = 20;
/// Maximum allowed `memory_bits` (`2^30` = 1 GiB; enforced against available host RAM by `sessiond`).
pub const MAX_MEMORY_BITS: u8 = 30;
/// Default `memory_bits` when omitted (`2^24` = 16 MiB).
pub const DEFAULT_MEMORY_BITS: u8 = 24;
/// Maximum length of `id` in bytes.
pub const MAX_ID_LEN: usize = 32;
/// Maximum length of `name` in bytes.
pub const MAX_NAME_LEN: usize = 48;
/// Maximum length of `version` in bytes.
pub const MAX_VERSION_LEN: usize = 16;
/// Maximum length of `bin` relative path in bytes.
pub const MAX_BIN_LEN: usize = 256;
/// Maximum length of a sandboxed directory grant name (`dir:<name>:r|rw`).
pub const MAX_DIR_NAME_LEN: usize = 32;

/// Built-in desktop application IDs reserved for the core desktop shell.
pub const RESERVED_IDS: &[&str] = &["terminal", "files", "settings"];

/// Canonical grant slot offset (`slots::FIRST_GRANT + n`) for `ui`
/// (`silica.ui.Compositor:surface`).
pub const SLOT_COMPOSITOR: u64 = 0;
/// Canonical grant slot offset (`slots::FIRST_GRANT + n`) for `session:observe`
/// (`silica.session.Manager:observe`).
pub const SLOT_SESSION: u64 = 1;
/// Canonical grant slot offset (`slots::FIRST_GRANT + n`) for `audio:play`
/// (`silica.audio.Mixer:play`).
pub const SLOT_AUDIO: u64 = 2;
/// Canonical grant slot offset (`slots::FIRST_GRANT + n`) for `net:dns`
/// (`silica.net.Dns:lookup`).
pub const SLOT_DNS: u64 = 3;
/// Canonical grant slot offset (`slots::FIRST_GRANT + n`) for `net:tcp`
/// (`silica.net.Tcp:connect`, outbound client connections only).
pub const SLOT_TCP: u64 = 4;
/// Canonical grant slot offset (`slots::FIRST_GRANT + n`) for `bundle:ro`
/// (read-only `silica.fs.Directory` rooted at this app's immutable `pkgstore` bundle).
pub const SLOT_BUNDLE: u64 = 5;
/// Canonical first grant slot offset (`slots::FIRST_GRANT + n`) for per-app
/// sandboxed `dir:<name>:r|rw` (`silica.fs.Directory`) grants, in declaration order.
pub const SLOT_FIRST_DIR: u64 = 6;

/// Why a `silica-app.toml` manifest was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppManifestError {
    /// Input exceeds [`MAX_MANIFEST_BYTES`].
    TooLarge,
    /// Input is not valid UTF-8.
    InvalidUtf8,
    /// Malformed TOML syntax, unsupported section, unknown key, or duplicate key.
    Syntax,
    /// A required field (`id`, `name`, `bin`, or `version`) is missing.
    MissingField(&'static str),
    /// `id` is empty, too long, starts/ends with `-`, or contains invalid characters.
    InvalidId,
    /// `id` collides with a reserved built-in application (`terminal`, `files`, `settings`).
    ReservedId,
    /// `name` is empty, too long, or contains non-printable ASCII.
    InvalidName,
    /// `bin` is empty, too long, absolute, contains `..`/`.`, or fails `silica_fs::valid_name`.
    InvalidBin,
    /// `version` is empty, too long, or contains non-graphic ASCII.
    InvalidVersion,
    /// `memory_bits` is not an integer within `20..=25`.
    MemoryOutOfRange,
    /// Capability is not in the explicit safe allowlist (or uses an invalid `dir:` name/mode).
    ForbiddenCap(String),
    /// More than [`MAX_CAPS`] capabilities or duplicate capability declaration.
    TooManyCaps,
}

impl fmt::Display for AppManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "manifest exceeds {MAX_MANIFEST_BYTES} bytes"),
            Self::InvalidUtf8 => write!(f, "manifest is not valid UTF-8"),
            Self::Syntax => write!(f, "malformed manifest syntax"),
            Self::MissingField(field) => write!(f, "missing required field '{field}'"),
            Self::InvalidId => write!(f, "invalid app id (expected 1..={MAX_ID_LEN} chars of [a-z0-9-])"),
            Self::ReservedId => write!(f, "app id collides with a reserved built-in app"),
            Self::InvalidName => write!(f, "invalid app name (expected 1..={MAX_NAME_LEN} printable ASCII chars)"),
            Self::InvalidBin => write!(f, "invalid bin path (expected relative bundle path with valid components)"),
            Self::InvalidVersion => write!(f, "invalid version (expected 1..={MAX_VERSION_LEN} ASCII graphic chars)"),
            Self::MemoryOutOfRange => write!(f, "memory_bits must be in {MIN_MEMORY_BITS}..={MAX_MEMORY_BITS}"),
            Self::ForbiddenCap(cap) => write!(f, "forbidden or unknown capability '{cap}'"),
            Self::TooManyCaps => write!(f, "too many or duplicate capabilities (max {MAX_CAPS})"),
        }
    }
}

/// One allowlisted capability an application manifest may request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCap {
    /// `ui` -> `silica.ui.Compositor:surface`.
    Ui,
    /// `session:observe` -> `silica.session.Manager:observe`.
    SessionObserve,
    /// `audio:play` -> `silica.audio.Mixer:play`.
    AudioPlay,
    /// `dir:<name>:r` or `dir:<name>:rw` -> sandboxed `silica.fs.Directory`
    /// rooted at `/apps/<id>/<name>` on the user data volume (never ambient root).
    Dir {
        /// Subdirectory name under `/apps/<id>/` (`[a-z0-9_-]`, 1..=32 bytes).
        name: String,
        /// `true` for `:rw` (read+write+create+delete), `false` for `:r` (read-only).
        write: bool,
    },
    /// `net:dns` -> `silica.net.Dns:lookup` (granted only when `sessiond` holds DNS).
    NetDns,
    /// `net:tcp` -> `silica.net.Tcp:connect` (outbound TCP client connections only; never `listen`).
    NetTcp,
    /// `bundle:ro` -> read-only `silica.fs.Directory` rooted at this app's own immutable `pkgstore` bundle.
    BundleRo,
}

impl AppCap {
    /// Parse a capability string against the explicit safe allowlist.
    ///
    /// Privileged or unknown names (`machine`, `system:power`, `device:block`,
    /// `root`, `ui:shell`, `session:control`, `volumes`, etc.) are refused with
    /// [`AppManifestError::ForbiddenCap`].
    pub fn parse(spec: &str) -> Result<Self, AppManifestError> {
        match spec {
            "ui" => Ok(Self::Ui),
            "session:observe" => Ok(Self::SessionObserve),
            "audio:play" => Ok(Self::AudioPlay),
            "net:dns" => Ok(Self::NetDns),
            "net:tcp" => Ok(Self::NetTcp),
            "bundle:ro" => Ok(Self::BundleRo),
            other => {
                if let Some(rest) = other.strip_prefix("dir:")
                    && let Some((name, mode)) = rest.split_once(':')
                {
                    let write = match mode {
                        "r" => false,
                        "rw" => true,
                        _ => return Err(AppManifestError::ForbiddenCap(String::from(other))),
                    };
                    if valid_dir_name(name) {
                        return Ok(Self::Dir { name: String::from(name), write });
                    }
                }
                Err(AppManifestError::ForbiddenCap(String::from(other)))
            }
        }
    }

    /// Format this capability back to its canonical `silica-app.toml` string.
    pub fn as_manifest_str(&self) -> String {
        match self {
            Self::Ui => String::from("ui"),
            Self::SessionObserve => String::from("session:observe"),
            Self::AudioPlay => String::from("audio:play"),
            Self::Dir { name, write } => {
                if *write {
                    format!("dir:{name}:rw")
                } else {
                    format!("dir:{name}:r")
                }
            }
            Self::NetDns => String::from("net:dns"),
            Self::NetTcp => String::from("net:tcp"),
            Self::BundleRo => String::from("bundle:ro"),
        }
    }

    /// Human-readable label shown in the Capability Shield and `list_grants`.
    pub fn scope_label(&self) -> String {
        match self {
            Self::Ui => String::from("Surface"),
            Self::SessionObserve => String::from("Session Observe"),
            Self::AudioPlay => String::from("Audio Play"),
            Self::Dir { name, write: true } => format!("Dir {name} (RW)"),
            Self::Dir { name, write: false } => format!("Dir {name} (RO)"),
            Self::NetDns => String::from("DNS Lookup"),
            Self::NetTcp => String::from("TCP Connect"),
            Self::BundleRo => String::from("Bundle (RO)"),
        }
    }

    /// Whether two capabilities represent the same logical grant (including two
    /// `dir:<name>:*` entries naming the same directory).
    fn conflicts_with(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dir { name: a, .. }, Self::Dir { name: b, .. }) => a == b,
            _ => self == other,
        }
    }
}

/// Validated declarative application manifest parsed from `silica-app.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppManifest {
    /// Canonical lowercase application identifier (`[a-z0-9-]`, 1..=32 chars).
    pub id: String,
    /// Human-readable display title (printable ASCII, 1..=48 chars).
    pub name: String,
    /// Relative path to the ELF executable inside the bundle.
    pub bin: String,
    /// Application version string (ASCII graphic, 1..=16 chars).
    pub version: String,
    /// Bounded memory budget exponent (`20..=25`, default `24` = 16 MiB).
    pub memory_bits: u8,
    /// Explicit allowlisted capability grants requested by the application.
    pub caps: Vec<AppCap>,
}

impl AppManifest {
    /// Parse and strictly validate a `silica-app.toml` manifest from UTF-8 text.
    ///
    /// Rejects built-in reserved IDs (`terminal`, `files`, `settings`).
    pub fn parse(input: &str) -> Result<Self, AppManifestError> {
        Self::parse_with_options(input, false)
    }

    /// Parse and validate a `silica-app.toml` manifest from untrusted raw bytes.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, AppManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(AppManifestError::TooLarge);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| AppManifestError::InvalidUtf8)?;
        Self::parse(text)
    }

    /// Parse and validate a `silica-app.toml` manifest, optionally allowing
    /// reserved built-in IDs (intended only for internal tooling/tests).
    pub fn parse_with_options(input: &str, allow_reserved: bool) -> Result<Self, AppManifestError> {
        if input.len() > MAX_MANIFEST_BYTES {
            return Err(AppManifestError::TooLarge);
        }

        let mut id: Option<String> = None;
        let mut name: Option<String> = None;
        let mut bin: Option<String> = None;
        let mut version: Option<String> = None;
        let mut memory_bits: Option<u8> = None;
        let mut caps: Option<Vec<AppCap>> = None;
        let mut saw_app_section = false;

        let lines: Vec<&str> = input.lines().collect();
        let mut idx = 0usize;
        while idx < lines.len() {
            let raw = strip_comment(lines[idx])?;
            let line = raw.trim();
            idx += 1;
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                if line == "[app]" && !saw_app_section {
                    saw_app_section = true;
                    continue;
                }
                return Err(AppManifestError::Syntax);
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(AppManifestError::Syntax);
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            match key {
                "id" => {
                    if id.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let s = parse_toml_string(val)?;
                    validate_id(&s, allow_reserved)?;
                    id = Some(s);
                }
                "name" => {
                    if name.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let s = parse_toml_string(val)?;
                    validate_name(&s)?;
                    name = Some(s);
                }
                "bin" => {
                    if bin.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let s = parse_toml_string(val)?;
                    validate_bin(&s)?;
                    bin = Some(s);
                }
                "version" => {
                    if version.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let s = parse_toml_string(val)?;
                    validate_version(&s)?;
                    version = Some(s);
                }
                "memory_bits" => {
                    if memory_bits.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let bits = parse_memory_bits(val)?;
                    memory_bits = Some(bits);
                }
                "caps" => {
                    if caps.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let mut combined = String::from(val);
                    // Support multi-line TOML string arrays (`caps = [\n  "ui",\n]`).
                    while !array_has_closing_bracket(&combined)? {
                        if idx >= lines.len() {
                            return Err(AppManifestError::Syntax);
                        }
                        let next_raw = strip_comment(lines[idx])?;
                        idx += 1;
                        combined.push(' ');
                        combined.push_str(next_raw.trim());
                        if combined.len() > MAX_MANIFEST_BYTES {
                            return Err(AppManifestError::TooLarge);
                        }
                    }
                    let items = parse_toml_string_array(combined.trim())?;
                    if items.len() > MAX_CAPS {
                        return Err(AppManifestError::TooManyCaps);
                    }
                    let mut parsed = Vec::with_capacity(items.len());
                    for item in items {
                        let cap = AppCap::parse(&item)?;
                        if parsed.iter().any(|existing: &AppCap| existing.conflicts_with(&cap)) {
                            return Err(AppManifestError::TooManyCaps);
                        }
                        parsed.push(cap);
                    }
                    caps = Some(parsed);
                }
                _ => return Err(AppManifestError::Syntax),
            }
        }

        let id = id.ok_or(AppManifestError::MissingField("id"))?;
        let name = name.ok_or(AppManifestError::MissingField("name"))?;
        let bin = bin.ok_or(AppManifestError::MissingField("bin"))?;
        let version = version.ok_or(AppManifestError::MissingField("version"))?;
        let memory_bits = memory_bits.unwrap_or(DEFAULT_MEMORY_BITS);
        let caps = caps.unwrap_or_default();

        Ok(Self { id, name, bin, version, memory_bits, caps })
    }

    /// Serialize this manifest into canonical `silica-app.toml` text.
    ///
    /// For any validated [`AppManifest`], `AppManifest::parse(&m.to_toml())`
    /// round-trips to an identical manifest.
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("[app]\n");
        out.push_str(&format!("id = \"{}\"\n", escape_toml(&self.id)));
        out.push_str(&format!("name = \"{}\"\n", escape_toml(&self.name)));
        out.push_str(&format!("version = \"{}\"\n", escape_toml(&self.version)));
        out.push_str(&format!("bin = \"{}\"\n", escape_toml(&self.bin)));
        out.push_str(&format!("memory_bits = {}\n", self.memory_bits));
        out.push_str("caps = [");
        for (i, cap) in self.caps.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push('"');
            out.push_str(&escape_toml(&cap.as_manifest_str()));
            out.push('"');
        }
        out.push_str("]\n");
        out
    }

    /// Whether this manifest declares `cap`.
    pub fn has_cap(&self, cap: &AppCap) -> bool {
        self.caps.iter().any(|c| c == cap)
    }

    /// Iterator over declared per-app sandboxed directory capabilities `(name, write)`
    /// in declaration order (matching `SLOT_FIRST_DIR + index`).
    pub fn dir_caps(&self) -> impl Iterator<Item = (&str, bool)> + '_ {
        self.caps.iter().filter_map(|c| match c {
            AppCap::Dir { name, write } => Some((name.as_str(), *write)),
            _ => None,
        })
    }

    /// Canonical grant slot offset (`slots::FIRST_GRANT + offset`) for `cap`
    /// if declared in this manifest.
    pub fn grant_slot(&self, cap: &AppCap) -> Option<u64> {
        match cap {
            AppCap::Ui => self.has_cap(&AppCap::Ui).then_some(SLOT_COMPOSITOR),
            AppCap::SessionObserve => self.has_cap(&AppCap::SessionObserve).then_some(SLOT_SESSION),
            AppCap::AudioPlay => self.has_cap(&AppCap::AudioPlay).then_some(SLOT_AUDIO),
            AppCap::NetDns => self.has_cap(&AppCap::NetDns).then_some(SLOT_DNS),
            AppCap::NetTcp => self.has_cap(&AppCap::NetTcp).then_some(SLOT_TCP),
            AppCap::BundleRo => self.has_cap(&AppCap::BundleRo).then_some(SLOT_BUNDLE),
            AppCap::Dir { name, write } => {
                let mut dir_idx = 0u64;
                for c in &self.caps {
                    if let AppCap::Dir { name: n, write: w } = c {
                        if n == name && w == write {
                            return Some(SLOT_FIRST_DIR + dir_idx);
                        }
                        dir_idx += 1;
                    }
                }
                None
            }
        }
    }
}

fn valid_dir_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_DIR_NAME_LEN {
        return false;
    }
    if silica_fs::valid_name(name).is_err() {
        return false;
    }
    name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn validate_id(id: &str, allow_reserved: bool) -> Result<(), AppManifestError> {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return Err(AppManifestError::InvalidId);
    }
    let bytes = id.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(AppManifestError::InvalidId);
    }
    if !bytes.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(AppManifestError::InvalidId);
    }
    if !allow_reserved && RESERVED_IDS.contains(&id) {
        return Err(AppManifestError::ReservedId);
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), AppManifestError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.trim().is_empty() {
        return Err(AppManifestError::InvalidName);
    }
    if !name.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(AppManifestError::InvalidName);
    }
    Ok(())
}

fn validate_bin(bin: &str) -> Result<(), AppManifestError> {
    if bin.is_empty() || bin.len() > MAX_BIN_LEN {
        return Err(AppManifestError::InvalidBin);
    }
    if bin.starts_with('/') || bin.ends_with('/') {
        return Err(AppManifestError::InvalidBin);
    }
    for comp in bin.split('/') {
        if silica_fs::valid_name(comp).is_err() {
            return Err(AppManifestError::InvalidBin);
        }
        // Reject whitespace or control characters in bundle binary paths.
        if !comp.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(AppManifestError::InvalidBin);
        }
    }
    Ok(())
}

fn validate_version(version: &str) -> Result<(), AppManifestError> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return Err(AppManifestError::InvalidVersion);
    }
    if !version.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(AppManifestError::InvalidVersion);
    }
    Ok(())
}

fn parse_memory_bits(val: &str) -> Result<u8, AppManifestError> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppManifestError::MemoryOutOfRange);
    }
    let bits: u8 = val.parse().map_err(|_| AppManifestError::MemoryOutOfRange)?;
    if !(MIN_MEMORY_BITS..=MAX_MEMORY_BITS).contains(&bits) {
        return Err(AppManifestError::MemoryOutOfRange);
    }
    Ok(bits)
}

/// Strip `# ...` comments outside of double-quoted strings.
fn strip_comment(line: &str) -> Result<&str, AppManifestError> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, b) in line.bytes().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b'#' {
            return Ok(&line[..i]);
        }
    }
    if in_quotes {
        return Err(AppManifestError::Syntax);
    }
    Ok(line)
}

fn parse_toml_string(val: &str) -> Result<String, AppManifestError> {
    let bytes = val.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err(AppManifestError::Syntax);
    }
    let inner = &val[1..val.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                _ => return Err(AppManifestError::Syntax),
            }
        } else if c == '"' || c.is_control() {
            return Err(AppManifestError::Syntax);
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn array_has_closing_bracket(s: &str) -> Result<bool, AppManifestError> {
    let trimmed = s.trim_start();
    if !trimmed.starts_with('[') {
        return Err(AppManifestError::Syntax);
    }
    let mut in_quotes = false;
    let mut escaped = false;
    for b in trimmed.bytes() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b']' {
            return Ok(true);
        }
    }
    if in_quotes {
        return Err(AppManifestError::Syntax);
    }
    Ok(false)
}

fn parse_toml_string_array(val: &str) -> Result<Vec<String>, AppManifestError> {
    let bytes = val.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'[' || bytes[bytes.len() - 1] != b']' {
        return Err(AppManifestError::Syntax);
    }
    let mut rest = val[1..val.len() - 1].trim();
    let mut out = Vec::new();
    while !rest.is_empty() {
        if !rest.starts_with('"') {
            return Err(AppManifestError::Syntax);
        }
        // Find matching closing quote honoring escapes.
        let mut end = None;
        let mut escaped = false;
        for (i, b) in rest.bytes().enumerate().skip(1) {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                end = Some(i);
                break;
            }
        }
        let Some(close_idx) = end else {
            return Err(AppManifestError::Syntax);
        };
        let item = parse_toml_string(&rest[..=close_idx])?;
        out.push(item);
        rest = rest[close_idx + 1..].trim_start();
        if rest.is_empty() {
            break;
        }
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else {
            return Err(AppManifestError::Syntax);
        }
    }
    Ok(out)
}

fn escape_toml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const SAMPLE: &str = r#"
# Example third-party Silica desktop app manifest
[app]
id = "notepad"
name = "Silica Notepad"
version = "0.1.0"
bin = "bin/notepad"
memory_bits = 24
caps = [
  "ui",
  "session:observe",
  "audio:play",
  "dir:notes:rw",
  "dir:templates:r",
  "net:dns",
  "net:tcp",
  "bundle:ro",
]
"#;

    #[test]
    fn valid_manifest_parses_and_round_trips() {
        let m = AppManifest::parse(SAMPLE).expect("valid manifest");
        assert_eq!(m.id, "notepad");
        assert_eq!(m.name, "Silica Notepad");
        assert_eq!(m.version, "0.1.0");
        assert_eq!(m.bin, "bin/notepad");
        assert_eq!(m.memory_bits, 24);
        assert_eq!(
            m.caps,
            vec![
                AppCap::Ui,
                AppCap::SessionObserve,
                AppCap::AudioPlay,
                AppCap::Dir { name: String::from("notes"), write: true },
                AppCap::Dir { name: String::from("templates"), write: false },
                AppCap::NetDns,
                AppCap::NetTcp,
                AppCap::BundleRo,
            ]
        );
        assert_eq!(m.grant_slot(&AppCap::Ui), Some(SLOT_COMPOSITOR));
        assert_eq!(m.grant_slot(&AppCap::SessionObserve), Some(SLOT_SESSION));
        assert_eq!(m.grant_slot(&AppCap::AudioPlay), Some(SLOT_AUDIO));
        assert_eq!(m.grant_slot(&AppCap::NetDns), Some(SLOT_DNS));
        assert_eq!(m.grant_slot(&AppCap::NetTcp), Some(SLOT_TCP));
        assert_eq!(m.grant_slot(&AppCap::BundleRo), Some(SLOT_BUNDLE));
        assert_eq!(m.grant_slot(&AppCap::Dir { name: String::from("notes"), write: true }), Some(SLOT_FIRST_DIR));
        assert_eq!(m.grant_slot(&AppCap::Dir { name: String::from("templates"), write: false }), Some(SLOT_FIRST_DIR + 1));

        let serialized = m.to_toml();
        let reparsed = AppManifest::parse(&serialized).expect("round-trip parse");
        assert_eq!(reparsed, m);
    }

    #[test]
    fn minimal_manifest_uses_safe_defaults() {
        let minimal = "id = \"hello\"\nname = \"Hello\"\nversion = \"1.0\"\nbin = \"hello\"\n";
        let m = AppManifest::parse(minimal).expect("minimal manifest");
        assert_eq!(m.memory_bits, DEFAULT_MEMORY_BITS);
        assert!(m.caps.is_empty());
        assert_eq!(m.grant_slot(&AppCap::Ui), None);
        assert_eq!(AppManifest::parse(&m.to_toml()), Ok(m));
    }

    #[test]
    fn privileged_and_unknown_capabilities_are_refused() {
        let forbidden = [
            "machine",
            "system:power",
            "system:control",
            "device:block",
            "device:network",
            "root",
            "ui:shell",
            "ui:a11y",
            "session:control",
            "volumes",
            "pkg:import",
            "net:listen",
            "net:tcp:listen",
            "bundle:rw",
            "dir:../escape:rw",
            "dir:a/b:r",
            "dir:..:rw",
            "dir:.:r",
            "dir::rw",
            "dir:notes:admin",
            "dir:notes:w",
            "dir:Notes:rw",
        ];
        for cap in forbidden {
            let text = format!("id = \"evil\"\nname = \"Evil\"\nversion = \"1\"\nbin = \"bin/evil\"\ncaps = [\"{cap}\"]\n");
            assert_eq!(AppManifest::parse(&text), Err(AppManifestError::ForbiddenCap(String::from(cap))), "must refuse cap {cap:?}");
        }
    }

    #[test]
    fn unbounded_memory_requests_are_refused() {
        for bad in ["0", "12", "19", "31", "32", "64", "999", "-1", "0x18"] {
            let text = format!("id = \"hog\"\nname = \"Hog\"\nversion = \"1\"\nbin = \"bin/hog\"\nmemory_bits = {bad}\n");
            assert_eq!(AppManifest::parse(&text), Err(AppManifestError::MemoryOutOfRange), "memory_bits={bad}");
        }
        for ok in [20u8, 21, 22, 23, 24, 25, 28, 30] {
            let text = format!("id = \"ok\"\nname = \"Ok\"\nversion = \"1\"\nbin = \"bin/ok\"\nmemory_bits = {ok}\n");
            assert_eq!(AppManifest::parse(&text).unwrap().memory_bits, ok);
        }
    }

    #[test]
    fn path_traversal_and_reserved_ids_are_refused() {
        for bad_bin in ["", "/bin/app", "../app", "bin/../app", "bin/./app", "bin//app", "bin/app/", "bin/a b"] {
            let text = format!("id = \"app\"\nname = \"App\"\nversion = \"1\"\nbin = \"{bad_bin}\"\n");
            assert_eq!(AppManifest::parse(&text), Err(AppManifestError::InvalidBin), "bin={bad_bin:?}");
        }
        for reserved in RESERVED_IDS {
            let text = format!("id = \"{reserved}\"\nname = \"Built-in\"\nversion = \"1\"\nbin = \"bin/x\"\n");
            assert_eq!(AppManifest::parse(&text), Err(AppManifestError::ReservedId));
            assert!(AppManifest::parse_with_options(&text, true).is_ok());
        }
        for bad_id in ["", "Upper", "-lead", "trail-", "has space", "has_under", "a/b", &"a".repeat(33)] {
            let text = format!("id = \"{bad_id}\"\nname = \"App\"\nversion = \"1\"\nbin = \"bin/x\"\n");
            assert_eq!(AppManifest::parse(&text), Err(AppManifestError::InvalidId), "id={bad_id:?}");
        }
    }

    #[test]
    fn oversized_duplicate_and_malformed_manifests_are_refused() {
        let huge = "a".repeat(MAX_MANIFEST_BYTES + 1);
        assert_eq!(AppManifest::parse(&huge), Err(AppManifestError::TooLarge));
        assert_eq!(AppManifest::parse_bytes(huge.as_bytes()), Err(AppManifestError::TooLarge));
        assert_eq!(AppManifest::parse_bytes(&[0xFF, 0xFE]), Err(AppManifestError::InvalidUtf8));

        // Duplicate dir name with different modes is rejected.
        let dup_dir = "id = \"a\"\nname = \"A\"\nversion = \"1\"\nbin = \"a\"\ncaps = [\"dir:data:r\", \"dir:data:rw\"]\n";
        assert_eq!(AppManifest::parse(dup_dir), Err(AppManifestError::TooManyCaps));

        // Unknown section or unknown key rejected.
        let bad_sec = "[privileged]\nid = \"a\"\nname = \"A\"\nversion = \"1\"\nbin = \"a\"\n";
        assert_eq!(AppManifest::parse(bad_sec), Err(AppManifestError::Syntax));

        let bad_key = "id = \"a\"\nname = \"A\"\nversion = \"1\"\nbin = \"a\"\nroot = true\n";
        assert_eq!(AppManifest::parse(bad_key), Err(AppManifestError::Syntax));

        // Missing required fields reported cleanly.
        assert_eq!(AppManifest::parse("name = \"A\"\nversion = \"1\"\nbin = \"a\"\n"), Err(AppManifestError::MissingField("id")));
        assert_eq!(AppManifest::parse("id = \"a\"\nversion = \"1\"\nbin = \"a\"\n"), Err(AppManifestError::MissingField("name")));
        assert_eq!(AppManifest::parse("id = \"a\"\nname = \"A\"\nversion = \"1\"\n"), Err(AppManifestError::MissingField("bin")));
        assert_eq!(AppManifest::parse("id = \"a\"\nname = \"A\"\nbin = \"a\"\n"), Err(AppManifestError::MissingField("version")));
    }

    #[test]
    fn scope_labels_are_clear_for_capability_shield() {
        assert_eq!(AppCap::Ui.scope_label(), "Surface");
        assert_eq!(AppCap::SessionObserve.scope_label(), "Session Observe");
        assert_eq!(AppCap::AudioPlay.scope_label(), "Audio Play");
        assert_eq!(AppCap::NetDns.scope_label(), "DNS Lookup");
        assert_eq!(AppCap::NetTcp.scope_label(), "TCP Connect");
        assert_eq!(AppCap::BundleRo.scope_label(), "Bundle (RO)");
        assert_eq!(AppCap::Dir { name: String::from("notes"), write: true }.scope_label(), "Dir notes (RW)");
        assert_eq!(AppCap::Dir { name: String::from("assets"), write: false }.scope_label(), "Dir assets (RO)");
    }
}
