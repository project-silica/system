use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub const MANIFEST_FILE: &str = "silica-app.toml";
pub const MAX_MANIFEST_BYTES: usize = 4096;
pub const MAX_CAPS: usize = 16;
pub const MIN_MEMORY_BITS: u8 = 20;
pub const MAX_MEMORY_BITS: u8 = 36;
pub const DEFAULT_MEMORY_BITS: u8 = 24;
pub const MAX_ID_LEN: usize = silica_protocols::ui::MAX_APP_ID_LEN;
pub const MAX_NAME_LEN: usize = 48;
pub const MAX_VERSION_LEN: usize = 16;
pub const MAX_BIN_LEN: usize = 256;
pub const MAX_DIR_NAME_LEN: usize = 32;

pub const MAX_DESCRIPTION_LEN: usize = 160;
pub const MAX_CATEGORIES: usize = 8;
pub const MAX_HANDLES: usize = 16;
pub const MAX_LIBS: usize = 16;

pub const SLOT_COMPOSITOR: u64 = 0;
pub const SLOT_SESSION: u64 = 1;
pub const SLOT_AUDIO: u64 = 2;
pub const SLOT_DNS: u64 = 3;
pub const SLOT_TCP: u64 = 4;
pub const SLOT_BUNDLE: u64 = 5;
pub const SLOT_HOME: u64 = 6;
pub const SLOT_VOLUMES: u64 = 7;
pub const SLOT_DEVICES: u64 = 8;
pub const SLOT_SYSTEM: u64 = 9;
pub const SLOT_SLOTS: u64 = 10;
pub const SLOT_NOTIFY: u64 = 11;
pub const SLOT_PICKER: u64 = 12;
pub const SLOT_ACTIVATION: u64 = 13;
pub const SLOT_LOADER: u64 = 14;
pub const SLOT_FONTS: u64 = 15;
pub const SLOT_CERTS: u64 = 16;
pub const SLOT_AUDIO_CAPTURE: u64 = 17;
pub const SLOT_CAMERA: u64 = 18;
pub const SLOT_GPU: u64 = 19;
pub const SLOT_DOWNLOADS: u64 = 20;
pub const SLOT_PRESSURE: u64 = 21;
pub const SLOT_POWER: u64 = 22;
pub const SLOT_FIRST_DIR: u64 = 23;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppManifestError {
    TooLarge,
    InvalidUtf8,
    Syntax,
    MissingField(&'static str),
    InvalidId,
    InvalidName,
    InvalidBin,
    InvalidVersion,
    MemoryOutOfRange,
    ForbiddenCap(String),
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
            Self::InvalidName => write!(f, "invalid app name (expected 1..={MAX_NAME_LEN} printable ASCII chars)"),
            Self::InvalidBin => write!(f, "invalid bin path (expected relative bundle path with valid components)"),
            Self::InvalidVersion => write!(f, "invalid version (expected 1..={MAX_VERSION_LEN} ASCII graphic chars)"),
            Self::MemoryOutOfRange => write!(f, "memory_bits must be in {MIN_MEMORY_BITS}..={MAX_MEMORY_BITS}"),
            Self::ForbiddenCap(cap) => write!(f, "forbidden or unknown capability '{cap}'"),
            Self::TooManyCaps => write!(f, "too many or duplicate capabilities (max {MAX_CAPS})"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCap {
    Ui,
    SessionObserve,
    AudioPlay,
    AudioCapture,
    Camera,
    GpuRender,
    Dir { name: String, write: bool },
    NetDns,
    NetTcp,
    NetUdp,
    NetLoopbackListen,
    BundleRo,
    Home { write: bool },
    Volumes,
    DeviceList,
    AudioControl,
    NetObserve,
    SystemObserve,
    SlotsRead,
    SessionControl,
    SessionLaunch,
    Notify,
    Picker,
    Screencast,
    NetControl,
    Fonts,
    Certs,
    Downloads,
    Pressure,
    PowerObserve,
    PowerWakelock,
}

impl AppCap {
    pub const fn is_system(&self) -> bool {
        matches!(
            self,
            Self::Home { .. }
                | Self::Volumes
                | Self::DeviceList
                | Self::AudioControl
                | Self::NetObserve
                | Self::NetControl
                | Self::SystemObserve
                | Self::SlotsRead
                | Self::SessionControl
        )
    }

    pub fn parse(spec: &str) -> Result<Self, AppManifestError> {
        Self::parse_with_policy(spec, false)
    }

    pub fn parse_with_policy(spec: &str, allow_system: bool) -> Result<Self, AppManifestError> {
        let parsed = match spec {
            "ui" => Ok(Self::Ui),
            "session:observe" => Ok(Self::SessionObserve),
            "session:launch" | "launch" => Ok(Self::SessionLaunch),
            "notify" => Ok(Self::Notify),
            "picker" => Ok(Self::Picker),
            "screencast" => Ok(Self::Screencast),
            "audio:play" => Ok(Self::AudioPlay),
            "audio:capture" => Ok(Self::AudioCapture),
            "camera:capture" => Ok(Self::Camera),
            "gpu:render" => Ok(Self::GpuRender),
            "net:dns" => Ok(Self::NetDns),
            "net:tcp" => Ok(Self::NetTcp),
            "net:udp" => Ok(Self::NetUdp),
            "net:loopback-listen" => Ok(Self::NetLoopbackListen),
            "bundle:ro" => Ok(Self::BundleRo),
            "fonts:ro" => Ok(Self::Fonts),
            "certs:ro" => Ok(Self::Certs),
            "downloads:rw" => Ok(Self::Downloads),
            "system:pressure" => Ok(Self::Pressure),
            "power:observe" => Ok(Self::PowerObserve),
            "power:wakelock" => Ok(Self::PowerWakelock),
            "home:r" => Ok(Self::Home { write: false }),
            "home:rw" => Ok(Self::Home { write: true }),
            "volumes" => Ok(Self::Volumes),
            "device:list" => Ok(Self::DeviceList),
            "audio:control" => Ok(Self::AudioControl),
            "net:observe" => Ok(Self::NetObserve),
            "net:control" => Ok(Self::NetControl),
            "system:observe" => Ok(Self::SystemObserve),
            "slots:read" => Ok(Self::SlotsRead),
            "session:control" => Ok(Self::SessionControl),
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
        }?;
        if parsed.is_system() && !allow_system {
            return Err(AppManifestError::ForbiddenCap(String::from(spec)));
        }
        Ok(parsed)
    }

    pub fn as_manifest_str(&self) -> String {
        match self {
            Self::Ui => String::from("ui"),
            Self::SessionObserve => String::from("session:observe"),
            Self::AudioPlay => String::from("audio:play"),
            Self::AudioCapture => String::from("audio:capture"),
            Self::Camera => String::from("camera:capture"),
            Self::GpuRender => String::from("gpu:render"),
            Self::Dir { name, write } => {
                if *write {
                    format!("dir:{name}:rw")
                } else {
                    format!("dir:{name}:r")
                }
            }
            Self::NetDns => String::from("net:dns"),
            Self::NetTcp => String::from("net:tcp"),
            Self::NetUdp => String::from("net:udp"),
            Self::NetLoopbackListen => String::from("net:loopback-listen"),
            Self::BundleRo => String::from("bundle:ro"),
            Self::Fonts => String::from("fonts:ro"),
            Self::Certs => String::from("certs:ro"),
            Self::Downloads => String::from("downloads:rw"),
            Self::Pressure => String::from("system:pressure"),
            Self::PowerObserve => String::from("power:observe"),
            Self::PowerWakelock => String::from("power:wakelock"),
            Self::Home { write: false } => String::from("home:r"),
            Self::Home { write: true } => String::from("home:rw"),
            Self::Volumes => String::from("volumes"),
            Self::DeviceList => String::from("device:list"),
            Self::AudioControl => String::from("audio:control"),
            Self::NetObserve => String::from("net:observe"),
            Self::NetControl => String::from("net:control"),
            Self::SystemObserve => String::from("system:observe"),
            Self::SlotsRead => String::from("slots:read"),
            Self::SessionControl => String::from("session:control"),
            Self::SessionLaunch => String::from("session:launch"),
            Self::Notify => String::from("notify"),
            Self::Picker => String::from("picker"),
            Self::Screencast => String::from("screencast"),
        }
    }

    pub fn scope_label(&self) -> String {
        match self {
            Self::Ui => String::from("Window"),
            Self::SessionObserve => String::from("Session status"),
            Self::SessionControl => String::from("Session settings"),
            Self::SessionLaunch => String::from("Open other apps"),
            Self::Notify => String::from("Notifications"),
            Self::Picker => String::from("Choose files"),
            Self::Screencast => String::from("Screen sharing"),
            Self::AudioPlay => String::from("Audio playback"),
            Self::AudioCapture => String::from("Microphone"),
            Self::AudioControl => String::from("Audio settings"),
            Self::Camera => String::from("Camera"),
            Self::GpuRender => String::from("GPU rendering"),
            Self::Dir { name, write: true } => format!("Folder {name} (read/write)"),
            Self::Dir { name, write: false } => format!("Folder {name} (read-only)"),
            Self::NetDns => String::from("DNS lookup"),
            Self::NetTcp => String::from("Outbound network"),
            Self::NetUdp => String::from("UDP datagrams"),
            Self::NetLoopbackListen => String::from("Local loopback listener"),
            Self::NetObserve => String::from("Network status"),
            Self::NetControl => String::from("Network settings"),
            Self::BundleRo => String::from("App bundle (read-only)"),
            Self::Fonts => String::from("System fonts (read-only)"),
            Self::Certs => String::from("TLS root certificates (read-only)"),
            Self::Downloads => String::from("Downloads folder (read/write)"),
            Self::Pressure => String::from("Memory pressure & leases"),
            Self::PowerObserve => String::from("Power & battery status"),
            Self::PowerWakelock => String::from("Prevent sleep (wake-lock)"),
            Self::Home { write: true } => String::from("Your files"),
            Self::Home { write: false } => String::from("Your files (read-only)"),
            Self::Volumes => String::from("External drives"),
            Self::DeviceList => String::from("Hardware devices"),
            Self::SystemObserve => String::from("System status"),
            Self::SlotsRead => String::from("System updates"),
        }
    }

    fn conflicts_with(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dir { name: a, .. }, Self::Dir { name: b, .. }) => a == b,
            (
                Self::SessionObserve | Self::SessionControl | Self::SessionLaunch,
                Self::SessionObserve | Self::SessionControl | Self::SessionLaunch,
            ) => true,
            (Self::AudioPlay | Self::AudioControl, Self::AudioPlay | Self::AudioControl) => true,
            (Self::Home { .. }, Self::Home { .. }) => true,
            _ => self == other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppManifest {
    pub id: String,
    pub name: String,
    pub bin: String,
    pub version: String,
    pub memory_bits: u8,
    pub caps: Vec<AppCap>,
    pub libs: Vec<String>,
    pub icon: Option<String>,
    pub description: String,
    pub categories: Vec<String>,
    pub handles: Vec<String>,
    pub single_instance: bool,
    pub default_size: Option<(u32, u32)>,
}

impl AppManifest {
    pub fn parse(input: &str) -> Result<Self, AppManifestError> {
        Self::parse_with_policy(input, false)
    }

    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, AppManifestError> {
        Self::parse_bytes_with_policy(bytes, false)
    }

    pub fn parse_system_bytes(bytes: &[u8]) -> Result<Self, AppManifestError> {
        Self::parse_bytes_with_policy(bytes, true)
    }

    pub fn parse_bytes_with_policy(bytes: &[u8], allow_system: bool) -> Result<Self, AppManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(AppManifestError::TooLarge);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| AppManifestError::InvalidUtf8)?;
        Self::parse_with_policy(text, allow_system)
    }

    pub fn parse_with_policy(input: &str, allow_system: bool) -> Result<Self, AppManifestError> {
        if input.len() > MAX_MANIFEST_BYTES {
            return Err(AppManifestError::TooLarge);
        }

        let mut id: Option<String> = None;
        let mut name: Option<String> = None;
        let mut bin: Option<String> = None;
        let mut version: Option<String> = None;
        let mut memory_bits: Option<u8> = None;
        let mut caps: Option<Vec<AppCap>> = None;
        let mut libs: Option<Vec<String>> = None;
        let mut icon: Option<String> = None;
        let mut description: Option<String> = None;
        let mut categories: Option<Vec<String>> = None;
        let mut handles: Vec<String> = Vec::new();
        let mut single_instance: Option<bool> = None;
        let mut default_size: Option<(u32, u32)> = None;
        let mut saw_app_section = false;
        let mut in_handles_table = false;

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
                    in_handles_table = false;
                    continue;
                }
                if line == "[[handles]]" {
                    in_handles_table = true;
                    continue;
                }
                return Err(AppManifestError::Syntax);
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(AppManifestError::Syntax);
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            if in_handles_table {
                match key {
                    "mime" | "type" => {
                        let s = parse_toml_string(val)?;
                        if s.is_empty() || s.len() > 64 || handles.len() >= MAX_HANDLES {
                            return Err(AppManifestError::Syntax);
                        }
                        if !handles.contains(&s) {
                            handles.push(s);
                        }
                    }
                    "types" => {
                        let items = parse_toml_string_array(val)?;
                        for s in items {
                            if s.is_empty() || s.len() > 64 || handles.len() >= MAX_HANDLES {
                                return Err(AppManifestError::Syntax);
                            }
                            if !handles.contains(&s) {
                                handles.push(s);
                            }
                        }
                    }
                    _ => return Err(AppManifestError::Syntax),
                }
                continue;
            }
            match key {
                "id" => {
                    if id.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let s = parse_toml_string(val)?;
                    validate_id(&s)?;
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
                        let cap = AppCap::parse_with_policy(&item, allow_system)?;
                        if parsed.iter().any(|existing: &AppCap| existing.conflicts_with(&cap)) {
                            return Err(AppManifestError::TooManyCaps);
                        }
                        parsed.push(cap);
                    }
                    caps = Some(parsed);
                }
                "libs" => {
                    if libs.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let items = parse_toml_string_array(val)?;
                    if items.len() > MAX_LIBS {
                        return Err(AppManifestError::Syntax);
                    }
                    let mut parsed = Vec::with_capacity(items.len());
                    for item in items {
                        validate_id(&item)?;
                        if !parsed.contains(&item) {
                            parsed.push(item);
                        }
                    }
                    libs = Some(parsed);
                }
                "icon" => {
                    if icon.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let s = parse_toml_string(val)?;
                    validate_bin(&s)?;
                    icon = Some(s);
                }
                "description" => {
                    if description.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let s = parse_toml_string(val)?;
                    if s.len() > MAX_DESCRIPTION_LEN || s.chars().any(char::is_control) {
                        return Err(AppManifestError::Syntax);
                    }
                    description = Some(s);
                }
                "categories" => {
                    if categories.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let items = parse_toml_string_array(val)?;
                    if items.len() > MAX_CATEGORIES || items.iter().any(|s| s.is_empty() || s.len() > 32) {
                        return Err(AppManifestError::Syntax);
                    }
                    categories = Some(items);
                }
                "handles" => {
                    let items = parse_toml_string_array(val)?;
                    for s in items {
                        if s.is_empty() || s.len() > 64 || handles.len() >= MAX_HANDLES {
                            return Err(AppManifestError::Syntax);
                        }
                        if !handles.contains(&s) {
                            handles.push(s);
                        }
                    }
                }
                "single_instance" => {
                    if single_instance.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    single_instance = Some(match val {
                        "true" => true,
                        "false" => false,
                        _ => return Err(AppManifestError::Syntax),
                    });
                }
                "default_size" => {
                    if default_size.is_some() {
                        return Err(AppManifestError::Syntax);
                    }
                    let inner = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')).ok_or(AppManifestError::Syntax)?;
                    let mut parts = inner.split(',').map(str::trim);
                    let w: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or(AppManifestError::Syntax)?;
                    let h: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or(AppManifestError::Syntax)?;
                    if parts.next().is_some() || !(240..=3840).contains(&w) || !(160..=2160).contains(&h) {
                        return Err(AppManifestError::Syntax);
                    }
                    default_size = Some((w, h));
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

        Ok(Self {
            id,
            name,
            bin,
            version,
            memory_bits,
            caps,
            libs: libs.unwrap_or_default(),
            icon,
            description: description.unwrap_or_default(),
            categories: categories.unwrap_or_default(),
            handles,
            single_instance: single_instance.unwrap_or(true),
            default_size,
        })
    }

    pub fn handles_mime(&self, mime: &str) -> bool {
        self.handles.iter().any(|pat| {
            if pat == "*" || pat == "*/*" || pat == mime {
                true
            } else if let Some(prefix) = pat.strip_suffix("/*") {
                mime.starts_with(prefix) && mime.as_bytes().get(prefix.len()) == Some(&b'/')
            } else {
                false
            }
        })
    }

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
        if !self.libs.is_empty() {
            out.push_str("libs = [");
            for (i, lib) in self.libs.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push('"');
                out.push_str(&escape_toml(lib));
                out.push('"');
            }
            out.push_str("]\n");
        }
        if let Some(ref ic) = self.icon {
            out.push_str(&format!("icon = \"{}\"\n", escape_toml(ic)));
        }
        if !self.description.is_empty() {
            out.push_str(&format!("description = \"{}\"\n", escape_toml(&self.description)));
        }
        if !self.categories.is_empty() {
            out.push_str("categories = [");
            for (i, c) in self.categories.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push('"');
                out.push_str(&escape_toml(c));
                out.push('"');
            }
            out.push_str("]\n");
        }
        if !self.handles.is_empty() {
            out.push_str("handles = [");
            for (i, h) in self.handles.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push('"');
                out.push_str(&escape_toml(h));
                out.push('"');
            }
            out.push_str("]\n");
        }
        if !self.single_instance {
            out.push_str("single_instance = false\n");
        }
        if let Some((w, h)) = self.default_size {
            out.push_str(&format!("default_size = [{w}, {h}]\n"));
        }
        out
    }

    pub fn has_cap(&self, cap: &AppCap) -> bool {
        self.caps.iter().any(|c| c == cap)
    }

    pub fn dir_caps(&self) -> impl Iterator<Item = (&str, bool)> + '_ {
        self.caps.iter().filter_map(|c| match c {
            AppCap::Dir { name, write } => Some((name.as_str(), *write)),
            _ => None,
        })
    }

    pub fn grant_slot(&self, cap: &AppCap) -> Option<u64> {
        match cap {
            AppCap::Ui => self.has_cap(&AppCap::Ui).then_some(SLOT_COMPOSITOR),
            AppCap::SessionObserve => self.has_cap(&AppCap::SessionObserve).then_some(SLOT_SESSION),
            AppCap::SessionControl => self.has_cap(&AppCap::SessionControl).then_some(SLOT_SESSION),
            AppCap::SessionLaunch => self.has_cap(&AppCap::SessionLaunch).then_some(SLOT_SESSION),
            AppCap::Notify => self.has_cap(&AppCap::Notify).then_some(SLOT_NOTIFY),
            AppCap::Picker => self.has_cap(&AppCap::Picker).then_some(SLOT_PICKER),
            AppCap::Screencast => self.has_cap(&AppCap::Screencast).then_some(SLOT_PICKER),
            AppCap::AudioPlay => self.has_cap(&AppCap::AudioPlay).then_some(SLOT_AUDIO),
            AppCap::AudioControl => self.has_cap(&AppCap::AudioControl).then_some(SLOT_AUDIO),
            AppCap::AudioCapture => self.has_cap(&AppCap::AudioCapture).then_some(SLOT_AUDIO_CAPTURE),
            AppCap::Camera => self.has_cap(&AppCap::Camera).then_some(SLOT_CAMERA),
            AppCap::GpuRender => self.has_cap(&AppCap::GpuRender).then_some(SLOT_GPU),
            AppCap::NetDns => self.has_cap(&AppCap::NetDns).then_some(SLOT_DNS),
            AppCap::NetTcp => self.has_cap(&AppCap::NetTcp).then_some(SLOT_TCP),
            AppCap::NetUdp => self.has_cap(&AppCap::NetUdp).then_some(SLOT_TCP),
            AppCap::NetLoopbackListen => self.has_cap(&AppCap::NetLoopbackListen).then_some(SLOT_TCP),
            AppCap::NetObserve => self.has_cap(&AppCap::NetObserve).then_some(SLOT_TCP),
            AppCap::NetControl => self.has_cap(&AppCap::NetControl).then_some(SLOT_TCP),
            AppCap::BundleRo => self.has_cap(&AppCap::BundleRo).then_some(SLOT_BUNDLE),
            AppCap::Fonts => self.has_cap(&AppCap::Fonts).then_some(SLOT_FONTS),
            AppCap::Certs => self.has_cap(&AppCap::Certs).then_some(SLOT_CERTS),
            AppCap::Downloads => self.has_cap(&AppCap::Downloads).then_some(SLOT_DOWNLOADS),
            AppCap::Pressure => self.has_cap(&AppCap::Pressure).then_some(SLOT_PRESSURE),
            AppCap::PowerObserve => self.has_cap(&AppCap::PowerObserve).then_some(SLOT_POWER),
            AppCap::PowerWakelock => self.has_cap(&AppCap::PowerWakelock).then_some(SLOT_POWER),
            AppCap::Home { write } => self.has_cap(&AppCap::Home { write: *write }).then_some(SLOT_HOME),
            AppCap::Volumes => self.has_cap(&AppCap::Volumes).then_some(SLOT_VOLUMES),
            AppCap::DeviceList => self.has_cap(&AppCap::DeviceList).then_some(SLOT_DEVICES),
            AppCap::SystemObserve => self.has_cap(&AppCap::SystemObserve).then_some(SLOT_SYSTEM),
            AppCap::SlotsRead => self.has_cap(&AppCap::SlotsRead).then_some(SLOT_SLOTS),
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

fn validate_id(id: &str) -> Result<(), AppManifestError> {
    if !silica_protocols::ui::valid_app_id(id) {
        return Err(AppManifestError::InvalidId);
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

        let os_assets = r#"
[app]
id = "browser"
name = "Browser"
version = "1.0.0"
bin = "bin/browser"
caps = ["ui", "fonts:ro", "certs:ro"]
"#;
        let bm = AppManifest::parse(os_assets).expect("fonts:ro and certs:ro allowed for third-party apps");
        assert_eq!(bm.grant_slot(&AppCap::Fonts), Some(SLOT_FONTS));
        assert_eq!(bm.grant_slot(&AppCap::Certs), Some(SLOT_CERTS));
        assert_eq!(AppCap::Fonts.scope_label(), "System fonts (read-only)");
        assert_eq!(AppCap::Certs.scope_label(), "TLS root certificates (read-only)");
        assert_eq!(AppManifest::parse(&bm.to_toml()), Ok(bm));

        let browser_toml = r#"
id = "firefox"
name = "Firefox"
version = "1.0.0"
bin = "bin/firefox"
caps = ["ui", "downloads:rw", "system:pressure", "power:observe", "power:wakelock"]
"#;
        let fm = AppManifest::parse(browser_toml).expect("browser caps allowed for third-party apps");
        assert_eq!(fm.grant_slot(&AppCap::Downloads), Some(SLOT_DOWNLOADS));
        assert_eq!(fm.grant_slot(&AppCap::Pressure), Some(SLOT_PRESSURE));
        assert_eq!(fm.grant_slot(&AppCap::PowerWakelock), Some(SLOT_POWER));
        assert!(matches!(AppCap::parse("home:rw"), Err(AppManifestError::ForbiddenCap(_))));
    }

    #[test]
    fn every_app_of_the_desktop_can_be_lent_memory() {
        for (name, toml) in [
            ("files", include_str!("../../../desktop/apps/files/silica-app.toml")),
            ("settings", include_str!("../../../desktop/apps/settings/silica-app.toml")),
            ("terminal", include_str!("../../../desktop/apps/terminal/silica-app.toml")),
            ("text", include_str!("../../../desktop/apps/text/silica-app.toml")),
        ] {
            let app = AppManifest::parse_with_policy(toml, true).expect(name);
            assert!(app.has_cap(&AppCap::Pressure), "{name} stops at {} MiB", (1u64 << app.memory_bits) >> 20);
        }
    }

    #[test]
    fn the_workbench_asks_for_nothing_that_only_the_system_has() {
        let app = AppManifest::parse(include_str!("../../../hosted/programs/workbench/silica-app.toml")).expect("workbench");
        assert_eq!(app.bin, "bin/workbench");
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
            "system:observe",
            "device:block",
            "device:network",
            "device:list",
            "root",
            "ui:shell",
            "ui:a11y",
            "session:control",
            "audio:control",
            "net:observe",
            "slots:read",
            "home:r",
            "home:rw",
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
            let text = format!("id = \"settings\"\nname = \"Settings\"\nversion = \"1\"\nbin = \"bin/evil\"\ncaps = [\"{cap}\"]\n");
            assert_eq!(AppManifest::parse(&text), Err(AppManifestError::ForbiddenCap(String::from(cap))), "must refuse cap {cap:?}");
        }
        let sys_settings = "id = \"settings\"\nname = \"Settings\"\nversion = \"0.1.0\"\nbin = \"bin/settings\"\ncaps = [\"ui\", \"device:list\", \"audio:control\", \"net:observe\", \"system:observe\", \"slots:read\", \"session:control\"]\n";
        let m = AppManifest::parse_system_bytes(sys_settings.as_bytes()).expect("system settings manifest");
        assert_eq!(m.grant_slot(&AppCap::DeviceList), Some(SLOT_DEVICES));
        assert_eq!(m.grant_slot(&AppCap::AudioControl), Some(SLOT_AUDIO));
        assert_eq!(m.grant_slot(&AppCap::NetObserve), Some(SLOT_TCP));
        assert_eq!(m.grant_slot(&AppCap::SystemObserve), Some(SLOT_SYSTEM));
        assert_eq!(m.grant_slot(&AppCap::SlotsRead), Some(SLOT_SLOTS));
        assert_eq!(m.grant_slot(&AppCap::SessionControl), Some(SLOT_SESSION));
        assert_eq!(AppManifest::parse_bytes(sys_settings.as_bytes()), Err(AppManifestError::ForbiddenCap(String::from("device:list"))));
    }

    #[test]
    fn unbounded_memory_requests_are_refused() {
        for bad in ["0", "12", "19", "37", "40", "64", "999", "-1", "0x18"] {
            let text = format!("id = \"hog\"\nname = \"Hog\"\nversion = \"1\"\nbin = \"bin/hog\"\nmemory_bits = {bad}\n");
            assert_eq!(AppManifest::parse(&text), Err(AppManifestError::MemoryOutOfRange), "memory_bits={bad}");
        }
        for ok in [20u8, 21, 22, 23, 24, 25, 28, 30, 32, 36] {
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

        let dup_dir = "id = \"a\"\nname = \"A\"\nversion = \"1\"\nbin = \"a\"\ncaps = [\"dir:data:r\", \"dir:data:rw\"]\n";
        assert_eq!(AppManifest::parse(dup_dir), Err(AppManifestError::TooManyCaps));

        let bad_sec = "[privileged]\nid = \"a\"\nname = \"A\"\nversion = \"1\"\nbin = \"a\"\n";
        assert_eq!(AppManifest::parse(bad_sec), Err(AppManifestError::Syntax));

        let bad_key = "id = \"a\"\nname = \"A\"\nversion = \"1\"\nbin = \"a\"\nroot = true\n";
        assert_eq!(AppManifest::parse(bad_key), Err(AppManifestError::Syntax));

        assert_eq!(AppManifest::parse("name = \"A\"\nversion = \"1\"\nbin = \"a\"\n"), Err(AppManifestError::MissingField("id")));
        assert_eq!(AppManifest::parse("id = \"a\"\nversion = \"1\"\nbin = \"a\"\n"), Err(AppManifestError::MissingField("name")));
        assert_eq!(AppManifest::parse("id = \"a\"\nname = \"A\"\nversion = \"1\"\n"), Err(AppManifestError::MissingField("bin")));
        assert_eq!(AppManifest::parse("id = \"a\"\nname = \"A\"\nbin = \"a\"\n"), Err(AppManifestError::MissingField("version")));
    }

    #[test]
    fn scope_labels_are_clear_for_capability_shield() {
        assert_eq!(AppCap::Ui.scope_label(), "Window");
        assert_eq!(AppCap::SessionObserve.scope_label(), "Session status");
        assert_eq!(AppCap::SessionControl.scope_label(), "Session settings");
        assert_eq!(AppCap::SessionLaunch.scope_label(), "Open other apps");
        assert_eq!(AppCap::AudioPlay.scope_label(), "Audio playback");
        assert_eq!(AppCap::AudioControl.scope_label(), "Audio settings");
        assert_eq!(AppCap::NetDns.scope_label(), "DNS lookup");
        assert_eq!(AppCap::NetTcp.scope_label(), "Outbound network");
        assert_eq!(AppCap::NetObserve.scope_label(), "Network status");
        assert_eq!(AppCap::NetControl.scope_label(), "Network settings");
        assert_eq!(AppCap::Notify.scope_label(), "Notifications");
        assert_eq!(AppCap::Picker.scope_label(), "Choose files");
        assert_eq!(AppCap::BundleRo.scope_label(), "App bundle (read-only)");
        assert_eq!(AppCap::Home { write: true }.scope_label(), "Your files");
        assert_eq!(AppCap::Home { write: false }.scope_label(), "Your files (read-only)");
        assert_eq!(AppCap::Volumes.scope_label(), "External drives");
        assert_eq!(AppCap::DeviceList.scope_label(), "Hardware devices");
        assert_eq!(AppCap::SystemObserve.scope_label(), "System status");
        assert_eq!(AppCap::SlotsRead.scope_label(), "System updates");
        assert_eq!(AppCap::Dir { name: String::from("notes"), write: true }.scope_label(), "Folder notes (read/write)");
        assert_eq!(AppCap::Dir { name: String::from("assets"), write: false }.scope_label(), "Folder assets (read-only)");
    }

    #[test]
    fn v2_manifest_metadata_handles_and_caps_round_trip() {
        let toml = r#"
[app]
id = "text"
name = "Text"
version = "1.0.0"
bin = "bin/text"
icon = "icons/text.png"
description = "Plain text editor"
categories = ["Utilities", "Productivity"]
handles = ["text/*", "application/json"]
single_instance = false
default_size = [760, 520]
caps = ["ui", "notify", "picker", "session:launch"]
"#;
        let m = AppManifest::parse(toml).expect("v2 manifest parses");
        assert_eq!(m.icon.as_deref(), Some("icons/text.png"));
        assert_eq!(m.description, "Plain text editor");
        assert_eq!(m.categories, ["Utilities", "Productivity"]);
        assert_eq!(m.handles, ["text/*", "application/json"]);
        assert!(!m.single_instance);
        assert_eq!(m.default_size, Some((760, 520)));
        assert!(m.handles_mime("text/plain"));
        assert!(m.handles_mime("text/markdown"));
        assert!(m.handles_mime("application/json"));
        assert!(!m.handles_mime("image/png"));
        assert!(m.has_cap(&AppCap::Notify));
        assert!(m.has_cap(&AppCap::Picker));
        assert!(m.has_cap(&AppCap::SessionLaunch));

        let round = AppManifest::parse(&m.to_toml()).expect("v2 to_toml round-trips");
        assert_eq!(round, m);

        let builtin_toml =
            "id = \"settings\"\nname = \"Settings\"\nversion = \"1\"\nbin = \"bin/settings\"\ncaps = [\"ui\", \"net:control\"]\n";
        assert_eq!(AppManifest::parse(builtin_toml), Err(AppManifestError::ForbiddenCap(String::from("net:control"))));
        let b = AppManifest::parse_with_policy(builtin_toml, true).expect("builtin allows net:control");
        assert!(b.has_cap(&AppCap::NetControl));
    }

    #[test]
    fn manifest_libs_round_trip_and_rejects_traversal() {
        let toml =
            "id = \"viewer\"\nname = \"Viewer\"\nversion = \"1.0\"\nbin = \"bin/viewer\"\nlibs = [\"silica-runtime\", \"silica-gpu\"]\n";
        let m = AppManifest::parse(toml).expect("valid libs parses");
        assert_eq!(m.libs, ["silica-runtime", "silica-gpu"]);
        let round = AppManifest::parse(&m.to_toml()).expect("libs round-trips");
        assert_eq!(round, m);

        let bad_traversal = "id = \"viewer\"\nname = \"Viewer\"\nversion = \"1.0\"\nbin = \"bin/viewer\"\nlibs = [\"../evil\"]\n";
        assert_eq!(AppManifest::parse(bad_traversal), Err(AppManifestError::InvalidId));

        let bad_slash = "id = \"viewer\"\nname = \"Viewer\"\nversion = \"1.0\"\nbin = \"bin/viewer\"\nlibs = [\"a/b\"]\n";
        assert_eq!(AppManifest::parse(bad_slash), Err(AppManifestError::InvalidId));
    }
}
