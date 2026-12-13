//! Silica OS M6 desktop **Files** application (`files`).
//!
//! Capability-scoped file browser and lightweight durable CoW document editor:
//! - Horizontal scope tabs (`Home Vault`, `Documents`, `USB Drive`) in a 68 px
//!   frosted-glass window header strip (`set_glass_regions([0, 0, w, 68])`).
//! - Live `silica.fs.Volumes` -> `silica.fs.Directory` -> `silica.fs.File`
//!   browsing, folder creation/deletion, and atomic save with explicit
//!   `File::sync()` + `Directory::sync()`.
//! - Focus-gated system clipboard (`clipboard_set` / `clipboard_get`), cursor
//!   shape sync (`set_cursor`), graceful mid-run capability revocation,
//!   full `silica.ui.A11y` endpoint, compositor restart reconnection, and
//!   strictly zero idle wakeups (`Wait::Forever`).
//!
//! Grants received from `sessiond` (`silica_rt::slots::FIRST_GRANT + n`):
//! - `0`: `silica.ui.Compositor` (`surface`)
//! - `1`: `silica.fs.Volumes` (`list+read+write`, gated via revocable `"Home Vault (RW)"` & `"Volumes"`)
//! - `2`: `silica.session.Manager` (`observe`), unused: the theme arrives with configure
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use files::{DEFAULT_HEIGHT, DEFAULT_WIDTH, FileEntry, FilesCommand, FilesState, HEADER_HEIGHT, MAX_DOC_BYTES};
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::fs::file::{self, Error as FileError};
use silica_protocols::fs::volumes::{self, Format, State as VolState};
use silica_protocols::ui::a11y::{Action as A11yAction, Error as A11yError};
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_rt::ipc::{Channel, Handle, Listener};
use silica_rt::mem::OwnedObject;
use silica_rt::sys::{self, Cap, ObjectType, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_sdk::surface::{A11yServer, SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec, answer_a11y};
use silica_sdk::{HeaderControl, SLOT_COMPOSITOR, SLOT_HOME, SLOT_VOLUMES, Surface};
use silica_ui::a11y::A11yTree;
use silica_ui::font::GlyphAtlas;
use silica_ui::tokens::ThemeKind;

silica_rt::main!(main);

/// Canonical SDK capability grant slots provided by `sessiond` (`silica-app.toml`).
/// `HOME_DIR` is strictly scoped to `/home/<user>` ("Your files"); `VOLUMES` is a
/// separate capability for removable/external drives ("External drives").
const COMPOSITOR: Cap = Cap(slots::FIRST_GRANT + SLOT_COMPOSITOR);
const HOME_DIR: Cap = Cap(slots::FIRST_GRANT + SLOT_HOME);
const VOLUMES: Cap = Cap(slots::FIRST_GRANT + SLOT_VOLUMES);

/// Smallest size the Files layout supports.
const MIN_WIDTH: u32 = 320;
const MIN_HEIGHT: u32 = 240;

/// Directory rights bitmasks (`silica.fs.Directory` scopes: read=0, write=1, create=2, delete=3).
const DIR_RO_RIGHTS: u32 = 1 << 0;
const DIR_RW_RIGHTS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);

/// File rights bitmasks (`silica.fs.File` scopes: read=0, write=1).
const FILE_RO_RIGHTS: u32 = 1 << 0;
const FILE_RW_RIGHTS: u32 = (1 << 0) | (1 << 1);

/// Chunk size for inline `File::read` / `File::write` calls (`<= 4096` protocol limit).
const FILE_CHUNK_BYTES: usize = 3584;

type VolumesClient = volumes::Client<Channel, Handle>;
type DirClient = dir::Client<Channel, Handle>;
type FileClient = file::Client<Channel, Handle>;

const fn is_maximized_or_tiled(tile: Tile) -> bool {
    matches!(tile, Tile::Left | Tile::Right | Tile::Maximized)
}

fn format_label(fmt: Format, read_only: bool) -> &'static str {
    match (fmt, read_only) {
        (Format::Fat, false) => "FAT · RW",
        (Format::Fat, true) => "FAT · RO",
        (Format::Exfat, false) => "exFAT · RW",
        (Format::Exfat, true) => "exFAT · RO",
        (Format::Ext, _) => "ext4 · RO",
        (Format::Iso9660, _) => "ISO 9660 · RO",
        (Format::None, false) => "Silica CoW · RW",
        (Format::None, true) => "Read-only",
        (Format::Unknown(_), false) => "Volume · RW",
        (Format::Unknown(_), true) => "Volume · RO",
    }
}

fn format_is_readonly(fmt: Format) -> bool {
    matches!(fmt, Format::Ext | Format::Iso9660)
}

/// Live Files desktop application runtime.
struct FilesApp {
    volumes: VolumesClient,
    a11y_ep: OwnedObject,
    surface: Surface,
    dir_stack: Vec<DirClient>,
    dir_read_only: bool,
    dir_volume_label: String,
    state: FilesState,
    atlas: GlyphAtlas,
    a11y: A11yTree,
}

impl FilesApp {
    fn new(a11y_ep: OwnedObject, initial_dark: bool) -> Self {
        let spec = SurfaceSpec {
            title: String::from("Files"),
            role: SurfaceRole::Normal,
            min_width: MIN_WIDTH,
            min_height: MIN_HEIGHT,
            glass_height: HEADER_HEIGHT,
        };
        // The first configure carries the live theme; `initial_dark` covers the time before it.
        let mut surface = Surface::on(COMPOSITOR, spec, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        surface.set_initial_dark_theme(initial_dark);
        Self {
            volumes: VolumesClient::from(Channel::new(VOLUMES)),
            a11y_ep,
            surface,
            dir_stack: Vec::new(),
            dir_read_only: true,
            dir_volume_label: String::from("No mounted data volume"),
            state: FilesState::new(),
            atlas: GlyphAtlas::new(),
            a11y: A11yTree::new(),
        }
    }

    /// Handle mid-run capability revocation cleanly without panicking.
    fn on_revoked(&mut self) {
        self.dir_stack.clear();
        self.dir_read_only = true;
        self.dir_volume_label = String::from("Access Revoked");
        self.state.set_revoked(true);
    }

    /// Create (or recreate after a compositor restart) the `"Files"` surface with its
    /// `68 px` optical glass header region and `A11y` endpoint, and paint.
    fn connect_surface(&mut self) {
        if !self.surface.connect(Some(self.a11y_ep.cap())) {
            return;
        }
        self.state.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
        self.render_and_present();
    }

    /// Push cursor shape update to compositor only when it changed.
    fn sync_cursor(&mut self) {
        let desired = self.state.desired_cursor();
        self.surface.set_cursor(desired);
    }

    /// Render the UI into the buffer the compositor is not showing and present it.
    /// A lost compositor drops the surface; `SIG_COMPOSITOR_RESTART` reconnects.
    fn render_and_present(&mut self) {
        let theme = if self.surface.dark_theme() { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        let focused = self.surface.focused();
        let Some(mut canvas) = self.surface.canvas() else { return };
        self.state.render(&mut canvas, &mut self.atlas, theme, focused, &mut self.a11y);
        self.surface.present(&[]);
    }

    /// Open the backing directory for `tab_idx`:
    /// - `0` (Home) and `1` (Documents): strictly through `HOME_DIR` (`/home/<user>`).
    /// - `2` (External drives): strictly through `VOLUMES` (removable/foreign volumes).
    fn mount_tab_volume(&mut self, tab_idx: usize) {
        self.dir_stack.clear();
        self.state.clear_path();
        if self.state.is_revoked() {
            return;
        }

        if tab_idx == 0 || tab_idx == 1 {
            let home_present = matches!(sys::inspect_slot(slots::SPACE, HOME_DIR.0), Ok(Some(i)) if i.ty == ObjectType::Endpoint);
            if !home_present {
                self.dir_read_only = true;
                self.dir_volume_label = String::from("No user storage mounted");
                self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
                return;
            }
            let mut home_client = DirClient::from(Channel::new(HOME_DIR));
            let mut read_only = false;
            let root_handle = match home_client.restrict(DIR_RW_RIGHTS) {
                Ok(rep) => rep.dir,
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.on_revoked();
                    return;
                }
                Err(CallError::Transport(TransportError::PermissionDenied)) => {
                    read_only = true;
                    match home_client.restrict(DIR_RO_RIGHTS) {
                        Ok(rep) => rep.dir,
                        Err(CallError::Transport(TransportError::Revoked)) => {
                            self.on_revoked();
                            return;
                        }
                        Err(_) => {
                            self.dir_read_only = true;
                            self.dir_volume_label = String::from("No user storage mounted");
                            self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
                            return;
                        }
                    }
                }
                Err(_) => {
                    self.dir_read_only = true;
                    self.dir_volume_label = String::from("No user storage mounted");
                    self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
                    return;
                }
            };
            let mut root_dir = DirClient::from(Channel::owned(root_handle));
            self.dir_read_only = read_only;
            self.dir_volume_label = String::from(if read_only { "Your files · RO" } else { "Your files · RW" });
            if tab_idx == 1 {
                let sub_rights = if read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
                match root_dir.open_dir("Documents", sub_rights) {
                    Ok(rep) => {
                        self.dir_stack.push(root_dir);
                        self.dir_stack.push(DirClient::from(Channel::owned(rep.dir)));
                        self.state.push_dir("Documents");
                        self.refresh_active_dir();
                    }
                    Err(CallError::Transport(TransportError::Revoked)) => self.on_revoked(),
                    Err(_) => {
                        self.state.set_entries(Vec::new(), true, read_only, self.dir_volume_label.clone());
                        self.state.set_notice(Some(String::from("No Documents folder found")));
                    }
                }
                return;
            }
            self.dir_stack.push(root_dir);
            self.refresh_active_dir();
            return;
        }

        let listed: Vec<(u32, bool, VolState, Format)> = match self.volumes.list() {
            Ok(rep) => rep.volumes.iter().map(|v| (v.device, v.whole, v.state, v.format)).collect(),
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(_) => {
                self.dir_read_only = true;
                self.dir_volume_label =
                    if tab_idx == 2 { String::from("No USB drive connected") } else { String::from("No mounted data volume") };
                self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
                return;
            }
        };

        let candidates: Vec<(u32, bool, VolState, Format)> =
            listed.into_iter().filter(|(_, _, st, _)| matches!(st, VolState::Mounted | VolState::Mounting)).collect();

        if candidates.is_empty() {
            self.dir_read_only = true;
            self.dir_volume_label =
                if tab_idx == 2 { String::from("No USB drive connected") } else { String::from("No mounted data volume") };
            self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
            return;
        }

        let chosen = match tab_idx {
            // USB Drive tab: ONLY match removable FAT/exFAT or a secondary mounted volume.
            // NEVER silently fall back to candidates.first() (Home Vault)!
            2 => candidates.iter().find(|(_, _, _, fmt)| matches!(fmt, Format::Fat | Format::Exfat)).or_else(|| candidates.get(1)).copied(),
            // Home Vault & Documents tabs: prefer primary writable volume.
            _ => candidates.iter().find(|(_, _, _, fmt)| !format_is_readonly(*fmt)).or_else(|| candidates.first()).copied(),
        };

        let Some((device, whole, _, fmt)) = chosen else {
            self.dir_read_only = true;
            self.dir_volume_label =
                if tab_idx == 2 { String::from("No USB drive connected") } else { String::from("No mounted data volume") };
            self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
            return;
        };

        let mut read_only = format_is_readonly(fmt);
        let req_rights = if read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
        let opened = match self.volumes.open(device, whole, req_rights) {
            Ok(rep) => Ok(rep.root),
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(CallError::Transport(TransportError::PermissionDenied)) if !read_only => {
                read_only = true;
                match self.volumes.open(device, whole, DIR_RO_RIGHTS) {
                    Ok(rep) => Ok(rep.root),
                    Err(CallError::Transport(TransportError::Revoked)) => {
                        self.on_revoked();
                        return;
                    }
                    Err(_) => Err(()),
                }
            }
            Err(_) => Err(()),
        };

        let Ok(root_handle) = opened else {
            self.dir_read_only = true;
            self.dir_volume_label = String::from("No mounted data volume");
            self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
            return;
        };

        let mut root_dir = DirClient::from(Channel::owned(root_handle));
        self.dir_read_only = read_only;
        self.dir_volume_label = String::from(format_label(fmt, read_only));

        // On the "Documents" tab, enter `Documents` / `documents` and sync `path_segments` with `dir_stack`.
        // If missing, do NOT silently duplicate Home Vault entries under the Documents tab!
        if tab_idx == 1 {
            let sub_rights = if read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
            let sub = match root_dir.open_dir("Documents", sub_rights) {
                Ok(rep) => Ok(("Documents", rep.dir)),
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.on_revoked();
                    return;
                }
                Err(_) => match root_dir.open_dir("documents", sub_rights) {
                    Ok(rep) => Ok(("documents", rep.dir)),
                    Err(CallError::Transport(TransportError::Revoked)) => {
                        self.on_revoked();
                        return;
                    }
                    Err(_) => Err(()),
                },
            };
            match sub {
                Ok((sub_name, sub_ep)) => {
                    self.dir_stack.push(root_dir);
                    self.dir_stack.push(DirClient::from(Channel::owned(sub_ep)));
                    self.state.push_dir(sub_name);
                    self.refresh_active_dir();
                }
                Err(()) => {
                    self.state.set_entries(Vec::new(), true, read_only, self.dir_volume_label.clone());
                    self.state.set_notice(Some(String::from("No Documents folder found on volume")));
                }
            }
            return;
        }

        self.dir_stack.push(root_dir);
        self.refresh_active_dir();
    }

    /// Enumerate entries in the active `silica.fs.Directory` via paginated `Directory::entries()`.
    fn refresh_active_dir(&mut self) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.mount_tab_volume(self.state.active_tab());
            return;
        };

        let mut entries = Vec::new();
        let mut cursor = 0u64;
        for _ in 0..64 {
            match active_dir.entries(cursor) {
                Ok(page) => {
                    for e in page.entries.iter() {
                        entries.push(FileEntry::new(
                            e.name,
                            e.kind == EntryKind::Directory,
                            e.size,
                            if self.dir_read_only { "Read-only" } else { "Synced" },
                        ));
                    }
                    if page.next == 0 || page.next == cursor {
                        break;
                    }
                    cursor = page.next;
                }
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.on_revoked();
                    return;
                }
                Err(CallError::Error(DirError::NoVolume)) => {
                    self.dir_stack.clear();
                    self.dir_read_only = true;
                    self.dir_volume_label = String::from("No mounted data volume");
                    self.state.set_entries(Vec::new(), false, true, self.dir_volume_label.clone());
                    return;
                }
                Err(_) => {
                    self.state.set_notice(Some(String::from("Unable to read directory")));
                    return;
                }
            }
        }

        self.state.set_entries(entries, true, self.dir_read_only, self.dir_volume_label.clone());
    }

    /// Descend into subdirectory `name` on the active volume.
    fn open_subdir(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let rights = if self.dir_read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
        let Some(active_dir) = self.dir_stack.last_mut() else {
            return;
        };
        match active_dir.open_dir(name, rights) {
            Ok(rep) => {
                self.dir_stack.push(DirClient::from(Channel::owned(rep.dir)));
                self.state.push_dir(name);
                self.refresh_active_dir();
            }
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
            }
            Err(_) => {
                self.state.set_notice(Some(format!("Could not open folder '{name}'")));
            }
        }
    }

    /// Return to the parent directory on the active volume.
    fn navigate_up(&mut self) {
        if self.dir_stack.len() > 1 {
            self.dir_stack.pop();
            self.state.pop_dir();
            self.refresh_active_dir();
        }
    }

    /// Create a new subdirectory `name` and durably sync the parent directory.
    fn create_subdir(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.set_notice(Some(String::from("No mounted data volume")));
            return;
        };
        if self.dir_read_only {
            self.state.set_notice(Some(String::from("Volume is read-only")));
            return;
        }
        match active_dir.create_dir(name) {
            Ok(_) => {
                let _ = active_dir.sync();
                self.refresh_active_dir();
            }
            Err(CallError::Transport(TransportError::Revoked)) => self.on_revoked(),
            Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                self.dir_read_only = true;
                self.state.set_notice(Some(String::from("Volume is read-only")));
            }
            Err(_) => self.state.set_notice(Some(format!("Could not create folder '{name}'"))),
        }
    }

    /// Remove a file or empty directory `name` and durably sync the parent directory.
    fn delete_entry(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.set_notice(Some(String::from("No mounted data volume")));
            return;
        };
        if self.dir_read_only {
            self.state.set_notice(Some(String::from("Volume is read-only")));
            return;
        }
        match active_dir.unlink(name) {
            Ok(_) => {
                let _ = active_dir.sync();
                self.refresh_active_dir();
            }
            Err(CallError::Transport(TransportError::Revoked)) => self.on_revoked(),
            Err(CallError::Error(DirError::NotEmpty)) => {
                self.state.set_notice(Some(format!("Cannot delete '{name}': folder is not empty")));
            }
            Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                self.dir_read_only = true;
                self.state.set_notice(Some(String::from("Volume is read-only")));
            }
            Err(_) => self.state.set_notice(Some(format!("Could not delete '{name}'"))),
        }
    }

    /// Load a text file from the active directory into the built-in lightweight document editor.
    /// Files exceeding `MAX_DOC_BYTES` or containing NUL bytes open read-only to prevent silent corruption.
    fn load_file(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.open_editor(name, "");
            return;
        };

        let mut f = match active_dir.open_file(name, FILE_RO_RIGHTS) {
            Ok(rep) => FileClient::from(Channel::owned(rep.file)),
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(_) => {
                self.state.set_notice(Some(format!("Could not open '{name}'")));
                return;
            }
        };

        let (file_size, mut truncated) = match f.stat() {
            Ok(rep) => {
                let sz = rep.stat.size;
                (usize::try_from(sz).unwrap_or(MAX_DOC_BYTES).min(MAX_DOC_BYTES), sz > MAX_DOC_BYTES as u64)
            }
            Err(CallError::Transport(TransportError::Revoked)) => {
                self.on_revoked();
                return;
            }
            Err(_) => (MAX_DOC_BYTES, false),
        };

        let mut bytes = Vec::with_capacity(file_size.min(4096));
        while bytes.len() < file_size {
            let want = FILE_CHUNK_BYTES.min(file_size - bytes.len()) as u32;
            match f.read(bytes.len() as u64, want) {
                Ok(rep) => {
                    if rep.data.is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(rep.data);
                }
                Err(CallError::Transport(TransportError::Revoked)) => {
                    self.on_revoked();
                    return;
                }
                Err(_) => {
                    self.state.set_notice(Some(format!("Read error on '{name}'")));
                    return;
                }
            }
        }

        // If `stat()` was unavailable and we filled MAX_DOC_BYTES, probe 1 extra byte to catch truncation.
        if !truncated
            && bytes.len() == MAX_DOC_BYTES
            && let Ok(probe) = f.read(MAX_DOC_BYTES as u64, 1)
            && !probe.data.is_empty()
        {
            truncated = true;
        }

        let has_nul = bytes.contains(&0);
        if has_nul {
            let text: String = String::from_utf8_lossy(&bytes).chars().map(|c| if c == '\0' { '\u{FFFD}' } else { c }).collect();
            self.state.open_editor_read_only(name, text, "Read-only: binary file (contains NUL bytes)");
        } else if truncated {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            self.state.open_editor_read_only(
                name,
                text,
                format!("Read-only: file exceeds {} KiB editor limit (truncated preview)", MAX_DOC_BYTES / 1024),
            );
        } else if self.dir_read_only {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            self.state.open_editor_read_only(name, text, "Read-only: mounted volume is read-only");
        } else {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            self.state.open_editor(name, text);
        }
    }

    /// Write `content` atomically to `name` in the active mounted `Directory`, explicitly calling
    /// **`File::sync()`** AND **`Directory::sync()`** so every byte survives forced power-off.
    fn save_document(&mut self, name: &str, content: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.set_notice(Some(String::from("No mounted data volume — draft kept in memory")));
            return;
        };
        if self.dir_read_only {
            self.state.set_notice(Some(String::from("Volume is read-only")));
            return;
        }

        let data = content.as_bytes();

        // Preferred crash-safe CoW path: write temp file -> File::sync() -> Directory::rename() -> Directory::sync().
        let atomic_res = save_via_atomic_rename(active_dir, name, data);
        let final_res = match atomic_res {
            SaveOutcome::Synced => SaveOutcome::Synced,
            SaveOutcome::Revoked => SaveOutcome::Revoked,
            SaveOutcome::ReadOnly => SaveOutcome::ReadOnly,
            SaveOutcome::RetryDirect => save_direct_and_sync(active_dir, name, data),
            SaveOutcome::Failed(msg) => SaveOutcome::Failed(msg),
        };

        match final_res {
            SaveOutcome::Synced => {
                self.state.mark_saved();
                self.refresh_active_dir();
            }
            SaveOutcome::Revoked => {
                self.on_revoked();
            }
            SaveOutcome::ReadOnly => {
                self.dir_read_only = true;
                self.state.set_notice(Some(String::from("Volume is read-only")));
            }
            SaveOutcome::RetryDirect | SaveOutcome::Failed(_) => {
                self.state.set_notice(Some(String::from("Save failed (storage I/O error)")));
            }
        }
    }

    /// Execute one command produced by `FilesState` input or A11y dispatch.
    fn execute_command(&mut self, cmd: FilesCommand) {
        match cmd {
            FilesCommand::None => {}
            FilesCommand::SwitchTab(idx) => {
                self.mount_tab_volume(idx);
            }
            FilesCommand::OpenDir(name) => {
                self.open_subdir(&name);
            }
            FilesCommand::NavigateUp => {
                self.navigate_up();
            }
            FilesCommand::LoadFile(name) => {
                self.load_file(&name);
            }
            FilesCommand::SaveDocument { name, content } => {
                self.save_document(&name, &content);
            }
            FilesCommand::CreateDir(name) => {
                self.create_subdir(&name);
            }
            FilesCommand::DeleteEntry(name) => {
                self.delete_entry(&name);
            }
            FilesCommand::ClipboardSet(text) => {
                // Over the clipboard limit nothing is copied (never a cut copy).
                self.surface.clipboard_set(&text);
            }
            FilesCommand::ClipboardGet => {
                if let Some(text) = self.surface.clipboard_get() {
                    let _ = self.state.paste_text(&text);
                }
            }
            FilesCommand::Refresh => {
                if self.dir_stack.is_empty() {
                    self.mount_tab_volume(self.state.active_tab());
                } else {
                    self.refresh_active_dir();
                }
            }
            FilesCommand::WindowMinimize => {
                self.surface.activate(HeaderControl::Minimize);
            }
            FilesCommand::WindowTile => {
                if let Some(next) = self.surface.activate(HeaderControl::Split) {
                    self.state.set_maximized_or_tiled(is_maximized_or_tiled(next));
                }
            }
            FilesCommand::WindowExpand => {
                if let Some(next) = self.surface.activate(HeaderControl::Expand) {
                    self.state.set_maximized_or_tiled(is_maximized_or_tiled(next));
                }
            }
            FilesCommand::WindowClose => {
                self.surface.activate(HeaderControl::Close);
                self.shutdown();
            }
        }
    }

    /// Drain all queued input/configure events from the 4 KiB shared event ring.
    fn handle_surface_events(&mut self) {
        let mut events = Vec::new();
        self.surface.poll_events(&mut events);
        // Every configure (size, focus, theme, tile, scale) is drawn and presented.
        let mut needs_redraw = self.surface.behind();

        let now_ns = silica_rt::clock().now();
        for ev in events {
            match ev {
                UiEvent::Configure { .. } => {
                    // The surface already re-lent its buffers for the configured size.
                    self.state.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
                    // Losing focus closes menus and clears hover.
                    let _ = self.state.handle_event_at(ev, now_ns);
                    needs_redraw = true;
                }
                UiEvent::Close => {
                    self.execute_command(FilesCommand::WindowClose);
                }
                other => {
                    let (dirty, cmd) = self.state.handle_event_at(other, now_ns);
                    needs_redraw |= dirty;
                    if cmd != FilesCommand::None {
                        self.execute_command(cmd);
                        needs_redraw = true;
                    }
                }
            }
        }

        self.sync_cursor();

        if needs_redraw {
            self.render_and_present();
        }
    }

    /// Clean shutdown on `silica_rt::END` or window close.
    fn shutdown(&mut self) -> ! {
        self.dir_stack.clear();
        silica_rt::exit(0)
    }
}

impl A11yServer for FilesApp {
    fn tree(&self) -> &A11yTree {
        &self.a11y
    }

    fn perform(&mut self, node: u32, action: A11yAction) -> Result<(), A11yError> {
        let (dirty, cmd) = self.state.perform_a11y_action(&mut self.a11y, node, action)?;
        if cmd != FilesCommand::None {
            self.execute_command(cmd);
            self.render_and_present();
        } else if dirty {
            self.render_and_present();
        }
        Ok(())
    }
}

enum SaveOutcome {
    Synced,
    Revoked,
    ReadOnly,
    RetryDirect,
    Failed(&'static str),
}

fn write_all_and_sync(f: &mut FileClient, data: &[u8]) -> SaveOutcome {
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + FILE_CHUNK_BYTES).min(data.len());
        match f.write(off as u64, &data[off..end]) {
            Ok(rep) => {
                let wrote = rep.written as usize;
                if wrote == 0 {
                    return SaveOutcome::Failed("file write made no progress");
                }
                off = off.saturating_add(wrote);
            }
            Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
            Err(CallError::Error(FileError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                return SaveOutcome::ReadOnly;
            }
            Err(_) => return SaveOutcome::Failed("file write failed"),
        }
    }
    match f.sync() {
        Ok(_) => SaveOutcome::Synced,
        Err(CallError::Transport(TransportError::Revoked)) => SaveOutcome::Revoked,
        Err(CallError::Error(FileError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => SaveOutcome::ReadOnly,
        Err(_) => SaveOutcome::Failed("file sync failed"),
    }
}

fn save_via_atomic_rename(dir: &mut DirClient, name: &str, data: &[u8]) -> SaveOutcome {
    let tmp_name = format!(".{name}.tmp");
    if tmp_name.len() > 255 {
        return SaveOutcome::RetryDirect;
    }
    match dir.unlink(&tmp_name) {
        Ok(_) | Err(CallError::Error(DirError::NotFound)) => {}
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) => return SaveOutcome::ReadOnly,
        Err(_) => return SaveOutcome::RetryDirect,
    }
    let mut tmp_file = match dir.create_file(&tmp_name) {
        Ok(rep) => FileClient::from(Channel::owned(rep.file)),
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) => return SaveOutcome::ReadOnly,
        Err(_) => return SaveOutcome::RetryDirect,
    };
    match write_all_and_sync(&mut tmp_file, data) {
        SaveOutcome::Synced => {}
        other => {
            let _ = dir.unlink(&tmp_name);
            return other;
        }
    }
    drop(tmp_file);
    match dir.rename(&tmp_name, name) {
        Ok(_) => {}
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) => return SaveOutcome::ReadOnly,
        Err(_) => {
            let _ = dir.unlink(&tmp_name);
            return SaveOutcome::RetryDirect;
        }
    }
    match dir.sync() {
        Ok(_) => SaveOutcome::Synced,
        Err(CallError::Transport(TransportError::Revoked)) => SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => SaveOutcome::ReadOnly,
        Err(_) => SaveOutcome::Failed("directory sync failed"),
    }
}

fn save_direct_and_sync(dir: &mut DirClient, name: &str, data: &[u8]) -> SaveOutcome {
    let mut f = match dir.open_file(name, FILE_RW_RIGHTS) {
        Ok(rep) => FileClient::from(Channel::owned(rep.file)),
        Err(CallError::Error(DirError::NotFound)) => match dir.create_file(name) {
            Ok(rep) => FileClient::from(Channel::owned(rep.file)),
            Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
            Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
                return SaveOutcome::ReadOnly;
            }
            Err(_) => return SaveOutcome::Failed("create_file failed"),
        },
        Err(CallError::Transport(TransportError::Revoked)) => return SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => {
            return SaveOutcome::ReadOnly;
        }
        Err(_) => return SaveOutcome::Failed("open_file failed"),
    };

    if let Err(e) = f.truncate(0) {
        return match e {
            CallError::Transport(TransportError::Revoked) => SaveOutcome::Revoked,
            CallError::Error(FileError::ReadOnly) | CallError::Transport(TransportError::PermissionDenied) => SaveOutcome::ReadOnly,
            _ => SaveOutcome::Failed("truncate failed"),
        };
    }

    match write_all_and_sync(&mut f, data) {
        SaveOutcome::Synced => {}
        other => return other,
    }
    drop(f);

    match dir.sync() {
        Ok(_) => SaveOutcome::Synced,
        Err(CallError::Transport(TransportError::Revoked)) => SaveOutcome::Revoked,
        Err(CallError::Error(DirError::ReadOnly)) | Err(CallError::Transport(TransportError::PermissionDenied)) => SaveOutcome::ReadOnly,
        Err(_) => SaveOutcome::Failed("directory sync failed"),
    }
}

fn main(info: &'static ProcessInfo) -> i64 {
    let Ok(a11y_ep) = OwnedObject::new(ObjectType::Endpoint, 0) else {
        println!("ERROR: files: failed to allocate A11y endpoint");
        return 1;
    };

    let initial_dark = info.args[0] != 0;
    let mut app = FilesApp::new(a11y_ep, initial_dark);
    app.mount_tab_volume(0);
    app.connect_surface();

    let mut listener = Listener::new(app.a11y_ep.cap());
    loop {
        match listener.recv_listening(slots::EVENTS, Wait::Forever) {
            Ok(msg) => {
                if let Some(bits) = msg.signals() {
                    if bits & silica_rt::END != 0 {
                        app.shutdown();
                    }
                    if bits & SIG_COMPOSITOR_RESTART != 0 {
                        app.connect_surface();
                    }
                    if bits & SIG_SURFACE_EVENTS != 0 {
                        app.handle_surface_events();
                    }
                    continue;
                }
                listener.answer(&msg, |req, caps, reply, reply_caps| answer_a11y(req, caps, reply, reply_caps, &mut app));
            }
            Err(_) => {
                println!("ERROR: files: A11y listener endpoint closed");
                return 1;
            }
        }
    }
}
