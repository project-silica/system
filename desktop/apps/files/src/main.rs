//! Files runtime. The browser retains directory authority and sends one file per activation.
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
use silica_protocols::fs::file;
use silica_protocols::fs::volumes::{self, Format, State as VolState};
use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::{self, Cap, ObjectType, Wait};
use silica_rt::{ProcessInfo, println, slots};
use silica_sdk::surface::{SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, SurfaceSpec};
use silica_sdk::{HeaderControl, SLOT_COMPOSITOR, SLOT_HOME, SLOT_VOLUMES, Surface};
use silica_ui::a11y::A11yTree;
use silica_ui::font::GlyphAtlas;
use silica_ui::tokens::{AccentColor, ThemeKind};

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
    transfer: Option<Transfer>,
    drives: Vec<(String, u32, bool, Format)>,
    drive: Option<(u32, bool)>,
    volumes: VolumesClient,
    surface: Surface,
    dir_stack: Vec<DirClient>,
    dir_read_only: bool,
    dir_volume_label: String,
    state: FilesState,
    atlas: GlyphAtlas,
    a11y: A11yTree,
}

impl FilesApp {
    fn new(initial_dark: bool) -> Self {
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
            transfer: None,
            drives: Vec::new(),
            drive: None,
            volumes: VolumesClient::from(Channel::new(VOLUMES)),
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
    /// `68 px` optical glass header region, and paint.
    fn connect_surface(&mut self) {
        if !self.surface.connect() {
            return;
        }
        self.state.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
        self.state.set_accent(AccentColor::from_u8(self.surface.accent()));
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
        self.state.set_accent(AccentColor::from_u8(self.surface.accent()));
        let focused = self.surface.focused();
        let Some(mut canvas) = self.surface.canvas() else { return };
        self.state.render(&mut canvas, &mut self.atlas, theme, focused, &mut self.a11y);
        let _ = self.surface.push_a11y_tree(&self.a11y);
        self.surface.set_window_header(&self.state.hits().header);
        self.surface.present(&[]);
    }

    /// Open the backing directory for `tab_idx`:
    /// - Home and favorites are strictly scoped to HOME_DIR.
    /// - `5` (External drives): strictly through `VOLUMES` (removable/foreign volumes).
    fn mount_tab_volume(&mut self, tab_idx: usize) {
        self.dir_stack.clear();
        self.state.clear_path();
        self.drives.clear();
        self.drive = None;
        if self.state.is_revoked() {
            return;
        }

        if tab_idx < 5 {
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
            if tab_idx != 0 {
                let location = files::SCOPE_TABS[tab_idx];
                let sub_rights = if read_only { DIR_RO_RIGHTS } else { DIR_RW_RIGHTS };
                match root_dir.open_dir(location, sub_rights) {
                    Ok(rep) => {
                        self.dir_stack.push(DirClient::from(Channel::owned(rep.dir)));

                        self.refresh_active_dir();
                    }
                    Err(CallError::Transport(TransportError::Revoked)) => self.on_revoked(),
                    Err(_) => {
                        self.state.set_entries(Vec::new(), true, read_only, self.dir_volume_label.clone());
                        self.state.set_notice(Some(format!("No {location} folder found")));
                    }
                }
                return;
            }
            self.dir_stack.push(root_dir);
            self.refresh_active_dir();
            return;
        }

        // Volumes lists foreign filesystems. Keep the UI at the picker until
        // the user chooses a specific disk or partition.
        self.dir_read_only = true;
        self.dir_volume_label = "External drives".into();
        let mut rows = Vec::new();
        match self.volumes.list() {
            Ok(rep) => {
                for v in rep.volumes.iter().filter(|v| matches!(v.state, VolState::Mounted | VolState::Mounting)) {
                    let kind = if v.whole { "Disk" } else { "Partition" };
                    let name = format!("{kind} {}", v.device);
                    let label =
                        if v.state == VolState::Mounting { "Connecting…" } else { format_label(v.format, format_is_readonly(v.format)) };
                    rows.push(FileEntry::new(&name, true, 0, label));
                    self.drives.push((name, v.device, v.whole, v.format));
                }
            }
            Err(_) => {
                self.state.set_notice(Some("Unable to list external drives".into()));
            }
        }
        self.state.set_entries(rows, !self.drives.is_empty(), true, self.dir_volume_label.clone());
    }

    fn open_drive(&mut self, name: &str) {
        let Some(&(_, device, whole, fmt)) = self.drives.iter().find(|(n, ..)| n == name) else { return };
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
            self.state.set_notice(Some(format!("Could not open {name}")));
            return;
        };
        self.drive = Some((device, whole));
        self.state.push_dir(name);
        let root_dir = DirClient::from(Channel::owned(root_handle));
        self.dir_read_only = read_only;
        self.dir_volume_label = String::from(format_label(fmt, read_only));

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
                        entries.push(FileEntry::new(e.name, e.kind == EntryKind::Directory, e.size, ""));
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
        if self.state.active_tab() == 5 && self.drive.is_none() && !self.state.is_revoked() {
            return self.open_drive(name);
        }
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
    fn ancestor(&mut self, depth: usize) {
        let current = self.state.path_segments().len();
        if depth >= current {
            return;
        }
        for _ in depth..current {
            self.state.pop_dir();
        }
        if self.state.active_tab() == 5 && depth == 0 {
            self.mount_tab_volume(5);
            return;
        }
        self.dir_stack.truncate(depth + usize::from(self.state.active_tab() != 5));
        self.refresh_active_dir();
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

    fn session() -> silica_protocols::session::manager::Client<Channel, Handle> {
        silica_protocols::session::manager::Client::from(Channel::new(Cap(slots::FIRST_GRANT + silica_sdk::SLOT_SESSION)))
    }

    fn open(&mut self, name: &str, text: bool) {
        let Some(dir) = self.dir_stack.last_mut() else { return };
        let mime = if text {
            "text/plain"
        } else {
            match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
                "png" => "image/png",
                "htm" | "html" => "text/html",
                "md" => "text/markdown",
                "jpg" | "jpeg" => "image/jpeg",
                "pdf" => "application/pdf",
                "txt" | "rs" | "toml" | "log" | "csv" | "css" | "json" | "xml" | "sh" => "text/plain",
                _ => "application/octet-stream",
            }
        };
        // Edits are saved through Picker. Opening delegates read access only.
        let rights = FILE_RO_RIGHTS;
        if let Ok(rep) = dir.open_file(name, rights)
            && Self::session().open(rep.file, name, mime).is_ok()
        {
            return;
        }
        self.load_file(name)
    }

    fn transfer(&mut self, cmd: FilesCommand) -> Result<(), &'static str> {
        const DENIED: &str = "This location is unavailable or read-only";
        let dest = self.dir_stack.last_mut().ok_or(DENIED)?;
        match cmd {
            FilesCommand::Transfer(name, cut) => {
                let source = dest.restrict(if cut { DIR_RW_RIGHTS } else { DIR_RO_RIGHTS }).map_err(|_| DENIED)?;
                self.state.set_notice(Some(format!("Paste elsewhere to {} {name}", if cut { "move" } else { "copy" })));
                let folder = self.state.entries().iter().any(|e| e.name == name && e.is_dir);
                self.transfer =
                    Some(Transfer { source: DirClient::from(Channel::owned(source.dir)), name, cut, folder, drive: self.drive });
                return Ok(());
            }
            FilesCommand::Paste => {
                let Transfer { source: src, name, cut, folder, drive } = self.transfer.as_mut().ok_or("Copy or cut a file first")?;
                if *cut {
                    move_entry(src, dest, name)?;
                    self.transfer = None;
                } else if *folder {
                    copy_folder(src, dest, name, *drive == self.drive)?;
                } else {
                    copy_file(src, dest, name)?;
                }
            }
            FilesCommand::Rename(old, new) => {
                vacant(dest, &new)?;
                dest.rename(&old, &new).map_err(|_| "Could not rename item")?;
                dest.sync().map_err(|_| "Renamed, but saving the change failed")?;
            }
            FilesCommand::DeleteEntry(name) => {
                let mut home = DirClient::from(Channel::new(HOME_DIR));
                if self.state.active_tab() == 4
                    || self.state.active_tab() == 0 && self.state.path_segments().first().is_some_and(|p| p == "Trash")
                {
                    move_entry(dest, &mut home, &name)?;
                } else {
                    if self.state.active_tab() == 0 && self.state.path_segments().is_empty() && name == "Trash" {
                        return Err("The Trash folder cannot be moved into itself");
                    }
                    let trash = home.open_dir("Trash", DIR_RW_RIGHTS).map_err(|_| "Trash is unavailable")?;
                    move_entry(dest, &mut DirClient::from(Channel::owned(trash.dir)), &name)?;
                }
            }
            _ => return Ok(()),
        }
        self.state.set_notice(None);
        self.refresh_active_dir();
        Ok(())
    }

    /// Read a bounded preview without giving the viewer write access.
    fn load_file(&mut self, name: &str) {
        if self.state.is_revoked() {
            return;
        }
        let Some(active_dir) = self.dir_stack.last_mut() else {
            self.state.set_notice(Some("No folder selected".into()));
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

        let picture = name.to_ascii_lowercase().ends_with(".png");
        let max = if picture { 1024 * 1024 } else { MAX_DOC_BYTES };
        let (file_size, mut truncated) = match f.stat() {
            Ok(rep) => {
                let sz = rep.stat.size;
                (usize::try_from(sz).unwrap_or(max).min(max), sz > max as u64)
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

        if picture {
            if !truncated && let Ok(img) = silica_png::decode(&bytes, 1024 * 1024) {
                self.state.preview_png(name, img);
            } else {
                self.state.set_notice(Some("PNG unavailable or too large to preview".into()));
            }
            return;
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
            self.state.open_editor_read_only(name, text, "Quick Preview");
        }
    }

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
                self.ancestor(self.state.path_segments().len().saturating_sub(1));
            }
            FilesCommand::Ancestor(depth) => self.ancestor(depth),
            FilesCommand::LoadFile(name) => self.open(&name, false),
            FilesCommand::OpenText(name) => self.open(&name, true),
            FilesCommand::Preview(name) => self.load_file(&name),
            FilesCommand::NewText => {
                if Self::session().launch_with_args("text", silica_idl_rt::Array::new(&["new"])).is_err() {
                    self.state.set_notice(Some("Text could not open".into()));
                }
            }
            FilesCommand::SaveDocument { .. } | FilesCommand::SaveAs | FilesCommand::ResetDocument | FilesCommand::Pick => {}
            FilesCommand::CreateDir(name) => {
                self.create_subdir(&name);
            }
            FilesCommand::Rename(..) | FilesCommand::Transfer(..) | FilesCommand::Paste | FilesCommand::DeleteEntry(_) => {
                if let Err(msg) = self.transfer(cmd) {
                    self.state.set_notice(Some(msg.into()));
                }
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
        let mut needs_redraw = self.surface.behind() | self.state.set_accent(AccentColor::from_u8(self.surface.accent()));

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
                UiEvent::A11yPerform { node_id, action } => {
                    let act = A11yAction::from_raw(action);
                    if let Ok((dirty, cmd)) = self.state.perform_a11y_action(&mut self.a11y, node_id, act) {
                        needs_redraw |= dirty;
                        if cmd != FilesCommand::None {
                            self.execute_command(cmd);
                            needs_redraw = true;
                        }
                    }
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

fn vacant(dir: &mut DirClient, name: &str) -> Result<(), &'static str> {
    if matches!(dir.open_file(name, FILE_RO_RIGHTS), Err(CallError::Error(DirError::NotFound)))
        && matches!(dir.open_dir(name, DIR_RO_RIGHTS), Err(CallError::Error(DirError::NotFound)))
    {
        Ok(())
    } else {
        Err("Choose a different name. The destination already exists or is unavailable.")
    }
}
fn move_entry(src: &mut DirClient, dest: &mut DirClient, name: &str) -> Result<(), &'static str> {
    vacant(dest, name)?;
    let target = dest.restrict(DIR_RW_RIGHTS).map_err(|_| "Destination is read-only")?;
    src.move_new(name, target.dir, name).map_err(|_| "Cannot move here. Use Copy across drives.")?;
    dest.sync().map_err(|_| "Moved, but saving the change failed")?;
    Ok(())
}

fn copy_file(src: &mut DirClient, dest: &mut DirClient, name: &str) -> Result<(), &'static str> {
    let mut input = FileClient::from(Channel::owned(src.open_file(name, FILE_RO_RIGHTS).map_err(|_| "Source unavailable")?.file));
    let len = input.stat().map_err(|_| "Cannot read source")?.stat.size;
    let file = dest.create_file(name).map_err(|_| "Cannot create copy. Check the name and permissions.")?;
    let mut output = FileClient::from(Channel::owned(file.file));
    let mut offset = 0;
    const FAIL: &str = "Incomplete copy. The source is unchanged.";
    while offset < len {
        let block = input.read(offset, (len - offset).min(FILE_CHUNK_BYTES as u64) as u32).map_err(|_| FAIL)?;
        if block.data.is_empty() {
            return Err(FAIL);
        }
        let written = output.write(offset, block.data).map_err(|_| FAIL)?.written;
        if written == 0 {
            return Err(FAIL);
        }
        offset += u64::from(written);
    }
    output.sync().map_err(|_| FAIL)?;
    dest.sync().map_err(|_| FAIL)?;
    Ok(())
}

fn main(info: &'static ProcessInfo) -> i64 {
    let initial_dark = info.args[0] != 0;
    let mut app = FilesApp::new(initial_dark);
    app.mount_tab_volume(0);
    app.connect_surface();

    loop {
        match sys::recv(slots::EVENTS, Wait::Forever) {
            Ok(msg) => {
                let bits = msg.badge;
                if bits & silica_rt::END != 0 {
                    app.shutdown();
                }
                if bits & SIG_COMPOSITOR_RESTART != 0 {
                    app.connect_surface();
                }
                if bits & SIG_SURFACE_EVENTS != 0 {
                    app.handle_surface_events();
                }
            }
            Err(_) => {
                println!("ERROR: files: events notification closed");
                return 1;
            }
        }
    }
}

struct Transfer {
    source: DirClient,
    name: String,
    cut: bool,
    folder: bool,
    drive: Option<(u32, bool)>,
}

// Walk a page at a time without recursive calls. Keep only the directories
// on the current path and never traverse into the destination we just made.
struct CopyLevel {
    src: DirClient,
    dest: DirClient,
    cursor: Option<u64>,
    pending: Vec<(String, bool)>,
}
fn copy_level(src: &mut DirClient, dest: &mut DirClient, name: &str, excluded: Option<u64>) -> Result<CopyLevel, &'static str> {
    let mut from = DirClient::from(Channel::owned(src.open_dir(name, DIR_RO_RIGHTS).map_err(|_| "Cannot read source folder")?.dir));
    if let Some(id) = excluded
        && from.stat().map_err(|_| "Cannot inspect source folder")?.stat.id == id
    {
        return Err("Choose a destination outside the folder you’re copying");
    }
    let to =
        DirClient::from(Channel::owned(dest.create_dir(name).map_err(|_| "Cannot create folder. Check the name and permissions.")?.dir));
    Ok(CopyLevel { src: from, dest: to, cursor: Some(0), pending: Vec::new() })
}
fn copy_folder(src: &mut DirClient, dest: &mut DirClient, name: &str, same_volume: bool) -> Result<(), &'static str> {
    const FAIL: &str = "Incomplete folder copy. The source is unchanged.";
    let excluded = if same_volume { Some(dest.stat().map_err(|_| "Cannot inspect destination")?.stat.id) } else { None };
    let mut stack = alloc::vec![copy_level(src, dest, name, excluded)?];
    while let Some(level) = stack.last_mut() {
        if let Some((child, folder)) = level.pending.pop() {
            if folder {
                let next = copy_level(&mut level.src, &mut level.dest, &child, excluded)?;
                stack.push(next);
            } else {
                copy_file(&mut level.src, &mut level.dest, &child)?;
            }
        } else if let Some(cursor) = level.cursor.take() {
            let page = level.src.entries(cursor).map_err(|_| FAIL)?;
            if page.next != 0 {
                if page.next == cursor || page.entries.is_empty() {
                    return Err(FAIL);
                }
                level.cursor = Some(page.next);
            }
            for entry in page.entries.iter() {
                let folder = match entry.kind {
                    EntryKind::Directory => true,
                    EntryKind::File => false,
                    _ => return Err(FAIL),
                };
                level.pending.push((String::from(entry.name), folder));
            }
        } else {
            level.dest.sync().map_err(|_| FAIL)?;
            stack.pop();
        }
    }
    dest.sync().map_err(|_| FAIL)?;
    Ok(())
}
