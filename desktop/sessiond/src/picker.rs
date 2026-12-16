//! Asynchronous, non-blocking trusted powerbox picker (`silica.session.Picker`)
//! rendered on a `SurfaceRole::Overlay` owned by `sessiond` (Six Moves #2 + #4:
//! parked calls, scoped authority, zero blocking loops inside `sessiond`).
//!
//! Supports:
//! - Single & unlimited multi-file Open (`open_file`, `open_files`, `open_files_session`)
//! - Directory selection (`open_directory` / `<input webkitdirectory>`)
//! - Save File with validated MIME extension handling (`save_file`)
//! - User-consented screen & window sharing (`request_screencast` / `getDisplayMedia`)

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use sessiond::{apply_save_mime_ext, matches_mime_filter, valid_picker_filename};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::session::picker::Error as PickerError;
use silica_protocols::ui::compositor::{self, SurfaceRole};
use silica_protocols::ui::events::{CONFIGURE_DARK, UiEvent};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::sys::Cap;
use silica_sdk::Surface;
use silica_sdk::surface::SurfaceSpec;
use silica_ui::font::GlyphAtlas;
use silica_ui::icons::SvgIcon;
use silica_ui::kit::{
    Align, ButtonVariant, Edges, Justify, KitRuntime, Length, Node, TableColumn, TableRow, TextColor, TextOverflow, button, column,
    divider, empty_state, glass, label, label_styled, row, spacer, table, text_field,
};
use silica_ui::tokens::{AccentColor, Theme, ThemeKind, TypeRamp};

/// Notification bit on `slots::EVENTS` for Picker surface events (non-colliding with `SIG_LOW_MEM = 1 << 21`).
pub const SIG_PICKER_EVENTS: u64 = 1 << 22;

const FILE_RO_RIGHTS: u32 = 1 << 0;
const FILE_RW_RIGHTS: u32 = (1 << 0) | (1 << 1);
const DIR_RO_RIGHTS: u32 = 1 << 0;
const DIR_RW_RIGHTS: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);

/// Safety ceiling on directory pagination pages (removes the cramped 16-page truncation).
const MAX_DIR_PAGES: usize = 4096;
/// Safety ceiling on displayed directory entries.
const MAX_DIR_ENTRIES: usize = 65_536;
/// Safety ceiling on unlimited multi-file selection session count.
const MAX_MULTI_SELECT: usize = 1024;

/// Selectable desktop output or application window for `PickerMode::Screencast`.
#[derive(Clone, Debug)]
pub struct ScreencastTarget {
    pub is_output: bool,
    pub target_id: u32,
    pub label: String,
    pub detail: String,
}

/// Picker dialog mode.
#[derive(Clone, Debug)]
pub enum PickerMode {
    OpenSingle { mime_types: Vec<String> },
    OpenMulti { mime_types: Vec<String>, max_files: Option<usize> },
    OpenDirectory,
    Save { suggested_name: String, mime_type: String },
    Screencast { requester_app: String, targets: Vec<ScreencastTarget> },
}

/// Terminal or in-progress result of [`ActivePicker::poll`].
pub enum PickerOutcome {
    /// Dialog remains open; wait for the next `SIG_PICKER_EVENTS` signal.
    Pending,
    /// User confirmed file(s) (`open_file`, `open_files`, `open_files_session`, `save_file`).
    Files(Vec<(Handle, String)>),
    /// User confirmed a directory (`open_directory`).
    Directory(Handle, String),
    /// User consented to sharing a screen output or window (`request_screencast`).
    Screencast { is_output: bool, target_id: u32, label: String },
    /// User cancelled or dismissed the overlay.
    Cancelled,
    /// Underlying home directory or compositor became unavailable.
    Unavailable,
}

#[derive(Clone, Debug)]
struct EntryRow {
    name: String,
    is_dir: bool,
    size: u64,
}

#[derive(Clone, Debug)]
enum PickerMsg {
    Cancel,
    Confirm,
    SelectCurrentFolder,
    Up,
    SelectRow(usize),
    NameChanged(String),
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

fn open_subdir(home_cap: Cap, path_segments: &[String], write: bool, call_limit: u64) -> Option<Handle> {
    let rights = if write { DIR_RW_RIGHTS } else { DIR_RO_RIGHTS };
    let mut cur = dir::Client::<Channel, Handle>::from(Channel::within(home_cap, call_limit));
    if path_segments.is_empty() {
        return cur.restrict(rights).ok().map(|r| r.dir);
    }
    let mut handle = cur.open_dir(&path_segments[0], rights).ok()?.dir;
    for seg in &path_segments[1..] {
        let mut next = dir::Client::<Channel, Handle>::from(Channel::owned_within(handle, call_limit));
        handle = next.open_dir(seg, rights).ok()?.dir;
    }
    Some(handle)
}

fn list_entries(dir_handle: Handle, filters: &[String], dirs_only: bool, call_limit: u64) -> Vec<EntryRow> {
    let mut client = dir::Client::<Channel, Handle>::from(Channel::owned_within(dir_handle, call_limit));
    let mut rows = Vec::new();
    let mut cursor = 0u64;
    for _ in 0..MAX_DIR_PAGES {
        let Ok(rep) = client.entries(cursor) else { break };
        for e in rep.entries.iter() {
            if rows.len() >= MAX_DIR_ENTRIES {
                break;
            }
            if e.name.starts_with('.') {
                continue;
            }
            let is_dir = e.kind == EntryKind::Directory;
            if dirs_only && !is_dir {
                continue;
            }
            if !is_dir && !matches_mime_filter(e.name, filters) {
                continue;
            }
            rows.push(EntryRow { name: String::from(e.name), is_dir, size: e.size });
        }
        if rep.next == 0 || rep.next <= cursor || rows.len() >= MAX_DIR_ENTRIES {
            break;
        }
        cursor = rep.next;
    }
    rows.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    rows
}

fn picker_channel(handle: Handle) -> Channel {
    Channel::owned_within(handle, 1_500_000_000)
}

/// Non-blocking active Picker overlay state owned by `SessionService`.
///
/// Driven strictly by `SIG_PICKER_EVENTS` from `sessiond`'s main `Listener` loop
/// so `sessiond` never blocks or drops signals while a picker dialog is open.
pub struct ActivePicker {
    surface: Surface,
    home_handle: Option<Handle>,
    mode: PickerMode,
    call_limit: u64,
    dark: bool,
    accent: AccentColor,
    atlas: GlyphAtlas,
    runtime: KitRuntime,
    path: Vec<String>,
    entries: Vec<EntryRow>,
    selected: Vec<usize>,
    filename_input: String,
    status_msg: String,
    pending_events: Vec<UiEvent>,
    tick_ns: u64,
    dirty: bool,
}

impl Drop for ActivePicker {
    fn drop(&mut self) {
        let _ = self.surface.activate(silica_sdk::HeaderControl::Close);
    }
}

impl ActivePicker {
    /// Open the trusted overlay surface, populate its initial listing, and paint its first frame
    /// without blocking the caller's event loop.
    pub fn open(
        compositor_cap: Cap,
        home_handle: Option<Handle>,
        mode: PickerMode,
        dark_theme: bool,
        accent_idx: u8,
        call_limit: u64,
    ) -> Result<Self, PickerError> {
        let title = Self::mode_title(&mode);
        let spec =
            SurfaceSpec { title: String::from(title), role: SurfaceRole::Overlay, min_width: 480, min_height: 360, glass_height: 52 };
        let mut surface = Surface::with_channel_factory(
            compositor::Client::from(Channel::within(compositor_cap, call_limit)),
            picker_channel,
            spec,
            560,
            420,
        );
        surface.set_event_signal(SIG_PICKER_EVENTS);
        if !surface.connect() {
            return Err(PickerError::Unavailable);
        }

        let is_save = matches!(mode, PickerMode::Save { .. });
        let filename_input = match &mode {
            PickerMode::Save { suggested_name, .. } => suggested_name.clone(),
            _ => String::new(),
        };
        let filters = Self::mode_filters(&mode);
        let dirs_only = matches!(mode, PickerMode::OpenDirectory);
        let entries = match (&mode, &home_handle) {
            (PickerMode::Screencast { targets, .. }, _) => {
                targets.iter().map(|t| EntryRow { name: t.label.clone(), is_dir: t.is_output, size: 0 }).collect()
            }
            (_, Some(h)) => {
                open_subdir(h.cap(), &[], false, call_limit).map(|dh| list_entries(dh, filters, dirs_only, call_limit)).unwrap_or_default()
            }
            _ => Vec::new(),
        };

        let mut runtime = KitRuntime::new();
        let table_id = "picker_table".into();
        let name_id = "picker_name".into();
        runtime.set_focused(Some(if is_save { name_id } else { table_id }));

        let mut selected = Vec::new();
        if matches!(mode, PickerMode::Screencast { .. }) && !entries.is_empty() {
            selected.push(0);
        }

        let mut picker = Self {
            surface,
            home_handle,
            mode,
            call_limit,
            dark: dark_theme,
            accent: AccentColor::from_u8(accent_idx),
            atlas: GlyphAtlas::new(),
            runtime,
            path: Vec::new(),
            entries,
            selected,
            filename_input,
            status_msg: String::new(),
            pending_events: Vec::new(),
            tick_ns: 0,
            dirty: true,
        };
        picker.render_if_dirty();
        Ok(picker)
    }

    fn mode_title(mode: &PickerMode) -> &'static str {
        match mode {
            PickerMode::OpenSingle { .. } => "Open File",
            PickerMode::OpenMulti { .. } => "Open Files",
            PickerMode::OpenDirectory => "Open Folder",
            PickerMode::Save { .. } => "Save File",
            PickerMode::Screencast { .. } => "Share Screen or Window",
        }
    }

    fn mode_filters(mode: &PickerMode) -> &[String] {
        match mode {
            PickerMode::OpenSingle { mime_types } | PickerMode::OpenMulti { mime_types, .. } => mime_types.as_slice(),
            PickerMode::OpenDirectory | PickerMode::Save { .. } | PickerMode::Screencast { .. } => &[],
        }
    }

    fn reload_dir(&mut self) {
        let Some(ref home) = self.home_handle else {
            self.entries.clear();
            return;
        };
        let filters = Self::mode_filters(&self.mode);
        let dirs_only = matches!(self.mode, PickerMode::OpenDirectory);
        self.entries = open_subdir(home.cap(), &self.path, false, self.call_limit)
            .map(|h| list_entries(h, filters, dirs_only, self.call_limit))
            .unwrap_or_default();
    }

    fn build_tree(&self) -> Node<PickerMsg> {
        let title = Self::mode_title(&self.mode);
        let is_save = matches!(self.mode, PickerMode::Save { .. });
        let is_dir_mode = matches!(self.mode, PickerMode::OpenDirectory);
        let is_screencast = matches!(self.mode, PickerMode::Screencast { .. });

        let subtitle = match &self.mode {
            PickerMode::Screencast { requester_app, .. } => {
                format!("'{requester_app}' wants to view your screen")
            }
            _ => {
                let mut path_str = String::from("Home");
                for seg in &self.path {
                    path_str.push_str("  /  ");
                    path_str.push_str(seg);
                }
                path_str
            }
        };

        let mut hdr_children = vec![
            label_styled("picker_title", title, TypeRamp::TITLE_3, TextColor::Primary, TextOverflow::Clip),
            spacer("picker_hsp"),
            label_styled("picker_path", subtitle, TypeRamp::BODY_MEDIUM, TextColor::Secondary, TextOverflow::Ellipsis)
                .width(Length::Fixed(240)),
        ];
        if !is_screencast {
            hdr_children.push(button("picker_up", "Up", ButtonVariant::Secondary, (!self.path.is_empty()).then_some(PickerMsg::Up)));
        }
        let header = row("picker_header", hdr_children).gap(8).align(Align::Center).padding(Edges::symmetric(14, 16));

        let list_node = if self.entries.is_empty() {
            let (empty_title, empty_body) = if is_screencast {
                ("No displays or windows available", "Open a window or connect a display to share.")
            } else if is_dir_mode {
                ("No subfolders here", "Click Select Folder to grant read-only access to this folder.")
            } else {
                ("No matching files", "Navigate to another folder or create a new file.")
            };
            empty_state("picker_empty", SvgIcon::Files, empty_title, empty_body, None)
        } else {
            let col2 = if is_screencast { "Type" } else { "Size" };
            let cols = vec![TableColumn::new("Name", Length::FILL), TableColumn::new(col2, Length::Fixed(110))];
            let rows: Vec<TableRow<PickerMsg>> = self
                .entries
                .iter()
                .enumerate()
                .map(|(idx, r)| {
                    let detail = match &self.mode {
                        PickerMode::Screencast { targets, .. } => targets.get(idx).map(|t| t.detail.clone()).unwrap_or_default(),
                        _ => {
                            if r.is_dir {
                                String::from("Folder")
                            } else {
                                format_size(r.size)
                            }
                        }
                    };
                    let name_cell = if matches!(self.mode, PickerMode::OpenMulti { .. }) && self.selected.contains(&idx) {
                        format!("[x] {}", r.name)
                    } else {
                        r.name.clone()
                    };
                    TableRow {
                        id: ((idx as u64) + 1).into(),
                        icon: Some(if r.is_dir { SvgIcon::Files } else { SvgIcon::Text }),
                        cells: vec![name_cell, detail],
                        on_select: Some(PickerMsg::SelectRow(idx)),
                        on_activate: Some(PickerMsg::Confirm),
                    }
                })
                .collect();
            table("picker_table", cols, rows, self.selected.first().copied()).padding(Edges::symmetric(12, 4))
        };

        let mut footer_children: Vec<Node<PickerMsg>> = Vec::new();
        if is_save {
            footer_children.push(
                text_field("picker_name", "File name", &self.filename_input, Some(PickerMsg::NameChanged), Some(|_| PickerMsg::Confirm))
                    .width(Length::FILL),
            );
        } else if !self.status_msg.is_empty() {
            footer_children.push(label("picker_status", &self.status_msg).width(Length::FILL));
        } else if matches!(self.mode, PickerMode::OpenMulti { .. }) && !self.selected.is_empty() {
            let count_lbl = format!("{} selected", self.selected.len());
            footer_children.push(label("picker_status", count_lbl).width(Length::FILL));
        } else {
            footer_children.push(spacer("picker_fsp"));
        }

        let folder = !is_screencast && self.selected.first().and_then(|&i| self.entries.get(i)).is_some_and(|e| e.is_dir);
        footer_children.push(button("picker_cancel", "Cancel", ButtonVariant::Secondary, Some(PickerMsg::Cancel)));
        if is_dir_mode {
            footer_children.push(button(
                "picker_select_dir",
                "Select Folder",
                ButtonVariant::Primary,
                Some(PickerMsg::SelectCurrentFolder),
            ));
            if folder {
                footer_children.push(button("picker_confirm", "Enter", ButtonVariant::Secondary, Some(PickerMsg::Confirm)));
            }
        } else {
            let can_confirm = if is_screencast {
                self.selected.first().and_then(|&i| self.entries.get(i)).is_some()
            } else if folder {
                true
            } else if is_save {
                valid_picker_filename(&self.filename_input)
            } else {
                !self.selected.is_empty() && self.selected.iter().all(|&i| self.entries.get(i).is_some_and(|e| !e.is_dir))
            };
            let confirm_lbl = if is_screencast {
                "Share"
            } else if is_save && !folder {
                "Save"
            } else {
                "Open"
            };
            footer_children.push(button("picker_confirm", confirm_lbl, ButtonVariant::Primary, can_confirm.then_some(PickerMsg::Confirm)));
        }

        let footer =
            row("picker_footer", footer_children).gap(8).align(Align::Center).justify(Justify::End).padding(Edges::symmetric(12, 16));
        column("picker_root", vec![header, divider("picker_d1"), list_node, divider("picker_d2"), footer]).fill()
    }

    fn render_if_dirty(&mut self) {
        if !self.dirty {
            return;
        }
        let title = Self::mode_title(&self.mode);
        let th = glass::palette(&Theme::with_accent(if self.dark { ThemeKind::DARK } else { ThemeKind::LIGHT }, self.accent));
        let root = self.build_tree();
        if let Some(mut canvas) = self.surface.scaled_canvas() {
            let damage = self.runtime.render(&mut canvas, &mut self.atlas, &th, false, title, true, &root);
            if !damage.is_empty() {
                let _ = self.surface.push_a11y_tree(self.runtime.a11y());
                self.surface.present(&[]);
            }
        }
        self.dirty = false;
    }

    /// Process all pending compositor surface events for this picker without blocking.
    pub fn poll(&mut self) -> PickerOutcome {
        self.pending_events.clear();
        self.surface.poll_events(&mut self.pending_events);
        if self.surface.lost().is_some() {
            return PickerOutcome::Cancelled;
        }

        let is_save = matches!(self.mode, PickerMode::Save { .. });
        let is_screencast = matches!(self.mode, PickerMode::Screencast { .. });
        let multi_limit = match self.mode {
            PickerMode::OpenMulti { max_files, .. } => Some(max_files.unwrap_or(MAX_MULTI_SELECT)),
            _ => None,
        };
        let table_id = "picker_table".into();
        let name_id = "picker_name".into();

        let mut do_confirm = false;
        let mut do_select_folder = false;
        let events = core::mem::take(&mut self.pending_events);

        for ev in events {
            if let UiEvent::Configure { flags, .. } = ev {
                self.runtime.invalidate();
                self.dark = (flags & CONFIGURE_DARK) != 0;
                self.dirty = true;
            }
            if let UiEvent::Close | UiEvent::Key { usage: 0x29, pressed: true, .. } = ev {
                return PickerOutcome::Cancelled;
            }
            let root = self.build_tree();
            let navigating = matches!(ev, UiEvent::Key { usage: 0x51 | 0x52, pressed: true, .. });
            if navigating && !self.entries.is_empty() {
                self.runtime.set_focused(Some(table_id));
            }
            self.tick_ns = self.tick_ns.saturating_add(50_000_000);
            let out = self.runtime.handle_event(ev, &root, self.tick_ns, || None);
            if out.redraw {
                self.dirty = true;
            }
            for act in out.messages {
                match act {
                    PickerMsg::Cancel => return PickerOutcome::Cancelled,
                    PickerMsg::Confirm => do_confirm = true,
                    PickerMsg::SelectCurrentFolder => do_select_folder = true,
                    PickerMsg::Up => {
                        if !is_screencast && self.path.pop().is_some() {
                            self.selected.clear();
                            self.runtime.set_scroll_offset(table_id, 0);
                            self.reload_dir();
                            self.dirty = true;
                        }
                    }
                    PickerMsg::NameChanged(text) => {
                        self.selected.clear();
                        self.filename_input = text;
                        self.dirty = true;
                    }
                    PickerMsg::SelectRow(idx) => {
                        if let Some(row) = self.entries.get(idx).cloned() {
                            if navigating && let Some(layout) = self.runtime.layout().find(table_id) {
                                let height = layout.content_rect.h.saturating_sub(30);
                                let top = idx as u32 * 36;
                                let offset = self.runtime.scroll_offset(table_id).min(top).max((top + 36).saturating_sub(height));
                                self.runtime.set_scroll_offset(table_id, offset);
                            }
                            if is_save && !row.is_dir {
                                self.filename_input = row.name;
                            }
                            if let Some(limit) = multi_limit
                                && !navigating
                                && !row.is_dir
                            {
                                self.selected.retain(|&i| !self.entries[i].is_dir);
                                if let Some(pos) = self.selected.iter().position(|&s| s == idx) {
                                    self.selected.remove(pos);
                                } else if self.selected.len() < limit {
                                    self.selected.push(idx);
                                }
                                self.dirty = true;
                            } else {
                                self.selected.clear();
                                self.selected.push(idx);
                                self.dirty = true;
                            }
                        }
                    }
                }
            }
            if do_confirm || do_select_folder {
                break;
            }
        }

        if do_select_folder && matches!(self.mode, PickerMode::OpenDirectory) {
            let Some(ref home) = self.home_handle else {
                return PickerOutcome::Unavailable;
            };
            let mut target_path = self.path.clone();
            if let Some(folder) = self.selected.first().and_then(|&i| self.entries.get(i)).filter(|e| e.is_dir) {
                target_path.push(folder.name.clone());
            }
            let dir_name = target_path.last().cloned().unwrap_or_else(|| String::from("Home"));
            let Some(dir_h) = open_subdir(home.cap(), &target_path, false, self.call_limit) else {
                return PickerOutcome::Unavailable;
            };
            return PickerOutcome::Directory(dir_h, dir_name);
        }

        if do_confirm {
            if let PickerMode::Screencast { ref targets, .. } = self.mode {
                if let Some(t) = self.selected.first().and_then(|&i| targets.get(i)) {
                    return PickerOutcome::Screencast { is_output: t.is_output, target_id: t.target_id, label: t.label.clone() };
                }
                self.render_if_dirty();
                return PickerOutcome::Pending;
            }

            // Navigate into selected directory.
            if let Some(folder) = self.selected.first().and_then(|&i| self.entries.get(i)).filter(|e| e.is_dir) {
                self.path.push(folder.name.clone());
                self.selected.clear();
                self.runtime.set_scroll_offset(table_id, 0);
                self.reload_dir();
                self.runtime.set_focused(Some(if is_save { name_id } else { table_id }));
                self.dirty = true;
                self.render_if_dirty();
                return PickerOutcome::Pending;
            }

            let Some(ref home) = self.home_handle else {
                return PickerOutcome::Unavailable;
            };

            if let PickerMode::Save { ref mime_type, .. } = self.mode {
                if !valid_picker_filename(&self.filename_input) {
                    self.status_msg = String::from("Enter a valid file name");
                    self.dirty = true;
                    self.render_if_dirty();
                    return PickerOutcome::Pending;
                }
                let final_name = apply_save_mime_ext(&self.filename_input, mime_type);
                let Some(dir_h) = open_subdir(home.cap(), &self.path, true, self.call_limit) else {
                    return PickerOutcome::Unavailable;
                };
                let mut cur = dir::Client::<Channel, Handle>::from(Channel::owned_within(dir_h, self.call_limit));
                let file_h = match cur.open_file(&final_name, FILE_RW_RIGHTS) {
                    Ok(r) => r.file,
                    Err(silica_idl_rt::CallError::Error(DirError::NotFound)) => match cur.create_file(&final_name) {
                        Ok(r) => r.file,
                        Err(_) => return PickerOutcome::Unavailable,
                    },
                    Err(_) => return PickerOutcome::Unavailable,
                };
                return PickerOutcome::Files(vec![(file_h, final_name)]);
            }

            // OpenSingle / OpenMulti / OpenMultiSession
            let Some(dir_h) = open_subdir(home.cap(), &self.path, false, self.call_limit) else {
                return PickerOutcome::Unavailable;
            };
            let mut cur = dir::Client::<Channel, Handle>::from(Channel::owned_within(dir_h, self.call_limit));
            let mut chosen = Vec::new();
            for &idx in &self.selected {
                if let Some(row) = self.entries.get(idx)
                    && !row.is_dir
                    && let Ok(r) = cur.open_file(&row.name, FILE_RO_RIGHTS)
                {
                    chosen.push((r.file, row.name.clone()));
                }
            }
            if !chosen.is_empty() {
                return PickerOutcome::Files(chosen);
            }
        }

        self.render_if_dirty();
        PickerOutcome::Pending
    }
}
