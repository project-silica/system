//! Pure `#![no_std]` Files browser, lightweight document editor, CoW atomic-save
//! state machine, software renderer, and `silica.ui.A11y` tree builder.
//!
//! Kept free of kernel syscalls and `unsafe` so every interaction, layout invariant,
//! revocation transition, and deterministic frame render can be verified directly
//! on the host with `cargo test`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, UiEvent};
use silica_ui::a11y::{
    A11yError, A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DISMISS, ACTION_FOCUS, Action, Role, STATE_DISABLED, STATE_FOCUSED,
    STATE_SELECTED,
};
use silica_ui::chrome::{WindowHeaderHits, draw_window_header_ex};
use silica_ui::draw::{Icon, draw_icon, fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text, draw_text_truncated, measure_text};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{Color, Theme, ThemeKind, theme};

/// Height of the tabbed frosted-glass window header strip (`34 px` title + `34 px` tabs).
pub const HEADER_HEIGHT: u32 = 68;

/// Default window width in logical pixels.
pub const DEFAULT_WIDTH: u32 = 640;

/// Default window height in logical pixels.
pub const DEFAULT_HEIGHT: u32 = 480;

/// Horizontal scope tabs rendered in the frosted-glass header strip (zero left sidebar).
pub const SCOPE_TABS: [&str; 3] = ["Home Vault", "Documents", "USB Drive"];

/// Default document filename created on `Ctrl+N` / New button.
pub const DEFAULT_NEW_DOC_NAME: &str = "notes.txt";

/// Maximum UTF-8 bytes held in the lightweight built-in document editor.
pub const MAX_DOC_BYTES: usize = 64 * 1024;

// USB HID Keyboard/Keypad Page (0x07) usage codes.
const KEY_N: u16 = 0x11;
const KEY_R: u16 = 0x15;
const KEY_S: u16 = 0x16;
const KEY_ENTER: u16 = 0x28;
const KEY_ESC: u16 = 0x29;
const KEY_BACKSPACE: u16 = 0x2A;
const KEY_TAB: u16 = 0x2B;
const KEY_HOME: u16 = 0x4A;
const KEY_PAGE_UP: u16 = 0x4B;
const KEY_DELETE: u16 = 0x4C;
const KEY_END: u16 = 0x4D;
const KEY_PAGE_DOWN: u16 = 0x4E;
const KEY_RIGHT: u16 = 0x4F;
const KEY_LEFT: u16 = 0x50;
const KEY_DOWN: u16 = 0x51;
const KEY_UP: u16 = 0x52;
const KEY_KP_ENTER: u16 = 0x58;

/// One directory entry displayed in the architectural file table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: String,
}

impl FileEntry {
    /// Construct a new file or directory entry.
    pub fn new(name: impl Into<String>, is_dir: bool, size: u64, modified: impl Into<String>) -> Self {
        Self { name: name.into(), is_dir, size, modified: modified.into() }
    }
}

/// Active view mode inside the Files window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewMode {
    Table,
    Editor,
}

/// External IPC / window-manager action emitted by [`FilesState`] in response to input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesCommand {
    /// No external IPC required.
    None,
    /// Switch active horizontal scope tab (`0..3`) and reload entries.
    SwitchTab(usize),
    /// Descend into subdirectory `name`.
    OpenDir(String),
    /// Ascend to parent directory.
    NavigateUp,
    /// Load file `name` from the active directory into the built-in editor.
    LoadFile(String),
    /// Atomically write and durably `sync` (`File::sync` + `Directory::sync`) the active document.
    SaveDocument { name: String, content: String },
    /// Refresh entries from the active directory / volumes service.
    Refresh,
    /// Toggle window split tiling (`[split]` header control).
    WindowTile,
    /// Toggle window maximize/restore (`[expand]` header control).
    WindowExpand,
    /// Close the application window (`[x]` header control or compositor Close).
    WindowClose,
}

/// Lightweight monospace UTF-8 document editor buffer and cursor state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditorState {
    pub filename: String,
    pub content: String,
    /// Byte index in `content`, always on a UTF-8 character boundary.
    pub cursor: usize,
    /// `true` when unsaved edits exist since last load or confirmed durable sync.
    pub dirty: bool,
    /// First visible line index for vertical scrolling.
    pub scroll_lines: usize,
    /// Transient save / durability confirmation or error note.
    pub save_note: Option<String>,
}

impl EditorState {
    /// Open `filename` with `content`, placing the cursor at the end cleanly.
    pub fn open(&mut self, filename: impl Into<String>, content: impl Into<String>) {
        self.filename = filename.into();
        self.content = content.into();
        if self.content.len() > MAX_DOC_BYTES {
            let mut cut = MAX_DOC_BYTES;
            while cut > 0 && !self.content.is_char_boundary(cut) {
                cut -= 1;
            }
            self.content.truncate(cut);
        }
        self.cursor = self.content.len();
        self.dirty = false;
        self.scroll_lines = 0;
        self.save_note = None;
    }

    /// Insert a printable character or newline at the cursor.
    pub fn insert_char(&mut self, ch: char) -> bool {
        if self.content.len().saturating_add(ch.len_utf8()) > MAX_DOC_BYTES {
            return false;
        }
        let pos = self.clamped_cursor();
        self.content.insert(pos, ch);
        self.cursor = pos + ch.len_utf8();
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Insert a string slice (e.g. spaces for Tab) at the cursor.
    pub fn insert_str(&mut self, s: &str) -> bool {
        if s.is_empty() || self.content.len().saturating_add(s.len()) > MAX_DOC_BYTES {
            return false;
        }
        let pos = self.clamped_cursor();
        self.content.insert_str(pos, s);
        self.cursor = pos + s.len();
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Delete the character immediately before the cursor (`Backspace`).
    pub fn backspace(&mut self) -> bool {
        let pos = self.clamped_cursor();
        if pos == 0 {
            return false;
        }
        let prev = prev_char_boundary(&self.content, pos);
        self.content.drain(prev..pos);
        self.cursor = prev;
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Delete the character at the cursor (`Delete`).
    pub fn delete(&mut self) -> bool {
        let pos = self.clamped_cursor();
        if pos >= self.content.len() {
            return false;
        }
        let next = next_char_boundary(&self.content, pos);
        self.content.drain(pos..next);
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Move cursor one character left.
    pub fn move_left(&mut self) -> bool {
        let pos = self.clamped_cursor();
        if pos == 0 {
            return false;
        }
        self.cursor = prev_char_boundary(&self.content, pos);
        true
    }

    /// Move cursor one character right.
    pub fn move_right(&mut self) -> bool {
        let pos = self.clamped_cursor();
        if pos >= self.content.len() {
            return false;
        }
        self.cursor = next_char_boundary(&self.content, pos);
        true
    }

    /// Move cursor to the start of the current line (`Home`).
    pub fn move_home(&mut self) -> bool {
        let pos = self.clamped_cursor();
        let start = self.content[..pos].rfind('\n').map_or(0, |i| i + 1);
        if start == pos {
            return false;
        }
        self.cursor = start;
        true
    }

    /// Move cursor to the end of the current line (`End`).
    pub fn move_end(&mut self) -> bool {
        let pos = self.clamped_cursor();
        let end = self.content[pos..].find('\n').map_or(self.content.len(), |off| pos + off);
        if end == pos {
            return false;
        }
        self.cursor = end;
        true
    }

    /// Move cursor up one line, preserving character column where possible.
    pub fn move_up(&mut self) -> bool {
        let pos = self.clamped_cursor();
        let cur_line_start = self.content[..pos].rfind('\n').map_or(0, |i| i + 1);
        if cur_line_start == 0 {
            return false;
        }
        let col = self.content[cur_line_start..pos].chars().count();
        let prev_line_end = cur_line_start - 1;
        let prev_line_start = self.content[..prev_line_end].rfind('\n').map_or(0, |i| i + 1);
        self.cursor = byte_offset_for_col(&self.content, prev_line_start, prev_line_end, col);
        true
    }

    /// Move cursor down one line, preserving character column where possible.
    pub fn move_down(&mut self) -> bool {
        let pos = self.clamped_cursor();
        let cur_line_start = self.content[..pos].rfind('\n').map_or(0, |i| i + 1);
        let col = self.content[cur_line_start..pos].chars().count();
        let Some(nl_rel) = self.content[pos..].find('\n') else {
            return false;
        };
        let next_line_start = pos + nl_rel + 1;
        let next_line_end = self.content[next_line_start..].find('\n').map_or(self.content.len(), |off| next_line_start + off);
        self.cursor = byte_offset_for_col(&self.content, next_line_start, next_line_end, col);
        true
    }

    /// Return 0-based `(line, col_chars)` of the current cursor.
    pub fn cursor_line_col(&self) -> (usize, usize) {
        let pos = self.clamped_cursor();
        let prefix = &self.content[..pos];
        let line = prefix.bytes().filter(|&b| b == b'\n').count();
        let line_start = prefix.rfind('\n').map_or(0, |i| i + 1);
        let col = prefix[line_start..].chars().count();
        (line, col)
    }

    /// Record that the active buffer has been atomically written and durably synced.
    pub fn mark_saved(&mut self) {
        self.dirty = false;
        self.save_note = Some(String::from("Saved & synced durably"));
    }

    fn clamped_cursor(&self) -> usize {
        let mut c = self.cursor.min(self.content.len());
        while c > 0 && !self.content.is_char_boundary(c) {
            c -= 1;
        }
        c
    }
}

/// Interactive hit-test rectangles captured during [`FilesState::render`].
#[derive(Clone, Debug, Default)]
pub struct FilesHits {
    pub header: WindowHeaderHits,
    pub rows: Vec<(usize, Rect)>,
    pub up_btn: Rect,
    pub new_btn: Rect,
    pub refresh_btn: Rect,
    pub save_btn: Rect,
    pub back_btn: Rect,
    pub editor_area: Rect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A11yTarget {
    WindowTile,
    WindowExpand,
    WindowClose,
    Tab(usize),
    Row(usize),
    BtnUp,
    BtnNew,
    BtnRefresh,
    BtnSave,
    BtnBack,
    Editor,
}

/// Complete `#![no_std]` Files application state machine, hit-tester, renderer, and A11y publisher.
#[derive(Clone, Debug)]
pub struct FilesState {
    active_tab: usize,
    mode: ViewMode,
    path_segments: Vec<String>,
    entries: Vec<FileEntry>,
    selected_row: usize,
    scroll_row: usize,
    editor: EditorState,
    revoked: bool,
    volume_mounted: bool,
    volume_read_only: bool,
    volume_label: String,
    status_notice: Option<String>,
    hovered: Option<A11yTarget>,
    hits: FilesHits,
    a11y_targets: Vec<(u32, A11yTarget)>,
}

impl Default for FilesState {
    fn default() -> Self {
        Self::new()
    }
}

impl FilesState {
    /// Create a fresh `FilesState` positioned on the `"Home Vault"` tab in table mode.
    pub fn new() -> Self {
        Self {
            active_tab: 0,
            mode: ViewMode::Table,
            path_segments: Vec::new(),
            entries: Vec::new(),
            selected_row: 0,
            scroll_row: 0,
            editor: EditorState::default(),
            revoked: false,
            volume_mounted: false,
            volume_read_only: true,
            volume_label: String::from("No mounted data volume"),
            status_notice: None,
            hovered: None,
            hits: FilesHits::default(),
            a11y_targets: Vec::new(),
        }
    }

    /// Active horizontal scope tab index (`0..3`).
    #[inline]
    pub const fn active_tab(&self) -> usize {
        self.active_tab
    }

    /// Active horizontal scope tab label (`"Home Vault"`, `"Documents"`, or `"USB Drive"`).
    #[inline]
    pub const fn active_tab_name(&self) -> &'static str {
        SCOPE_TABS[self.active_tab]
    }

    /// Current UI mode (`Table` or `Editor`).
    #[inline]
    pub const fn mode(&self) -> ViewMode {
        self.mode
    }

    /// Whether the app's storage capability (`Volumes`/`Directory`/`File`) has been revoked.
    #[inline]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Whether a live data volume is currently mounted for the active tab.
    #[inline]
    pub const fn is_volume_mounted(&self) -> bool {
        self.volume_mounted
    }

    /// Whether the mounted volume is read-only.
    #[inline]
    pub const fn is_read_only(&self) -> bool {
        self.volume_read_only
    }

    /// Current directory entries.
    #[inline]
    pub fn entries(&self) -> &[FileEntry] {
        &self.entries
    }

    /// Currently selected row index in table mode.
    #[inline]
    pub const fn selected_row(&self) -> usize {
        self.selected_row
    }

    /// Current subdirectory path segments beneath the active scope tab.
    #[inline]
    pub fn path_segments(&self) -> &[String] {
        &self.path_segments
    }

    /// Immutable reference to the document editor state.
    #[inline]
    pub const fn editor(&self) -> &EditorState {
        &self.editor
    }

    /// Mutable reference to the document editor state.
    #[inline]
    pub fn editor_mut(&mut self) -> &mut EditorState {
        &mut self.editor
    }

    /// Hit-test geometry from the most recent [`render`](Self::render) call.
    #[inline]
    pub const fn hits(&self) -> &FilesHits {
        &self.hits
    }

    /// Header status pill text and `is_ok` flag (`true` = green `status_ok` pill).
    pub const fn status_pill(&self) -> (&'static str, bool) {
        if self.revoked {
            ("Access Revoked", false)
        } else if matches!(self.mode, ViewMode::Editor) && self.editor.dirty {
            ("Modified · Ctrl+S", false)
        } else {
            ("Encrypted · Synced", true)
        }
    }

    /// Human-readable breadcrumb path for the toolbar.
    pub fn breadcrumb(&self) -> String {
        let mut out = String::from(self.active_tab_name());
        for seg in &self.path_segments {
            out.push_str(" / ");
            out.push_str(seg);
        }
        if self.mode == ViewMode::Editor && !self.editor.filename.is_empty() {
            out.push_str(" / ");
            out.push_str(&self.editor.filename);
        } else if self.path_segments.is_empty() {
            out.push_str(" /");
        }
        out
    }

    /// Update the active directory listing and volume mount metadata.
    pub fn set_entries(&mut self, mut entries: Vec<FileEntry>, mounted: bool, read_only: bool, volume_label: impl Into<String>) {
        // Architectural sort: directories first, then case-insensitive ASCII / lexicographic name.
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.entries = entries;
        self.volume_mounted = mounted;
        self.volume_read_only = read_only;
        self.volume_label = volume_label.into();
        if self.entries.is_empty() {
            self.selected_row = 0;
            self.scroll_row = 0;
        } else {
            self.selected_row = self.selected_row.min(self.entries.len() - 1);
            self.scroll_row = self.scroll_row.min(self.selected_row);
        }
    }

    /// Record entering a subdirectory `name`.
    pub fn push_dir(&mut self, name: impl Into<String>) {
        self.path_segments.push(name.into());
        self.selected_row = 0;
        self.scroll_row = 0;
        self.status_notice = None;
    }

    /// Record leaving the current subdirectory back to its parent.
    pub fn pop_dir(&mut self) -> bool {
        let popped = self.path_segments.pop().is_some();
        if popped {
            self.selected_row = 0;
            self.scroll_row = 0;
            self.status_notice = None;
        }
        popped
    }

    /// Clear subdirectory stack (used when switching tabs or re-mounting).
    pub fn clear_path(&mut self) {
        self.path_segments.clear();
        self.selected_row = 0;
        self.scroll_row = 0;
    }

    /// Transition cleanly into or out of capability-revoked mode without panicking.
    pub fn set_revoked(&mut self, revoked: bool) {
        self.revoked = revoked;
        if revoked {
            self.volume_mounted = false;
            self.volume_read_only = true;
            self.volume_label = String::from("Access Revoked");
            self.status_notice = Some(String::from("Storage capability revoked by Capability Shield"));
            if self.mode == ViewMode::Editor {
                self.editor.save_note = Some(String::from("Access Revoked — save blocked"));
            }
        }
    }

    /// Set a transient status notice (e.g. `"Volume is read-only"` or I/O error).
    pub fn set_notice(&mut self, msg: Option<String>) {
        if self.mode == ViewMode::Editor {
            self.editor.save_note = msg.clone();
        }
        self.status_notice = msg;
    }

    /// Open `filename` with `content` in the built-in lightweight document editor.
    pub fn open_editor(&mut self, filename: impl Into<String>, content: impl Into<String>) {
        self.editor.open(filename, content);
        self.mode = ViewMode::Editor;
        self.status_notice = None;
    }

    /// Open a new empty document (`notes.txt` by default) in the built-in editor.
    pub fn open_new_document(&mut self, filename: impl Into<String>) {
        self.editor.open(filename, "");
        self.mode = ViewMode::Editor;
        self.status_notice = None;
    }

    /// Return from the document editor to the file table view.
    pub fn close_editor(&mut self) {
        self.mode = ViewMode::Table;
        self.status_notice = None;
    }

    /// Confirm that the active editor document was durably written and synced to storage,
    /// resetting the header status pill back to `("Encrypted · Synced", true)`.
    pub fn mark_saved(&mut self) {
        self.editor.mark_saved();
        self.status_notice = None;
        // Reflect updated/created entry in the in-memory listing immediately so table view stays fresh.
        let name = self.editor.filename.clone();
        let size = self.editor.content.len() as u64;
        if !name.is_empty() {
            if let Some(existing) = self.entries.iter_mut().find(|e| !e.is_dir && e.name == name) {
                existing.size = size;
                existing.modified = String::from("Just now");
            } else {
                self.entries.push(FileEntry::new(name, false, size, "Just now"));
                self.entries.sort_by(|a, b| {
                    b.is_dir
                        .cmp(&a.is_dir)
                        .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
                        .then_with(|| a.name.cmp(&b.name))
                });
            }
        }
    }

    /// Select tab `idx` (`0..3`), switching cleanly to table view and returning `SwitchTab`.
    pub fn select_tab(&mut self, idx: usize) -> FilesCommand {
        let clamped = idx % SCOPE_TABS.len();
        self.active_tab = clamped;
        self.mode = ViewMode::Table;
        self.path_segments.clear();
        self.selected_row = 0;
        self.scroll_row = 0;
        self.status_notice = None;
        FilesCommand::SwitchTab(clamped)
    }

    /// Activate the currently selected table row (`OpenDir` or `LoadFile`).
    fn activate_selected_row(&mut self) -> (bool, FilesCommand) {
        if self.revoked {
            self.status_notice = Some(String::from("Access Revoked — cannot open entry"));
            return (true, FilesCommand::None);
        }
        let Some(entry) = self.entries.get(self.selected_row).cloned() else {
            return (false, FilesCommand::None);
        };
        if entry.is_dir { (true, FilesCommand::OpenDir(entry.name)) } else { (true, FilesCommand::LoadFile(entry.name)) }
    }

    /// Trigger an atomic save request for the active editor document.
    fn request_save(&mut self) -> (bool, FilesCommand) {
        if self.mode != ViewMode::Editor {
            return (false, FilesCommand::None);
        }
        if self.revoked {
            self.set_notice(Some(String::from("Access Revoked — cannot save")));
            return (true, FilesCommand::None);
        }
        let name = if self.editor.filename.is_empty() { String::from(DEFAULT_NEW_DOC_NAME) } else { self.editor.filename.clone() };
        (true, FilesCommand::SaveDocument { name, content: self.editor.content.clone() })
    }

    /// Handle one decoded [`UiEvent`]. Returns `(needs_redraw, command)`.
    pub fn handle_event(&mut self, ev: UiEvent) -> (bool, FilesCommand) {
        match ev {
            UiEvent::Key { usage, pressed: true, mods, ch } => self.handle_key(usage, mods, ch),
            UiEvent::PointerMove { x, y, .. } => {
                let next = self.hit_target_at(x, y);
                if next != self.hovered {
                    self.hovered = next;
                    (true, FilesCommand::None)
                } else {
                    (false, FilesCommand::None)
                }
            }
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => self.handle_click(x, y),
            UiEvent::PointerWheel { dy, .. } => self.handle_wheel(dy),
            UiEvent::Focus { focused: false } => {
                if self.hovered.take().is_some() {
                    (true, FilesCommand::None)
                } else {
                    (false, FilesCommand::None)
                }
            }
            UiEvent::Close => (false, FilesCommand::WindowClose),
            _ => (false, FilesCommand::None),
        }
    }

    fn hit_target_at(&self, x: i32, y: i32) -> Option<A11yTarget> {
        for (idx, tr) in self.hits.header.tabs.iter().enumerate() {
            if tr.contains(x, y) {
                return Some(A11yTarget::Tab(idx));
            }
        }
        if self.hits.new_btn.contains(x, y) {
            return Some(A11yTarget::BtnNew);
        }
        if self.hits.refresh_btn.contains(x, y) {
            return Some(A11yTarget::BtnRefresh);
        }
        if self.hits.up_btn.contains(x, y) {
            return Some(A11yTarget::BtnUp);
        }
        if self.hits.save_btn.contains(x, y) {
            return Some(A11yTarget::BtnSave);
        }
        if self.hits.back_btn.contains(x, y) {
            return Some(A11yTarget::BtnBack);
        }
        for &(idx, r) in &self.hits.rows {
            if r.contains(x, y) {
                return Some(A11yTarget::Row(idx));
            }
        }
        None
    }

    fn handle_key(&mut self, usage: u16, mods: u8, ch: u32) -> (bool, FilesCommand) {
        let ctrl = (mods & MOD_CTRL) != 0;
        let shift = (mods & MOD_SHIFT) != 0;
        let alt_or_super = (mods & (MOD_ALT | MOD_SUPER)) != 0;

        // Global Ctrl shortcuts.
        if ctrl && !alt_or_super {
            if usage == KEY_TAB {
                let next = if shift {
                    (self.active_tab + SCOPE_TABS.len() - 1) % SCOPE_TABS.len()
                } else {
                    (self.active_tab + 1) % SCOPE_TABS.len()
                };
                return (true, self.select_tab(next));
            }
            if usage == KEY_S || ch == b's' as u32 || ch == b'S' as u32 || ch == 0x13 {
                return self.request_save();
            }
            if usage == KEY_N || ch == b'n' as u32 || ch == b'N' as u32 || ch == 0x0E {
                self.open_new_document(DEFAULT_NEW_DOC_NAME);
                return (true, FilesCommand::None);
            }
            if usage == KEY_R || ch == b'r' as u32 || ch == b'R' as u32 || ch == 0x12 {
                if self.mode == ViewMode::Table {
                    return (true, FilesCommand::Refresh);
                }
                return (false, FilesCommand::None);
            }
        }

        match self.mode {
            ViewMode::Table => self.handle_table_key(usage, mods),
            ViewMode::Editor => self.handle_editor_key(usage, mods, ch),
        }
    }

    fn handle_table_key(&mut self, usage: u16, mods: u8) -> (bool, FilesCommand) {
        if (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) != 0 {
            return (false, FilesCommand::None);
        }
        match usage {
            KEY_UP => {
                if self.selected_row > 0 {
                    self.selected_row -= 1;
                    if self.selected_row < self.scroll_row {
                        self.scroll_row = self.selected_row;
                    }
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_DOWN => {
                if !self.entries.is_empty() && self.selected_row + 1 < self.entries.len() {
                    self.selected_row += 1;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_HOME => {
                if self.selected_row != 0 {
                    self.selected_row = 0;
                    self.scroll_row = 0;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_END => {
                let last = self.entries.len().saturating_sub(1);
                if self.selected_row != last {
                    self.selected_row = last;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_PAGE_UP => {
                let next = self.selected_row.saturating_sub(8);
                if next != self.selected_row {
                    self.selected_row = next;
                    if self.selected_row < self.scroll_row {
                        self.scroll_row = self.selected_row;
                    }
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_PAGE_DOWN => {
                let last = self.entries.len().saturating_sub(1);
                let next = self.selected_row.saturating_add(8).min(last);
                if next != self.selected_row {
                    self.selected_row = next;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_ENTER | KEY_KP_ENTER => self.activate_selected_row(),
            KEY_BACKSPACE => {
                if !self.path_segments.is_empty() {
                    (true, FilesCommand::NavigateUp)
                } else {
                    (false, FilesCommand::None)
                }
            }
            _ => (false, FilesCommand::None),
        }
    }

    fn handle_editor_key(&mut self, usage: u16, mods: u8, ch: u32) -> (bool, FilesCommand) {
        if (mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) != 0 {
            return (false, FilesCommand::None);
        }
        let shift = (mods & MOD_SHIFT) != 0;
        match usage {
            KEY_ESC => {
                self.close_editor();
                (true, FilesCommand::None)
            }
            KEY_ENTER | KEY_KP_ENTER => (self.editor.insert_char('\n'), FilesCommand::None),
            KEY_BACKSPACE => (self.editor.backspace(), FilesCommand::None),
            KEY_DELETE => (self.editor.delete(), FilesCommand::None),
            KEY_LEFT => (self.editor.move_left(), FilesCommand::None),
            KEY_RIGHT => (self.editor.move_right(), FilesCommand::None),
            KEY_UP => (self.editor.move_up(), FilesCommand::None),
            KEY_DOWN => (self.editor.move_down(), FilesCommand::None),
            KEY_HOME => (self.editor.move_home(), FilesCommand::None),
            KEY_END => (self.editor.move_end(), FilesCommand::None),
            KEY_TAB => (self.editor.insert_str("  "), FilesCommand::None),
            _ => {
                let scalar = if ch == b'\r' as u32 || ch == b'\n' as u32 {
                    Some('\n')
                } else if ch == 0x08 || ch == 0x7F {
                    return (self.editor.backspace(), FilesCommand::None);
                } else if ch >= 0x20 && ch != 0x7F {
                    char::from_u32(ch)
                } else {
                    hid_usage_to_ascii(usage, shift)
                };
                if let Some(c) = scalar { (self.editor.insert_char(c), FilesCommand::None) } else { (false, FilesCommand::None) }
            }
        }
    }

    fn handle_click(&mut self, x: i32, y: i32) -> (bool, FilesCommand) {
        if self.hits.header.close.contains(x, y) {
            return (false, FilesCommand::WindowClose);
        }
        if self.hits.header.expand.contains(x, y) {
            return (false, FilesCommand::WindowExpand);
        }
        if self.hits.header.split.contains(x, y) {
            return (false, FilesCommand::WindowTile);
        }
        for (idx, tab_rect) in self.hits.header.tabs.iter().enumerate() {
            if tab_rect.contains(x, y) {
                return (true, self.select_tab(idx));
            }
        }

        match self.mode {
            ViewMode::Table => {
                if self.hits.up_btn.contains(x, y) && !self.path_segments.is_empty() {
                    return (true, FilesCommand::NavigateUp);
                }
                if self.hits.new_btn.contains(x, y) {
                    self.open_new_document(DEFAULT_NEW_DOC_NAME);
                    return (true, FilesCommand::None);
                }
                if self.hits.refresh_btn.contains(x, y) {
                    return (true, FilesCommand::Refresh);
                }
                let hit_row = self.hits.rows.iter().find(|(_, r)| r.contains(x, y)).map(|(idx, _)| *idx);
                if let Some(idx) = hit_row {
                    if self.selected_row == idx {
                        return self.activate_selected_row();
                    }
                    self.selected_row = idx;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            ViewMode::Editor => {
                if self.hits.save_btn.contains(x, y) {
                    return self.request_save();
                }
                if self.hits.back_btn.contains(x, y) {
                    self.close_editor();
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
        }
    }

    fn handle_wheel(&mut self, dy: i32) -> (bool, FilesCommand) {
        if dy == 0 {
            return (false, FilesCommand::None);
        }
        match self.mode {
            ViewMode::Table => {
                if self.entries.is_empty() {
                    return (false, FilesCommand::None);
                }
                let prev = self.scroll_row;
                if dy > 0 {
                    self.scroll_row = self.scroll_row.saturating_sub(dy as usize);
                } else {
                    let max_scroll = self.entries.len().saturating_sub(1);
                    self.scroll_row = self.scroll_row.saturating_add((-dy) as usize).min(max_scroll);
                }
                (self.scroll_row != prev, FilesCommand::None)
            }
            ViewMode::Editor => {
                let total_lines = self.editor.content.bytes().filter(|&b| b == b'\n').count() + 1;
                let prev = self.editor.scroll_lines;
                if dy > 0 {
                    self.editor.scroll_lines = self.editor.scroll_lines.saturating_sub(dy as usize);
                } else {
                    let max_scroll = total_lines.saturating_sub(1);
                    self.editor.scroll_lines = self.editor.scroll_lines.saturating_add((-dy) as usize).min(max_scroll);
                }
                (self.editor.scroll_lines != prev, FilesCommand::None)
            }
        }
    }

    /// Dispatch a semantic `silica.ui.A11y::perform` action against the most recently built tree.
    pub fn perform_a11y_action(&mut self, a11y: &mut A11yTree, node_id: u32, action: Action) -> Result<(bool, FilesCommand), A11yError> {
        let Some(node) = a11y.find(node_id) else {
            return Err(A11yError::UnknownNode);
        };
        if (node.state_flags & STATE_DISABLED) != 0 {
            return Err(A11yError::Disabled);
        }
        if action == Action::Focus {
            a11y.set_focus(Some(node_id));
            return Ok((true, FilesCommand::None));
        }
        let Some(&(_, target)) = self.a11y_targets.iter().find(|(id, _)| *id == node_id) else {
            return Err(A11yError::UnsupportedAction);
        };
        match (target, action) {
            (A11yTarget::WindowTile, Action::Activate) => Ok((false, FilesCommand::WindowTile)),
            (A11yTarget::WindowExpand, Action::Activate) => Ok((false, FilesCommand::WindowExpand)),
            (A11yTarget::WindowClose, Action::Activate | Action::Dismiss) => Ok((false, FilesCommand::WindowClose)),
            (A11yTarget::Tab(idx), Action::Activate) => Ok((true, self.select_tab(idx))),
            (A11yTarget::Row(idx), Action::Activate) => {
                if idx < self.entries.len() {
                    self.selected_row = idx;
                    Ok(self.activate_selected_row())
                } else {
                    Err(A11yError::UnknownNode)
                }
            }
            (A11yTarget::BtnUp, Action::Activate) => Ok((true, FilesCommand::NavigateUp)),
            (A11yTarget::BtnNew, Action::Activate) => {
                self.open_new_document(DEFAULT_NEW_DOC_NAME);
                Ok((true, FilesCommand::None))
            }
            (A11yTarget::BtnRefresh, Action::Activate) => Ok((true, FilesCommand::Refresh)),
            (A11yTarget::BtnSave, Action::Activate) => Ok(self.request_save()),
            (A11yTarget::BtnBack, Action::Activate | Action::Dismiss) => {
                self.close_editor();
                Ok((true, FilesCommand::None))
            }
            (A11yTarget::Editor, Action::Dismiss) => {
                self.close_editor();
                Ok((true, FilesCommand::None))
            }
            _ => Err(A11yError::UnsupportedAction),
        }
    }

    /// Render the full Files window into `canvas` and populate `a11y` with a complete,
    /// non-overlapping accessibility tree rooted at `Role::Window`.
    pub fn render(&mut self, canvas: &mut Canvas<'_>, atlas: &mut GlyphAtlas, theme_kind: ThemeKind, focused: bool, a11y: &mut A11yTree) {
        let w = canvas.width;
        let h = canvas.height;
        self.hits = FilesHits::default();
        self.a11y_targets.clear();
        a11y.clear();
        if w == 0 || h == 0 {
            return;
        }

        let th = theme(theme_kind);
        let full = Rect::new(0, 0, w, h);

        // Clear to transparent and fill Tier-2 reading surface inside crisp 12 px rounded corners.
        canvas.pixels.fill(0);
        fill_rounded_rect(canvas, full, 12.0, th.surface_primary);

        let (pill_text, pill_ok) = self.status_pill();
        let win_id = a11y.push(
            A11yNode::new(0, Role::Window, "Files", pill_text, full)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS | ACTION_DISMISS),
        );

        // 1. Frosted-glass tabbed window header strip (68 px, zero left sidebar).
        let hdr_h = HEADER_HEIGHT.min(h);
        let hdr_rect = Rect::new(0, 0, w, hdr_h);
        let hovered_tab = match self.hovered {
            Some(A11yTarget::Tab(idx)) => Some(idx),
            _ => None,
        };
        let mut hdr_a11y = A11yTree::new();
        let hdr_hits = draw_window_header_ex(
            canvas,
            atlas,
            th,
            hdr_rect,
            "Files",
            Some((pill_text, pill_ok)),
            &SCOPE_TABS,
            self.active_tab,
            hovered_tab,
            focused,
            &mut hdr_a11y,
        );
        self.hits.header = hdr_hits;
        self.merge_header_a11y(a11y, win_id, &hdr_a11y);

        // 2. Crisp Tier-2 workspace body below the header.
        if h <= hdr_h + 8 {
            return;
        }
        let body_rect = Rect::new(0, hdr_h as i32, w, h - hdr_h);
        let crumb = self.breadcrumb();
        let body_id = a11y.push(A11yNode::new(win_id, Role::Panel, "Workspace", crumb.as_str(), body_rect));

        // 2a. Action & breadcrumb toolbar strip (40 px).
        let toolbar_h = 40u32.min(body_rect.h);
        let toolbar_rect = Rect::new(body_rect.x, body_rect.y, body_rect.w, toolbar_h);
        self.render_toolbar(canvas, atlas, th, toolbar_rect, &crumb, body_id, a11y);

        let mut cur_y = toolbar_rect.bottom();

        // 2b. Capability revocation banner (graceful non-panicking state when revoked mid-run).
        if self.revoked && body_rect.bottom() - cur_y >= 56 {
            let banner_rect = Rect::new(body_rect.x + 12, cur_y + 8, body_rect.w.saturating_sub(24), 48);
            self.render_revoked_banner(canvas, atlas, th, banner_rect, body_id, a11y);
            cur_y = banner_rect.bottom() + 4;
        }

        // 2c. Main content pane (File Table or Built-in Document Editor).
        let rem_h = (body_rect.bottom() - cur_y).max(0) as u32;
        if rem_h < 24 {
            return;
        }
        let content_rect = Rect::new(body_rect.x, cur_y, body_rect.w, rem_h);

        match self.mode {
            ViewMode::Table => self.render_table(canvas, atlas, th, content_rect, focused, body_id, a11y),
            ViewMode::Editor => self.render_editor(canvas, atlas, th, content_rect, focused, body_id, a11y),
        }

        // Crisp 1 px rounded outer window hairline (12 px corners matching compositor).
        let border_col = if focused { th.accent_primary.with_alpha(150) } else { th.glass_border };
        stroke_rounded_rect(canvas, full, 12.0, 1.0, border_col);
    }

    fn merge_header_a11y(&mut self, dst: &mut A11yTree, win_id: u32, hdr_tree: &A11yTree) {
        let mut id_map: Vec<(u32, u32)> = Vec::with_capacity(hdr_tree.nodes().len());
        let mut tab_idx = 0usize;
        for src in hdr_tree.nodes() {
            let mapped_parent = if src.parent == 0 {
                win_id
            } else {
                id_map.iter().find(|(old, _)| *old == src.parent).map_or(win_id, |(_, new_id)| *new_id)
            };
            let new_node = A11yNode::new(mapped_parent, src.role, src.name.clone(), src.value.clone(), src.bounds)
                .with_state(src.state_flags)
                .with_actions(src.actions);
            let new_id = dst.push(new_node);
            id_map.push((src.id, new_id));

            match src.role {
                Role::Button if src.name == "Tile Window" => self.a11y_targets.push((new_id, A11yTarget::WindowTile)),
                Role::Button if src.name == "Expand Window" => self.a11y_targets.push((new_id, A11yTarget::WindowExpand)),
                Role::Button if src.name == "Close Window" => self.a11y_targets.push((new_id, A11yTarget::WindowClose)),
                Role::Tab => {
                    self.a11y_targets.push((new_id, A11yTarget::Tab(tab_idx)));
                    tab_idx += 1;
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_toolbar(
        &mut self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        th: &Theme,
        rect: Rect,
        crumb: &str,
        parent_id: u32,
        a11y: &mut A11yTree,
    ) {
        canvas.blend_rect(Rect::new(rect.x + 1, rect.bottom() - 1, rect.w.saturating_sub(2), 1), th.divider_hairline);
        let tb_id = a11y.push(A11yNode::new(parent_id, Role::Panel, "Toolbar", "", rect));

        let btn_h = 26u32.min(rect.h.saturating_sub(6)).max(16);
        let btn_y = rect.y + ((rect.h as i32 - btn_h as i32) / 2);
        let mut right_x = rect.right() - 12;

        match self.mode {
            ViewMode::Table => {
                // Refresh button (rightmost)
                let ref_w = 72u32;
                if right_x - (ref_w as i32) > rect.x + 120 {
                    let r = Rect::new(right_x - (ref_w as i32), btn_y, ref_w, btn_h);
                    draw_action_button(canvas, atlas, th, r, "Refresh", false, false, self.hovered == Some(A11yTarget::BtnRefresh));
                    self.hits.refresh_btn = r;
                    let id =
                        a11y.push(A11yNode::new(tb_id, Role::Button, "Refresh", "Ctrl+R", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                    self.a11y_targets.push((id, A11yTarget::BtnRefresh));
                    right_x = r.x - 8;
                }

                // New document button
                let new_w = 104u32;
                if right_x - (new_w as i32) > rect.x + 100 {
                    let r = Rect::new(right_x - (new_w as i32), btn_y, new_w, btn_h);
                    draw_action_button(canvas, atlas, th, r, "New (Ctrl+N)", true, false, self.hovered == Some(A11yTarget::BtnNew));
                    self.hits.new_btn = r;
                    let id = a11y
                        .push(A11yNode::new(tb_id, Role::Button, "New Document", "Ctrl+N", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                    self.a11y_targets.push((id, A11yTarget::BtnNew));
                    right_x = r.x - 8;
                }

                // Up button (when nested in a subdirectory)
                if !self.path_segments.is_empty() {
                    let up_w = 44u32;
                    if right_x - (up_w as i32) > rect.x + 80 {
                        let r = Rect::new(right_x - (up_w as i32), btn_y, up_w, btn_h);
                        draw_action_button(canvas, atlas, th, r, "Up", false, false, self.hovered == Some(A11yTarget::BtnUp));
                        self.hits.up_btn = r;
                        let id = a11y.push(
                            A11yNode::new(tb_id, Role::Button, "Parent Directory", "Backspace", r)
                                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
                        );
                        self.a11y_targets.push((id, A11yTarget::BtnUp));
                        right_x = r.x - 8;
                    }
                }
            }
            ViewMode::Editor => {
                // Save (Ctrl+S) button (rightmost)
                let save_w = 108u32;
                if right_x - (save_w as i32) > rect.x + 120 {
                    let r = Rect::new(right_x - (save_w as i32), btn_y, save_w, btn_h);
                    draw_action_button(
                        canvas,
                        atlas,
                        th,
                        r,
                        "Save (Ctrl+S)",
                        !self.revoked,
                        self.revoked,
                        self.hovered == Some(A11yTarget::BtnSave),
                    );
                    self.hits.save_btn = r;
                    let mut node = A11yNode::new(tb_id, Role::Button, "Save", "Ctrl+S", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS);
                    if self.revoked {
                        node = node.with_state(STATE_DISABLED);
                    }
                    let id = a11y.push(node);
                    self.a11y_targets.push((id, A11yTarget::BtnSave));
                    right_x = r.x - 8;
                }

                // Back (Esc) button
                let back_w = 88u32;
                if right_x - (back_w as i32) > rect.x + 100 {
                    let r = Rect::new(right_x - (back_w as i32), btn_y, back_w, btn_h);
                    draw_action_button(canvas, atlas, th, r, "Back (Esc)", false, false, self.hovered == Some(A11yTarget::BtnBack));
                    self.hits.back_btn = r;
                    let id = a11y.push(
                        A11yNode::new(tb_id, Role::Button, "Back", "Esc", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS | ACTION_DISMISS),
                    );
                    self.a11y_targets.push((id, A11yTarget::BtnBack));
                    right_x = r.x - 8;
                }
            }
        }

        // Left-aligned breadcrumb strictly disjoint from right-aligned buttons.
        let crumb_x = rect.x + 16;
        let crumb_max_w = (right_x - crumb_x - 4).max(24) as u32;
        let (_, lh) = measure_text(FontFamily::Sans, 12, Weight::Medium, crumb);
        let crumb_y = rect.y + ((rect.h as i32 - lh as i32) / 2);
        draw_text_truncated(canvas, atlas, crumb_x, crumb_y, crumb_max_w, FontFamily::Sans, 12, Weight::Medium, th.text_secondary, crumb);
        let crumb_rect = Rect::new(crumb_x, rect.y + 4, crumb_max_w, rect.h.saturating_sub(8).max(1));
        a11y.push(A11yNode::new(tb_id, Role::Label, "Location", crumb, crumb_rect));
    }

    #[allow(clippy::too_many_arguments)]
    fn render_revoked_banner(
        &self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        th: &Theme,
        rect: Rect,
        parent_id: u32,
        a11y: &mut A11yTree,
    ) {
        fill_rounded_rect(canvas, rect, 8.0, th.surface_elevated);
        stroke_rounded_rect(canvas, rect, 8.0, 1.0, th.status_danger);

        draw_icon(canvas, Icon::Shield, Rect::new(rect.x + 12, rect.y + 14, 20, 20), th.status_danger);
        let tx = rect.x + 42;
        let max_w = rect.w.saturating_sub(54);
        draw_text_truncated(
            canvas,
            atlas,
            tx,
            rect.y + 8,
            max_w,
            FontFamily::Sans,
            13,
            Weight::SemiBold,
            th.status_danger,
            "Access Revoked",
        );
        draw_text_truncated(
            canvas,
            atlas,
            tx,
            rect.y + 26,
            max_w,
            FontFamily::Sans,
            11,
            Weight::Regular,
            th.text_secondary,
            "Storage capability was revoked by Capability Shield. Re-launch Files to request access.",
        );
        a11y.push(A11yNode::new(parent_id, Role::Badge, "Access Revoked", "Storage capability revoked", rect));
    }

    #[allow(clippy::too_many_arguments)]
    fn render_table(
        &mut self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        th: &Theme,
        rect: Rect,
        focused: bool,
        parent_id: u32,
        a11y: &mut A11yTree,
    ) {
        let table_val = if self.revoked {
            String::from("Access Revoked")
        } else if !self.volume_mounted {
            String::from("No mounted data volume")
        } else {
            format!("{} items · {}", self.entries.len(), self.volume_label)
        };
        let table_id = a11y.push(A11yNode::new(parent_id, Role::Table, self.active_tab_name(), table_val, rect));

        // Column header strip (28 px).
        let col_hdr_h = 28u32.min(rect.h);
        let mod_col_w = 104i32.min((rect.w as i32) / 4);
        let size_col_w = 88i32.min((rect.w as i32) / 5);
        let mod_col_x = rect.right() - 16 - mod_col_w;
        let size_col_x = mod_col_x - 12 - size_col_w;
        let name_col_x = rect.x + 48;

        draw_text(canvas, atlas, name_col_x, rect.y + 7, FontFamily::Sans, 11, Weight::SemiBold, th.text_muted, "NAME");
        draw_text(canvas, atlas, size_col_x, rect.y + 7, FontFamily::Sans, 11, Weight::SemiBold, th.text_muted, "SIZE");
        draw_text(canvas, atlas, mod_col_x, rect.y + 7, FontFamily::Sans, 11, Weight::SemiBold, th.text_muted, "MODIFIED");
        canvas.blend_rect(Rect::new(rect.x + 12, rect.y + (col_hdr_h as i32) - 1, rect.w.saturating_sub(24), 1), th.divider_hairline);

        let rows_top = rect.y + (col_hdr_h as i32) + 4;
        let rows_avail_h = (rect.bottom() - rows_top - 8).max(0) as u32;
        let row_h = 36u32;

        if self.entries.is_empty() {
            let empty_rect = Rect::new(rect.x + 16, rows_top, rect.w.saturating_sub(32).max(1), rows_avail_h.max(1));
            let (headline, subline) = if self.revoked {
                ("Access Revoked", "Directory listing unavailable after capability revocation.")
            } else if !self.volume_mounted {
                ("No mounted data volume", "Press Ctrl+N to draft notes.txt or attach a data volume.")
            } else {
                ("Directory is empty", "Press Ctrl+N to create a new document (notes.txt).")
            };
            let cy = rows_top + (rows_avail_h as i32 / 3).max(12);
            let (hw, _) = measure_text(FontFamily::Sans, 14, Weight::SemiBold, headline);
            let hx = rect.x + ((rect.w as i32 - hw as i32) / 2).max(16);
            draw_text_truncated(
                canvas,
                atlas,
                hx,
                cy,
                rect.w.saturating_sub(32),
                FontFamily::Sans,
                14,
                Weight::SemiBold,
                if self.revoked { th.status_danger } else { th.text_primary },
                headline,
            );
            let (sw, _) = measure_text(FontFamily::Sans, 12, Weight::Regular, subline);
            let sx = rect.x + ((rect.w as i32 - sw as i32) / 2).max(16);
            draw_text_truncated(
                canvas,
                atlas,
                sx,
                cy + 24,
                rect.w.saturating_sub(32),
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                subline,
            );
            a11y.push(A11yNode::new(table_id, Role::Label, headline, subline, empty_rect));
            return;
        }

        let visible_cap = (rows_avail_h / row_h).max(1) as usize;
        if self.selected_row < self.scroll_row {
            self.scroll_row = self.selected_row;
        } else if self.selected_row >= self.scroll_row + visible_cap {
            self.scroll_row = self.selected_row + 1 - visible_cap;
        }

        let name_max_w = (size_col_x - name_col_x - 12).max(40) as u32;
        let end_idx = (self.scroll_row + visible_cap).min(self.entries.len());

        for (vis_idx, idx) in (self.scroll_row..end_idx).enumerate() {
            let entry = &self.entries[idx];
            let ry = rows_top + (vis_idx as i32) * (row_h as i32);
            if ry + (row_h as i32) > rect.bottom() {
                break;
            }
            let rr = Rect::new(rect.x + 8, ry, rect.w.saturating_sub(16), row_h);
            let is_sel = idx == self.selected_row;
            let is_hov = self.hovered == Some(A11yTarget::Row(idx));

            if vis_idx > 0 {
                canvas.blend_rect(Rect::new(rr.x + 8, rr.y, rr.w.saturating_sub(16), 1), th.divider_hairline);
            }
            if is_sel {
                fill_rounded_rect(canvas, Rect::new(rr.x, rr.y + 2, rr.w, rr.h.saturating_sub(4)), 6.0, th.accent_tint);
                fill_rounded_rect(canvas, Rect::new(rr.x + 2, rr.y + 6, 3, rr.h.saturating_sub(12)), 1.5, th.accent_primary);
            } else if is_hov {
                fill_rounded_rect(canvas, Rect::new(rr.x, rr.y + 2, rr.w, rr.h.saturating_sub(4)), 6.0, th.surface_elevated);
            }

            let icon = if entry.is_dir { Icon::Folder } else { Icon::File };
            let icon_col = if entry.is_dir || is_sel { th.accent_primary } else { th.text_secondary };
            draw_icon(canvas, icon, Rect::new(rr.x + 12, rr.y + 9, 18, 18), icon_col);

            let size_str = format_entry_size(entry.size, entry.is_dir);
            draw_text_truncated(
                canvas,
                atlas,
                name_col_x,
                rr.y + 9,
                name_max_w,
                FontFamily::Sans,
                13,
                Weight::Medium,
                th.text_primary,
                &entry.name,
            );
            draw_text_truncated(
                canvas,
                atlas,
                size_col_x,
                rr.y + 10,
                size_col_w.max(24) as u32,
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_secondary,
                &size_str,
            );
            draw_text_truncated(
                canvas,
                atlas,
                mod_col_x,
                rr.y + 10,
                mod_col_w.max(24) as u32,
                FontFamily::Sans,
                12,
                Weight::Regular,
                th.text_muted,
                &entry.modified,
            );

            self.hits.rows.push((idx, rr));

            let mut flags = 0;
            if is_sel {
                flags |= STATE_SELECTED;
                if focused {
                    flags |= STATE_FOCUSED;
                }
            }
            let row_val = format!("{size_str} · {}", entry.modified);
            let row_id = a11y.push(
                A11yNode::new(table_id, Role::Row, entry.name.clone(), row_val, rr)
                    .with_state(flags)
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
            self.a11y_targets.push((row_id, A11yTarget::Row(idx)));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_editor(
        &mut self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        th: &Theme,
        rect: Rect,
        focused: bool,
        parent_id: u32,
        a11y: &mut A11yTree,
    ) {
        let footer_h = 24u32.min(rect.h / 3);
        let pad_top = 8i32;
        let pad_gap = 4i32;
        let ed_h = rect.h.saturating_sub(footer_h + (pad_top as u32) + (pad_gap as u32) + 4).max(20);
        let ed_rect = Rect::new(rect.x + 12, rect.y + pad_top, rect.w.saturating_sub(24).max(20), ed_h);
        self.hits.editor_area = ed_rect;

        fill_rounded_rect(canvas, ed_rect, 4.0, th.surface_elevated);
        let border_col = if focused { th.accent_primary } else { th.divider_hairline };
        stroke_rounded_rect(canvas, ed_rect, 4.0, if focused { 1.5 } else { 1.0 }, border_col);

        let ed_id = a11y.push(
            A11yNode::new(parent_id, Role::TextInput, self.editor.filename.clone(), self.editor.content.clone(), ed_rect)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS | ACTION_DISMISS),
        );
        self.a11y_targets.push((ed_id, A11yTarget::Editor));

        // Monospace text layout (NotoSansMono 13 px / 20 px line height).
        let line_h: i32 = 20;
        let inner = ed_rect.inset(8);
        let gutter_w: i32 = 34;
        let text_x = inner.x + gutter_w + 8;
        let vis_lines = ((inner.h as i32) / line_h).max(1) as usize;
        let (cur_line, cur_col) = self.editor.cursor_line_col();

        if cur_line < self.editor.scroll_lines {
            self.editor.scroll_lines = cur_line;
        } else if cur_line >= self.editor.scroll_lines + vis_lines {
            self.editor.scroll_lines = cur_line + 1 - vis_lines;
        }

        if !inner.is_empty() {
            // Gutter separator hairline.
            canvas.blend_rect(Rect::new(inner.x + gutter_w, inner.y, 1, inner.h), th.divider_hairline);

            let mut clipped = canvas.with_clip(inner);
            let lines: Vec<&str> = self.editor.content.split('\n').collect();
            let start_line = self.editor.scroll_lines;
            let end_line = (start_line + vis_lines).min(lines.len());

            for (vis_idx, line_idx) in (start_line..end_line).enumerate() {
                let ly = inner.y + (vis_idx as i32) * line_h + 2;
                let line_num = format!("{}", line_idx + 1);
                draw_text(&mut clipped, atlas, inner.x + 2, ly, FontFamily::Mono, 11, Weight::Regular, th.text_muted, &line_num);

                let line = lines[line_idx];
                draw_text(&mut clipped, atlas, text_x, ly, FontFamily::Mono, 13, Weight::Regular, th.text_primary, line);

                if line_idx == cur_line && focused {
                    let prefix_end = byte_offset_for_col(line, 0, line.len(), cur_col);
                    let (cw, _) = measure_text(FontFamily::Mono, 13, Weight::Regular, &line[..prefix_end]);
                    let caret_x = text_x + (cw as i32);
                    fill_rounded_rect(&mut clipped, Rect::new(caret_x, ly, 2, 16), 1.0, th.accent_primary);
                }
            }
        }

        // Compact editor footer status bar strictly below `ed_rect`.
        let footer_y = ed_rect.bottom() + pad_gap;
        let footer_avail = (rect.bottom() - footer_y).max(0) as u32;
        if footer_avail >= 12 {
            let footer_rect = Rect::new(rect.x + 12, footer_y, rect.w.saturating_sub(24).max(20), footer_avail.min(footer_h));
            let note = self.editor.save_note.as_deref().unwrap_or(if self.editor.dirty {
                "Unsaved changes · Ctrl+S atomic write & sync"
            } else {
                "Synced · Ctrl+S to commit"
            });
            let status_line = format!("Ln {}, Col {} · {} B · {}", cur_line + 1, cur_col + 1, self.editor.content.len(), note);
            draw_text_truncated(
                canvas,
                atlas,
                footer_rect.x + 2,
                footer_rect.y + 3,
                footer_rect.w.saturating_sub(4),
                FontFamily::Sans,
                11,
                Weight::Regular,
                if self.revoked { th.status_danger } else { th.text_muted },
                &status_line,
            );
            a11y.push(A11yNode::new(parent_id, Role::Label, "Editor Status", status_line, footer_rect));
        }
    }
}

/// Draw a sculpted `6 px`-radius toolbar button with crisp hover feedback.
#[allow(clippy::too_many_arguments)]
fn draw_action_button(
    canvas: &mut Canvas<'_>,
    atlas: &mut GlyphAtlas,
    th: &Theme,
    rect: Rect,
    label: &str,
    primary: bool,
    disabled: bool,
    hovered: bool,
) {
    let (fill, border, fg): (Color, Color, Color) = if disabled {
        (th.surface_elevated, th.divider_hairline, th.text_muted)
    } else if primary && hovered {
        (th.accent_primary, th.accent_primary, if th.kind.is_dark() { th.surface_primary } else { Color::rgb(255, 255, 255) })
    } else if primary {
        (th.accent_tint, th.accent_primary, th.accent_primary)
    } else if hovered {
        (th.accent_tint, th.accent_primary, th.text_primary)
    } else {
        (th.surface_elevated, th.divider_hairline, th.text_primary)
    };
    fill_rounded_rect(canvas, rect, 6.0, fill);
    stroke_rounded_rect(canvas, rect, 6.0, 1.0, border);
    let (tw, th_px) = measure_text(FontFamily::Sans, 11, Weight::Medium, label);
    let tx = rect.x + ((rect.w as i32 - tw as i32) / 2);
    let ty = rect.y + ((rect.h as i32 - th_px as i32) / 2);
    draw_text(canvas, atlas, tx, ty, FontFamily::Sans, 11, Weight::Medium, fg, label);
}

/// Format a directory entry's size into a compact human-readable table label.
pub fn format_entry_size(size: u64, is_dir: bool) -> String {
    if is_dir {
        if size == 0 {
            String::from("Folder")
        } else if size == 1 {
            String::from("1 item")
        } else {
            format!("{size} items")
        }
    } else if size < 1024 {
        format!("{size} B")
    } else if size < 1024 * 1024 {
        let kb = size / 1024;
        let frac = ((size % 1024) * 10) / 1024;
        if frac == 0 { format!("{kb} KB") } else { format!("{kb}.{frac} KB") }
    } else {
        let mb = size / (1024 * 1024);
        let frac = ((size % (1024 * 1024)) * 10) / (1024 * 1024);
        if frac == 0 { format!("{mb} MB") } else { format!("{mb}.{frac} MB") }
    }
}

/// Decode a USB HID keyboard usage (page 7) into an ASCII printable character when
/// a surface event carries `ch == 0`.
pub fn hid_usage_to_ascii(usage: u16, shift: bool) -> Option<char> {
    let ch = match usage {
        0x04..=0x1D => {
            let base = if shift { b'A' } else { b'a' };
            (base + (usage as u8 - 0x04)) as char
        }
        0x1E..=0x27 => {
            const DIGITS: &[u8; 10] = b"1234567890";
            const SHIFTED: &[u8; 10] = b"!@#$%^&*()";
            let i = (usage - 0x1E) as usize;
            (if shift { SHIFTED[i] } else { DIGITS[i] }) as char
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

fn prev_char_boundary(s: &str, mut pos: usize) -> usize {
    if pos == 0 {
        return 0;
    }
    pos -= 1;
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

fn next_char_boundary(s: &str, mut pos: usize) -> usize {
    if pos >= s.len() {
        return s.len();
    }
    pos += 1;
    while pos < s.len() && !s.is_char_boundary(pos) {
        pos += 1;
    }
    pos
}

fn byte_offset_for_col(s: &str, line_start: usize, line_end: usize, col: usize) -> usize {
    let slice = &s[line_start..line_end];
    for (idx, (byte_off, _)) in slice.char_indices().enumerate() {
        if idx == col {
            return line_start + byte_off;
        }
    }
    line_end
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use silica_ui::a11y::{verify_no_sibling_overlap, verify_within_bounds};
    use silica_ui::png::fnv1a_bgra;

    fn sample_entries() -> Vec<FileEntry> {
        vec![
            FileEntry::new("architecture", true, 14, "Today"),
            FileEntry::new("silica-spec.md", false, 49_152, "Dec 9"),
            FileEntry::new("notes.txt", false, 128, "Dec 9"),
            FileEntry::new("manifest.toml", false, 4_300, "Dec 8"),
        ]
    }

    fn verify_entire_a11y_tree(tree: &A11yTree, viewport: Rect) {
        verify_within_bounds(tree, viewport).expect("all a11y nodes must lie within viewport");
        let mut parents = vec![0u32];
        for n in tree.nodes() {
            if !parents.contains(&n.id) {
                parents.push(n.id);
            }
        }
        for p in parents {
            verify_no_sibling_overlap(tree, p).expect("zero sibling overlap for every parent");
        }
    }

    #[test]
    fn tab_switching_via_ctrl_tab_and_pointer_click() {
        let mut state = FilesState::new();
        assert_eq!(state.active_tab(), 0);
        assert_eq!(state.active_tab_name(), "Home Vault");

        // Ctrl+Tab cycles forward through all three horizontal tabs.
        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_TAB, pressed: true, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(1));
        assert_eq!(state.active_tab_name(), "Documents");

        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_TAB, pressed: true, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(2));
        assert_eq!(state.active_tab_name(), "USB Drive");

        // Ctrl+Shift+Tab cycles backward.
        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_TAB, pressed: true, mods: MOD_CTRL | MOD_SHIFT, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(1));

        // Render once so pointer hit targets for tabs are populated.
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        assert_eq!(state.hits().header.tabs.len(), 3);

        // Pointer click on tab 0 ("Home Vault") switches cleanly back to tab 0.
        let tab0 = state.hits().header.tabs[0];
        let (dirty, cmd) = state.handle_event(UiEvent::PointerButton { button: 1, pressed: true, x: tab0.x + 4, y: tab0.y + 4, mods: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(0));
        assert_eq!(state.active_tab(), 0);
    }

    #[test]
    fn row_navigation_editor_typing_dirty_flag_and_save_sync_confirmation() {
        let mut state = FilesState::new();
        state.set_entries(sample_entries(), true, false, "Silica CoW");
        assert_eq!(state.status_pill(), ("Encrypted · Synced", true));
        assert_eq!(state.selected_row(), 0);
        // Directories sort first ("architecture" at row 0).
        assert!(state.entries()[0].is_dir);

        // Press Enter on directory -> emits OpenDir.
        let (_, cmd) = state.handle_event(UiEvent::Key { usage: KEY_ENTER, pressed: true, mods: 0, ch: 0 });
        assert_eq!(cmd, FilesCommand::OpenDir(String::from("architecture")));

        // Navigate down to "notes.txt" (index 2 after alphabetical sort: architecture, manifest.toml, notes.txt, silica-spec.md).
        state.handle_event(UiEvent::Key { usage: KEY_DOWN, pressed: true, mods: 0, ch: 0 });
        state.handle_event(UiEvent::Key { usage: KEY_DOWN, pressed: true, mods: 0, ch: 0 });
        assert_eq!(state.entries()[state.selected_row()].name, "notes.txt");

        // Press Enter on file -> emits LoadFile("notes.txt").
        let (_, cmd) = state.handle_event(UiEvent::Key { usage: KEY_ENTER, pressed: true, mods: 0, ch: 0 });
        assert_eq!(cmd, FilesCommand::LoadFile(String::from("notes.txt")));

        // Open file in editor and verify initial clean state.
        state.open_editor("notes.txt", "Hello");
        assert_eq!(state.mode(), ViewMode::Editor);
        assert!(!state.editor().dirty);
        assert_eq!(state.status_pill(), ("Encrypted · Synced", true));

        // Type " Silica!" + newline + "ok", then backspace once.
        for c in " Silica!".chars() {
            let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: 0, pressed: true, mods: 0, ch: c as u32 });
            assert!(dirty);
            assert_eq!(cmd, FilesCommand::None);
        }
        state.handle_event(UiEvent::Key { usage: KEY_ENTER, pressed: true, mods: 0, ch: 0 });
        state.handle_event(UiEvent::Key { usage: 0x12, pressed: true, mods: 0, ch: 0 }); // 'o' via HID fallback
        state.handle_event(UiEvent::Key { usage: 0x0E, pressed: true, mods: 0, ch: 0 }); // 'k' via HID fallback
        state.handle_event(UiEvent::Key { usage: KEY_BACKSPACE, pressed: true, mods: 0, ch: 0 });

        assert_eq!(state.editor().content, "Hello Silica!\no");
        assert!(state.editor().dirty);
        assert_eq!(state.status_pill(), ("Modified · Ctrl+S", false));

        // Ctrl+S emits SaveDocument with exact filename & bytes.
        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_S, pressed: true, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SaveDocument { name: String::from("notes.txt"), content: String::from("Hello Silica!\no") });

        // Once durable File::sync + Directory::sync completes, mark_saved resets pill to green.
        state.mark_saved();
        assert!(!state.editor().dirty);
        assert_eq!(state.status_pill(), ("Encrypted · Synced", true));

        // Esc returns cleanly to Table view.
        state.handle_event(UiEvent::Key { usage: KEY_ESC, pressed: true, mods: 0, ch: 0 });
        assert_eq!(state.mode(), ViewMode::Table);
    }

    #[test]
    fn mid_run_capability_revocation_transitions_cleanly_without_panicking() {
        let mut state = FilesState::new();
        state.set_entries(sample_entries(), true, false, "Silica CoW");
        state.open_new_document(DEFAULT_NEW_DOC_NAME);
        state.handle_event(UiEvent::Key { usage: 0, pressed: true, mods: 0, ch: 'X' as u32 });
        assert_eq!(state.status_pill(), ("Modified · Ctrl+S", false));

        // Mid-run revocation via Capability Shield.
        state.set_revoked(true);
        assert!(state.is_revoked());
        assert_eq!(state.status_pill(), ("Access Revoked", false));

        // Ctrl+S while revoked does NOT panic and blocks save cleanly.
        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_S, pressed: true, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::None);

        // Render both Editor and Table views while revoked and verify A11y publishes "Access Revoked".
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        let viewport = Rect::new(0, 0, DEFAULT_WIDTH, DEFAULT_HEIGHT);

        {
            let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        verify_entire_a11y_tree(&a11y, viewport);
        assert!(a11y.nodes().iter().any(|n| n.role == Role::Badge && n.name == "Access Revoked"));
        assert!(a11y.nodes().iter().any(|n| n.role == Role::Button && n.name == "Save" && (n.state_flags & STATE_DISABLED) != 0));

        state.close_editor();
        {
            let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut canvas, &mut atlas, ThemeKind::DarkPrism, true, &mut a11y);
        }
        verify_entire_a11y_tree(&a11y, viewport);
        assert!(a11y.nodes().iter().any(|n| n.role == Role::Badge && n.name == "Access Revoked"));
    }

    #[test]
    fn render_both_themes_table_and_editor_a11y_invariants_and_deterministic_hash() {
        let viewport = Rect::new(0, 0, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        let mut atlas = GlyphAtlas::new();

        let mut render_scene = |kind: ThemeKind, editor_mode: bool| -> (u64, A11yTree) {
            let mut state = FilesState::new();
            state.set_entries(sample_entries(), true, false, "Silica CoW");
            if editor_mode {
                state.open_editor("notes.txt", "Silica OS M6\nDurable CoW document\n");
            }
            let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
            let mut a11y = A11yTree::new();
            {
                let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
                state.render(&mut canvas, &mut atlas, kind, true, &mut a11y);
            }
            verify_entire_a11y_tree(&a11y, viewport);
            (fnv1a_bgra(&buf), a11y)
        };

        let (light_tbl_a, a11y_tbl) = render_scene(ThemeKind::DaylightQuartz, false);
        let (light_tbl_b, _) = render_scene(ThemeKind::DaylightQuartz, false);
        assert_eq!(light_tbl_a, light_tbl_b, "Daylight Quartz table render must be deterministic");

        let (dark_tbl_a, _) = render_scene(ThemeKind::DarkPrism, false);
        let (dark_tbl_b, _) = render_scene(ThemeKind::DarkPrism, false);
        assert_eq!(dark_tbl_a, dark_tbl_b, "Dark Prism table render must be deterministic");
        assert_ne!(light_tbl_a, dark_tbl_a, "Light and dark themes must produce distinct pixels");

        // Verify Table view A11y roles.
        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::Window && n.name == "Files"));
        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::TabList));
        assert_eq!(a11y_tbl.nodes().iter().filter(|n| n.role == Role::Tab).count(), 3);
        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::Table));
        assert_eq!(a11y_tbl.nodes().iter().filter(|n| n.role == Role::Row).count(), 4);
        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::Button && n.name == "New Document"));

        let (light_ed_a, a11y_ed) = render_scene(ThemeKind::DaylightQuartz, true);
        let (light_ed_b, _) = render_scene(ThemeKind::DaylightQuartz, true);
        assert_eq!(light_ed_a, light_ed_b, "Daylight Quartz editor render must be deterministic");

        let (dark_ed_a, _) = render_scene(ThemeKind::DarkPrism, true);
        let (dark_ed_b, _) = render_scene(ThemeKind::DarkPrism, true);
        assert_eq!(dark_ed_a, dark_ed_b, "Dark Prism editor render must be deterministic");
        assert_ne!(light_ed_a, dark_ed_a);
        assert_ne!(light_tbl_a, light_ed_a);

        // Verify Editor view A11y roles.
        assert!(a11y_ed.nodes().iter().any(|n| n.role == Role::Window && n.name == "Files"));
        assert!(a11y_ed.nodes().iter().any(|n| n.role == Role::TextInput && n.name == "notes.txt"));
        assert!(a11y_ed.nodes().iter().any(|n| n.role == Role::Button && n.name == "Save"));
        assert!(a11y_ed.nodes().iter().any(|n| n.role == Role::Button && n.name == "Back"));
    }

    #[test]
    fn a11y_perform_actions_and_empty_volume_state() {
        let mut state = FilesState::new();
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        let viewport = Rect::new(0, 0, DEFAULT_WIDTH, DEFAULT_HEIGHT);

        // Render empty unmounted volume state cleanly.
        {
            let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        verify_entire_a11y_tree(&a11y, viewport);
        assert!(a11y.nodes().iter().any(|n| n.role == Role::Label && n.name == "No mounted data volume"));

        // Activate "New Document" button via A11y perform.
        let new_id = a11y.nodes().iter().find(|n| n.role == Role::Button && n.name == "New Document").expect("New button").id;
        let (redraw, cmd) = state.perform_a11y_action(&mut a11y, new_id, Action::Activate).expect("activate New");
        assert!(redraw);
        assert_eq!(cmd, FilesCommand::None);
        assert_eq!(state.mode(), ViewMode::Editor);
        assert_eq!(state.editor().filename, DEFAULT_NEW_DOC_NAME);

        // Re-render in editor mode and activate "Back" via A11y perform.
        {
            let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        let back_id = a11y.nodes().iter().find(|n| n.role == Role::Button && n.name == "Back").expect("Back button").id;
        let (redraw, cmd) = state.perform_a11y_action(&mut a11y, back_id, Action::Activate).expect("activate Back");
        assert!(redraw);
        assert_eq!(cmd, FilesCommand::None);
        assert_eq!(state.mode(), ViewMode::Table);
    }
}
