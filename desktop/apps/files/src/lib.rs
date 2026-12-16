//! Pure `#![no_std]` Files browser, full-featured monospace document editor,
//! scoped document state, real `silica-ui` widgets (`ScrollbarState`,
//! `ButtonState`, `ContextMenuState`), software renderer, and `silica.ui.A11y`
//! tree builder.
//!
//! Kept free of kernel syscalls and `unsafe` so every interaction, layout invariant,
//! revocation transition, and deterministic frame render can be verified directly
//! on the host with `cargo test`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
mod browser;
use browser::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use silica_protocols::ui::events::{CONFIGURE_FOCUSED, MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, UiEvent};
use silica_protocols::ui::surface::Cursor;
use silica_ui::a11y::{
    A11yError, A11yNode, A11yTree, ACTION_ACTIVATE, ACTION_DISMISS, ACTION_FOCUS, Action, Role, STATE_DISABLED, STATE_FOCUSED,
    STATE_SELECTED,
};
use silica_ui::chrome::{WINDOW_HEADER_TABBED_H, WindowHeaderA11yIds, WindowHeaderButton, WindowHeaderHits, WindowHeaderOpts};
use silica_ui::draw::{Icon, draw_icon, fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, char_index_at_x, draw_text, draw_text_truncated, measure_text, x_for_char_index};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::icons::SvgIcon;
use silica_ui::kit::glass;
use silica_ui::tokens::{AccentColor, Color, Theme, ThemeKind};
use silica_ui::widgets::{
    ButtonState, ButtonStyle, ContextMenuEvent, ContextMenuItem, ContextMenuLayout, ContextMenuState, ScrollbarEvent, ScrollbarState,
    draw_context_menu, draw_scrollbar,
};

/// Height of the tabbed frosted-glass window header strip (`34 px` title + `34 px` tabs).
pub const HEADER_HEIGHT: u32 = WINDOW_HEADER_TABBED_H;

/// Default window width in logical pixels.
pub const DEFAULT_WIDTH: u32 = 860;

/// Default window height in logical pixels.
pub const DEFAULT_HEIGHT: u32 = 560;

/// Favorites and drive shortcuts in navigation order.
pub const SCOPE_TABS: [&str; 6] = ["Home", "Documents", "Downloads", "Pictures", "Trash", "External drives"];

/// Default document filename created on `Ctrl+N` / New button when unused.
pub const DEFAULT_NEW_DOC_NAME: &str = "notes.txt";

/// Maximum UTF-8 bytes held in the lightweight built-in document editor.
pub const MAX_DOC_BYTES: usize = 64 * 1024;

/// Maximum inter-click interval for double-click detection (`400 ms`).
pub const DOUBLE_CLICK_NS: u64 = 400_000_000;

/// Editor monospace font size and line height.
const EDITOR_FONT_SIZE: u16 = 13;
const EDITOR_LINE_H: i32 = 20;

pub use silica_ui::keys::hid_usage_to_ascii;
use silica_ui::keys::{
    KEY_A, KEY_BACKSPACE, KEY_C, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_HOME, KEY_KP_ENTER, KEY_LEFT, KEY_N, KEY_PAGE_DOWN,
    KEY_PAGE_UP, KEY_R, KEY_RIGHT, KEY_S, KEY_TAB, KEY_UP, KEY_V, KEY_X,
};

// Context menu item IDs.
const CTX_OPEN: u32 = 1;
const CTX_NEW_FILE: u32 = 2;
const CTX_NEW_FOLDER: u32 = 3;
const CTX_DELETE: u32 = 4;
const CTX_CUT: u32 = 10;
const CTX_COPY: u32 = 11;
const CTX_PASTE: u32 = 12;
const CTX_SELECT_ALL: u32 = 13;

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

/// Pending destructive navigation waiting for user confirmation when the editor has unsaved edits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingDiscard {
    CloseEditor,
    NewDocument,
    SwitchTab(usize),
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
    Ancestor(usize),
    /// Delegate a read grant to the registered document handler.
    LoadFile(String),
    OpenText(String),
    NewText,
    Preview(String),
    Rename(String, String),
    Transfer(String, bool),
    Paste,
    Pick,
    SaveAs,
    ResetDocument,
    /// Write and sync a Text document via the selected file capability.
    SaveDocument {
        name: String,
        content: String,
    },
    /// Create a new subdirectory in the active directory and sync.
    CreateDir(String),
    /// Move the selection to Trash or restore it to Home.
    DeleteEntry(String),
    /// Store UTF-8 text into the focus-gated desktop clipboard (`surface.clipboard_set`).
    ClipboardSet(String),
    /// Request UTF-8 text from the focus-gated desktop clipboard (`surface.clipboard_get`).
    ClipboardGet,
    /// Refresh entries from the active directory / volumes service.
    Refresh,
    /// Request window minimize (`[minimize]` header control).
    WindowMinimize,
    /// Toggle window split tiling (`[split]` header control).
    WindowTile,
    /// Toggle window maximize/restore (`[expand]` header control).
    WindowExpand,
    /// Close the application window (`[x]` header control or compositor Close).
    WindowClose,
}

/// Lightweight monospace UTF-8 document editor buffer, selection, and scroll state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EditorState {
    pub filename: String,
    pub content: String,
    /// Caret byte index in `content`, always on a UTF-8 character boundary.
    pub cursor: usize,
    /// Selection anchor byte index in `content` (selection is `min(cursor, anchor)..max(cursor, anchor)`).
    pub anchor: usize,
    /// `true` when unsaved edits exist since last load or confirmed durable sync.
    pub dirty: bool,
    /// First visible line index for vertical scrolling.
    pub scroll_lines: usize,
    /// Horizontal pixel scroll offset (`>= 0`).
    pub scroll_x: i32,
    /// Non-empty when the loaded file was truncated or binary and must NOT be overwritten.
    pub read_only_reason: Option<String>,
    /// Transient save / durability confirmation or error note.
    pub save_note: Option<String>,
}

impl EditorState {
    /// Open `filename` with writable `content`, placing the cursor at the end cleanly.
    pub fn open(&mut self, filename: impl Into<String>, content: impl Into<String>) {
        self.open_internal(filename, content, None);
    }

    /// Open `filename` in read-only mode with an explicit banner reason (e.g. truncated > 64 KiB or binary NULs).
    pub fn open_read_only(&mut self, filename: impl Into<String>, content: impl Into<String>, reason: impl Into<String>) {
        self.open_internal(filename, content, Some(reason.into()));
    }

    fn open_internal(&mut self, filename: impl Into<String>, content: impl Into<String>, read_only_reason: Option<String>) {
        self.filename = filename.into();
        self.content = content.into();
        let mut ro = read_only_reason;
        if self.content.len() > MAX_DOC_BYTES {
            let mut cut = MAX_DOC_BYTES;
            while cut > 0 && !self.content.is_char_boundary(cut) {
                cut -= 1;
            }
            self.content.truncate(cut);
            if ro.is_none() {
                ro = Some(format!("Read-only: file truncated at {} KiB editor limit", MAX_DOC_BYTES / 1024));
            }
        }
        self.cursor = self.content.len();
        self.anchor = self.cursor;
        self.dirty = false;
        self.scroll_lines = 0;
        self.scroll_x = 0;
        self.read_only_reason = ro;
        self.save_note = None;
    }

    /// Whether editing and saving are permitted for this document.
    #[inline]
    pub const fn is_writable(&self) -> bool {
        self.read_only_reason.is_none()
    }

    /// Return ordered selection byte range `(start, end)` on valid UTF-8 boundaries.
    #[inline]
    pub fn selection_range(&self) -> (usize, usize) {
        let c = self.clamped_byte(self.cursor);
        let a = self.clamped_byte(self.anchor);
        if c <= a { (c, a) } else { (a, c) }
    }

    /// Whether a non-empty text selection is active.
    #[inline]
    pub fn has_selection(&self) -> bool {
        let (s, e) = self.selection_range();
        s != e
    }

    /// Borrow the currently selected text slice.
    #[inline]
    pub fn selected_text(&self) -> &str {
        let (s, e) = self.selection_range();
        &self.content[s..e]
    }

    /// Select all text in the document.
    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.cursor = self.content.len();
    }

    /// Delete the current selection (if writable & non-empty).
    pub fn delete_selection(&mut self) -> bool {
        if !self.is_writable() {
            return false;
        }
        let (s, e) = self.selection_range();
        if s == e {
            return false;
        }
        self.content.drain(s..e);
        self.cursor = s;
        self.anchor = s;
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Insert a printable character or newline at the cursor (replacing any selection).
    pub fn insert_char(&mut self, ch: char) -> bool {
        if !self.is_writable() {
            return false;
        }
        let (s, e) = self.selection_range();
        let new_len = self.content.len().saturating_sub(e - s).saturating_add(ch.len_utf8());
        if new_len > MAX_DOC_BYTES {
            return false;
        }
        if s != e {
            self.content.drain(s..e);
            self.cursor = s;
        }
        let pos = self.clamped_cursor();
        self.content.insert(pos, ch);
        self.cursor = pos + ch.len_utf8();
        self.anchor = self.cursor;
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Insert a string slice (e.g. Tab spaces or pasted text) at the cursor, replacing any selection.
    pub fn insert_str(&mut self, s: &str) -> bool {
        if !self.is_writable() || s.is_empty() {
            return false;
        }
        let (sel_s, sel_e) = self.selection_range();
        let mut clean = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\0' {
                continue;
            }
            if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                clean.push('\n');
            } else if ch == '\n' || ch == '\t' || !ch.is_control() {
                clean.push(ch);
            }
        }
        if clean.is_empty() {
            return false;
        }
        let avail = MAX_DOC_BYTES.saturating_sub(self.content.len().saturating_sub(sel_e - sel_s));
        if clean.len() > avail {
            let mut cut = avail;
            while cut > 0 && !clean.is_char_boundary(cut) {
                cut -= 1;
            }
            clean.truncate(cut);
        }
        if clean.is_empty() {
            return false;
        }
        if sel_s != sel_e {
            self.content.drain(sel_s..sel_e);
            self.cursor = sel_s;
        }
        let pos = self.clamped_cursor();
        self.content.insert_str(pos, &clean);
        self.cursor = pos + clean.len();
        self.anchor = self.cursor;
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Delete the selection or the character immediately before the cursor (`Backspace`).
    pub fn backspace(&mut self) -> bool {
        if !self.is_writable() {
            return false;
        }
        if self.delete_selection() {
            return true;
        }
        let pos = self.clamped_cursor();
        if pos == 0 {
            return false;
        }
        let prev = prev_char_boundary(&self.content, pos);
        self.content.drain(prev..pos);
        self.cursor = prev;
        self.anchor = prev;
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Delete the selection or the character at the cursor (`Delete`).
    pub fn delete(&mut self) -> bool {
        if !self.is_writable() {
            return false;
        }
        if self.delete_selection() {
            return true;
        }
        let pos = self.clamped_cursor();
        if pos >= self.content.len() {
            return false;
        }
        let next = next_char_boundary(&self.content, pos);
        self.content.drain(pos..next);
        self.anchor = self.cursor;
        self.dirty = true;
        self.save_note = None;
        true
    }

    /// Move cursor one character left (extending selection when `extend` is `true`).
    pub fn move_left_sel(&mut self, extend: bool) -> bool {
        if !extend && self.has_selection() {
            let (s, _) = self.selection_range();
            self.cursor = s;
            self.anchor = s;
            return true;
        }
        let pos = self.clamped_cursor();
        if pos == 0 {
            return false;
        }
        self.cursor = prev_char_boundary(&self.content, pos);
        if !extend {
            self.anchor = self.cursor;
        }
        true
    }

    /// Move cursor one character left.
    pub fn move_left(&mut self) -> bool {
        self.move_left_sel(false)
    }

    /// Move cursor one character right (extending selection when `extend` is `true`).
    pub fn move_right_sel(&mut self, extend: bool) -> bool {
        if !extend && self.has_selection() {
            let (_, e) = self.selection_range();
            self.cursor = e;
            self.anchor = e;
            return true;
        }
        let pos = self.clamped_cursor();
        if pos >= self.content.len() {
            return false;
        }
        self.cursor = next_char_boundary(&self.content, pos);
        if !extend {
            self.anchor = self.cursor;
        }
        true
    }

    /// Move cursor one character right.
    pub fn move_right(&mut self) -> bool {
        self.move_right_sel(false)
    }

    /// Move cursor to the start of the current line (`Home`).
    pub fn move_home_sel(&mut self, extend: bool) -> bool {
        let pos = self.clamped_cursor();
        let start = self.content[..pos].rfind('\n').map_or(0, |i| i + 1);
        let changed = start != pos || (!extend && self.anchor != start);
        self.cursor = start;
        if !extend {
            self.anchor = start;
        }
        changed
    }

    /// Move cursor to the end of the current line (`End`).
    pub fn move_end_sel(&mut self, extend: bool) -> bool {
        let pos = self.clamped_cursor();
        let end = self.content[pos..].find('\n').map_or(self.content.len(), |off| pos + off);
        let changed = end != pos || (!extend && self.anchor != end);
        self.cursor = end;
        if !extend {
            self.anchor = end;
        }
        changed
    }

    /// Move cursor to the start of the entire document (`Ctrl+Home`).
    pub fn move_doc_start(&mut self, extend: bool) -> bool {
        let changed = self.cursor != 0 || (!extend && self.anchor != 0);
        self.cursor = 0;
        if !extend {
            self.anchor = 0;
        }
        changed
    }

    /// Move cursor to the end of the entire document (`Ctrl+End`).
    pub fn move_doc_end(&mut self, extend: bool) -> bool {
        let end = self.content.len();
        let changed = self.cursor != end || (!extend && self.anchor != end);
        self.cursor = end;
        if !extend {
            self.anchor = end;
        }
        changed
    }

    /// Move cursor up/down by `delta_lines` preserving character column where possible.
    pub fn move_lines(&mut self, delta_lines: isize, extend: bool) -> bool {
        if delta_lines == 0 {
            return false;
        }
        let (cur_line, cur_col) = self.cursor_line_col();
        let line_ranges = self.line_byte_ranges();
        let target_line = if delta_lines < 0 {
            cur_line.saturating_sub((-delta_lines) as usize)
        } else {
            cur_line.saturating_add(delta_lines as usize).min(line_ranges.len().saturating_sub(1))
        };
        let (ls, le) = line_ranges[target_line];
        let next = byte_offset_for_col(&self.content, ls, le, cur_col);
        let changed = next != self.cursor || (!extend && self.anchor != next);
        self.cursor = next;
        if !extend {
            self.anchor = next;
        }
        changed
    }

    /// Move cursor up one line.
    pub fn move_up(&mut self) -> bool {
        self.move_lines(-1, false)
    }

    /// Move cursor down one line.
    pub fn move_down(&mut self) -> bool {
        self.move_lines(1, false)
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

    /// Total number of logical lines (`>= 1`).
    pub fn line_count(&self) -> usize {
        self.content.bytes().filter(|&b| b == b'\n').count() + 1
    }

    /// Return `(start_byte, end_byte)` (excluding `'\n'`) for every line in `content`.
    pub fn line_byte_ranges(&self) -> Vec<(usize, usize)> {
        let mut ranges = Vec::new();
        let mut start = 0usize;
        for (idx, b) in self.content.bytes().enumerate() {
            if b == b'\n' {
                ranges.push((start, idx));
                start = idx + 1;
            }
        }
        ranges.push((start, self.content.len()));
        ranges
    }

    /// Select the word surrounding byte offset `idx`.
    pub fn select_word_at(&mut self, idx: usize) {
        let len = self.content.len();
        if len == 0 {
            self.anchor = 0;
            self.cursor = 0;
            return;
        }
        let mut pos = self.clamped_byte(idx);
        if pos == len {
            pos = prev_char_boundary(&self.content, len);
        }
        let ch = self.content[pos..].chars().next().unwrap_or(' ');
        let cls = char_word_class(ch);
        let mut start = pos;
        while start > 0 {
            let p = prev_char_boundary(&self.content, start);
            let pch = self.content[p..start].chars().next().unwrap_or(' ');
            if pch == '\n' || char_word_class(pch) != cls {
                break;
            }
            start = p;
        }
        let mut end = next_char_boundary(&self.content, pos);
        while end < len {
            let n = next_char_boundary(&self.content, end);
            let nch = self.content[end..n].chars().next().unwrap_or(' ');
            if nch == '\n' || char_word_class(nch) != cls {
                break;
            }
            end = n;
        }
        self.anchor = start;
        self.cursor = end;
    }

    /// Record that the active buffer has been written and synced.
    pub fn mark_saved(&mut self) {
        self.dirty = false;
        self.save_note = Some(String::from("Saved"));
    }

    fn clamped_byte(&self, idx: usize) -> usize {
        let mut c = idx.min(self.content.len());
        while c > 0 && !self.content.is_char_boundary(c) {
            c -= 1;
        }
        c
    }

    fn clamped_cursor(&self) -> usize {
        self.clamped_byte(self.cursor)
    }
}

#[inline]
fn char_word_class(ch: char) -> u8 {
    if ch.is_alphanumeric() || ch == '_' {
        1
    } else if ch.is_whitespace() {
        0
    } else {
        2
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
    pub banner_save_btn: Rect,
    pub banner_discard_btn: Rect,
    pub editor_area: Rect,
    pub editor_text_rect: Rect,
    pub table_scrollbar: Rect,
    pub editor_scrollbar: Rect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A11yTarget {
    Tool(u32),
    WindowMinimize,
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
    browser: Browser,
    image: Option<silica_png::Image>,
    standalone: bool,
    accent: AccentColor,
    active_tab: usize,
    mode: ViewMode,
    maximized_or_tiled: bool,
    path_segments: Vec<String>,
    entries: Vec<FileEntry>,
    selected_row: usize,
    scroll_row: usize,
    ensure_selection_visible: bool,
    table_scrollbar: ScrollbarState,
    editor: EditorState,
    ensure_cursor_visible: bool,
    editor_scrollbar: ScrollbarState,
    editor_vis_lines: usize,
    editor_dragging: bool,
    last_editor_click: Option<(i32, i32, u64)>,
    last_row_click: Option<(usize, u64)>,
    synthetic_clock_ns: u64,
    pending_discard: Option<PendingDiscard>,
    revoked: bool,
    volume_mounted: bool,
    volume_read_only: bool,
    volume_label: String,
    status_notice: Option<String>,
    hovered_tab: Option<usize>,
    hovered_row: Option<usize>,
    hovered_editor: bool,
    hovered_header_btn: Option<WindowHeaderButton>,
    pressed_header_btn: Option<WindowHeaderButton>,
    up_btn_state: ButtonState,
    new_btn_state: ButtonState,
    refresh_btn_state: ButtonState,
    save_btn_state: ButtonState,
    back_btn_state: ButtonState,
    banner_save_btn_state: ButtonState,
    banner_discard_btn_state: ButtonState,
    context_menu: ContextMenuState,
    context_menu_layout: ContextMenuLayout,
    viewport_rect: Rect,
    hits: FilesHits,
    a11y_targets: Vec<(u32, A11yTarget)>,
}

impl Default for FilesState {
    fn default() -> Self {
        Self::new()
    }
}

impl FilesState {
    /// Create a fresh `FilesState` positioned on the `"Home"` tab in table mode.
    pub fn new() -> Self {
        Self {
            active_tab: 0,
            mode: ViewMode::Table,
            maximized_or_tiled: false,
            path_segments: Vec::new(),
            entries: Vec::new(),
            selected_row: 0,
            scroll_row: 0,
            ensure_selection_visible: false,
            table_scrollbar: ScrollbarState::default(),
            editor: EditorState::default(),
            ensure_cursor_visible: false,
            editor_scrollbar: ScrollbarState::default(),
            editor_vis_lines: 12,
            editor_dragging: false,
            last_editor_click: None,
            last_row_click: None,
            synthetic_clock_ns: 1_000_000_000,
            pending_discard: None,
            revoked: false,
            volume_mounted: false,
            volume_read_only: true,
            volume_label: String::from("No mounted data volume"),
            status_notice: None,
            browser: Browser::default(),
            image: None,
            standalone: false,
            accent: AccentColor::SilicaTeal,
            hovered_tab: None,
            hovered_row: None,
            hovered_editor: false,
            hovered_header_btn: None,
            pressed_header_btn: None,
            up_btn_state: ButtonState::new(),
            new_btn_state: ButtonState::new(),
            refresh_btn_state: ButtonState::new(),
            save_btn_state: ButtonState::new(),
            back_btn_state: ButtonState::new(),
            banner_save_btn_state: ButtonState::new(),
            banner_discard_btn_state: ButtonState::new(),
            context_menu: ContextMenuState::new(),
            context_menu_layout: ContextMenuLayout::default(),
            viewport_rect: Rect::new(0, 0, DEFAULT_WIDTH, DEFAULT_HEIGHT),
            hits: FilesHits::default(),
            a11y_targets: Vec::new(),
        }
    }

    /// Update the live system accent palette used when rendering Files / Text.
    pub fn set_accent(&mut self, accent: AccentColor) -> bool {
        if self.accent == accent {
            return false;
        }
        self.accent = accent;
        true
    }

    /// Current system accent color used when rendering.
    #[inline]
    pub const fn accent(&self) -> AccentColor {
        self.accent
    }

    /// Active horizontal scope tab index (`0..3`).
    #[inline]
    pub const fn active_tab(&self) -> usize {
        self.active_tab
    }

    /// Active horizontal scope tab label (`"Home"`, `"Documents"`, or `"Downloads"`).
    #[inline]
    pub const fn active_tab_name(&self) -> &'static str {
        SCOPE_TABS[self.active_tab]
    }

    /// Current UI mode (`Table` or `Editor`).
    #[inline]
    pub const fn mode(&self) -> ViewMode {
        self.mode
    }

    /// Update maximized/tiled presentation mode (controls 0 px vs 12 px corners & Restore icon).
    pub fn set_maximized_or_tiled(&mut self, val: bool) -> bool {
        if self.maximized_or_tiled == val {
            return false;
        }
        self.maximized_or_tiled = val;
        true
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

    /// Current first visible row index in table mode.
    #[inline]
    pub const fn scroll_row(&self) -> usize {
        self.scroll_row
    }

    /// Table vertical scrollbar widget state.
    #[inline]
    pub const fn table_scrollbar(&self) -> &ScrollbarState {
        &self.table_scrollbar
    }

    /// Editor vertical scrollbar widget state.
    #[inline]
    pub const fn editor_scrollbar(&self) -> &ScrollbarState {
        &self.editor_scrollbar
    }

    /// Whether the right-click context menu is currently open.
    #[inline]
    pub const fn is_context_menu_open(&self) -> bool {
        self.context_menu.open
    }

    /// Whether an unsaved-changes confirmation banner is currently displayed.
    #[inline]
    pub const fn has_pending_discard(&self) -> bool {
        self.pending_discard.is_some()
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

    /// Desired compositor cursor shape for the current hover / drag state.
    pub fn desired_cursor(&self) -> Cursor {
        if self.table_scrollbar.dragging || self.editor_scrollbar.dragging {
            return Cursor::Grabbing;
        }
        if self.context_menu.open {
            if self.context_menu.hovered.is_some() {
                return Cursor::Pointer;
            }
            return Cursor::Default;
        }
        if self.hovered_header_btn.is_some()
            || self.hovered_tab.is_some()
            || self.up_btn_state.hovered
            || self.new_btn_state.hovered
            || self.refresh_btn_state.hovered
            || self.save_btn_state.hovered
            || self.back_btn_state.hovered
            || self.banner_save_btn_state.hovered
            || self.banner_discard_btn_state.hovered
            || self.table_scrollbar.hovered
            || self.editor_scrollbar.hovered
        {
            return Cursor::Pointer;
        }
        match self.mode {
            ViewMode::Table => {
                if self.hovered_row.is_some() {
                    Cursor::Pointer
                } else {
                    Cursor::Default
                }
            }
            ViewMode::Editor => {
                if self.editor_dragging || self.hovered_editor {
                    Cursor::Text
                } else {
                    Cursor::Default
                }
            }
        }
    }

    /// Header status pill text and `is_ok` flag (`true` = green `status_ok` pill).
    /// Local writable folders have no status badge.
    pub const fn status_pill(&self) -> (&'static str, bool) {
        if self.revoked {
            ("Access Revoked", false)
        } else if !self.volume_mounted {
            ("No Volume", false)
        } else if matches!(self.mode, ViewMode::Editor) && !self.editor.is_writable() {
            ("Read-only", false)
        } else if matches!(self.mode, ViewMode::Editor) && self.editor.dirty {
            ("Modified · Ctrl+S", false)
        } else if self.standalone {
            ("Plain text", true)
        } else if self.volume_read_only {
            ("Read-only", false)
        } else {
            ("", false)
        }
    }

    /// Standalone editor. Open and Save As go through the desktop picker.
    pub fn text() -> Self {
        let mut s = Self::new();
        s.volume_mounted = true;
        s.volume_read_only = false;
        s.standalone = true;
        s.open_new_document(DEFAULT_NEW_DOC_NAME);
        s
    }

    /// Human-readable breadcrumb path for the toolbar.
    pub fn breadcrumb(&self) -> String {
        if self.standalone {
            return self.editor.filename.clone();
        }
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

    /// Pick a non-colliding new document filename (`notes.txt`, `notes-2.txt`, `notes-3.txt`, ...).
    pub fn next_available_doc_name(&self) -> String {
        let exists = |cand: &str| self.entries.iter().any(|e| e.name.eq_ignore_ascii_case(cand));
        if !exists(DEFAULT_NEW_DOC_NAME) {
            return String::from(DEFAULT_NEW_DOC_NAME);
        }
        for n in 2u32..1000 {
            let cand = format!("notes-{n}.txt");
            if !exists(&cand) {
                return cand;
            }
        }
        String::from("notes-new.txt")
    }

    /// Pick a non-colliding new folder name (`New Folder`, `New Folder 2`, ...).
    pub fn next_available_folder_name(&self) -> String {
        let exists = |cand: &str| self.entries.iter().any(|e| e.name.eq_ignore_ascii_case(cand));
        if !exists("New Folder") {
            return String::from("New Folder");
        }
        for n in 2u32..1000 {
            let cand = format!("New Folder {n}");
            if !exists(&cand) {
                return cand;
            }
        }
        String::from("New Folder Extra")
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
        let previous = self.selected_row;
        let scroll = self.scroll_row;
        self.browser.all = entries;
        self.filter();
        self.selected_row = previous;
        self.scroll_row = scroll;
        self.volume_mounted = mounted;
        self.volume_read_only = read_only;
        self.volume_label = volume_label.into();
        if self.entries.is_empty() {
            self.selected_row = 0;
            self.scroll_row = 0;
        } else {
            self.selected_row = self.selected_row.min(self.entries.len() - 1);
            self.scroll_row = self.scroll_row.min(self.entries.len().saturating_sub(1));
        }
    }

    /// Record entering a subdirectory `name`.
    pub fn push_dir(&mut self, name: impl Into<String>) {
        self.reset_search();
        self.path_segments.push(name.into());
        self.selected_row = 0;
        self.scroll_row = 0;
        self.ensure_selection_visible = true;
        self.last_row_click = None;
        self.status_notice = None;
    }

    /// Record leaving the current subdirectory back to its parent.
    pub fn pop_dir(&mut self) -> bool {
        self.reset_search();
        let popped = self.path_segments.pop().is_some();
        if popped {
            self.selected_row = 0;
            self.scroll_row = 0;
            self.ensure_selection_visible = true;
            self.last_row_click = None;
            self.status_notice = None;
        }
        popped
    }

    /// Clear subdirectory stack (used when switching tabs or re-mounting).
    pub fn clear_path(&mut self) {
        self.path_segments.clear();
        self.selected_row = 0;
        self.scroll_row = 0;
        self.last_row_click = None;
    }

    /// Transition cleanly into or out of capability-revoked mode without panicking.
    pub fn set_revoked(&mut self, revoked: bool) {
        self.revoked = revoked;
        if revoked {
            self.browser.sheet = None;
            self.volume_mounted = false;
            self.volume_read_only = true;
            self.volume_label = String::from("Access Revoked");
            self.status_notice = Some(String::from("Storage capability revoked by Capability Shield"));
            self.context_menu.close();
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

    /// Open `filename` with writable `content` in the built-in document editor.
    pub fn open_editor(&mut self, filename: impl Into<String>, content: impl Into<String>) {
        self.editor.open(filename, content);
        self.mode = ViewMode::Editor;
        self.ensure_cursor_visible = true;
        self.pending_discard = None;
        self.context_menu.close();
        self.status_notice = None;
    }

    /// Open `filename` in read-only mode (for files truncated at 64 KiB or containing NUL bytes).
    pub fn open_editor_read_only(&mut self, filename: impl Into<String>, content: impl Into<String>, reason: impl Into<String>) {
        self.editor.open_read_only(filename, content, reason);
        self.mode = ViewMode::Editor;
        self.ensure_cursor_visible = true;
        self.pending_discard = None;
        self.context_menu.close();
        self.status_notice = None;
    }

    /// Open a new empty document (`notes.txt` or a caller-provided name) in the built-in editor.
    pub fn open_new_document(&mut self, filename: impl Into<String>) {
        self.editor.open(filename, "");
        self.mode = ViewMode::Editor;
        self.ensure_cursor_visible = true;
        self.pending_discard = None;
        self.context_menu.close();
        self.status_notice = None;
    }

    /// A preview has no save path. Release the pixels on dismissal.
    pub fn preview_png(&mut self, name: &str, image: silica_png::Image) {
        self.open_editor_read_only(name, "", format!("Quick Preview · {} × {}", image.width, image.height));
        self.image = Some(image);
    }

    /// Return from the document editor to the file table view.
    pub fn close_editor(&mut self) {
        self.image = None;
        self.mode = ViewMode::Table;
        self.editor_dragging = false;
        self.pending_discard = None;
        self.context_menu.close();
        self.status_notice = None;
    }

    /// Paste UTF-8 text received from `surface.clipboard_get()` into the editor.
    pub fn paste_text(&mut self, text: &str) -> bool {
        if self.mode == ViewMode::Table && (self.browser.search.focused || self.browser.rename.is_some()) {
            let changed = self.browser.input().insert_text(text);
            if changed && self.browser.rename.is_none() {
                self.filter();
            }
            return changed;
        }
        if self.mode != ViewMode::Editor || !self.editor.is_writable() {
            return false;
        }
        let changed = self.editor.insert_str(text);
        if changed {
            self.ensure_cursor_visible = true;
            self.pending_discard = None;
        }
        changed
    }

    /// Confirm that the active editor document was durably written and synced to storage,
    /// clearing the unsaved change indicator.
    pub fn mark_saved(&mut self) {
        self.editor.mark_saved();
        self.pending_discard = None;
        self.status_notice = None;
        if self.standalone {
            return;
        }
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

    /// Select tab `idx` (`0..3`). Clicking the already-active tab in Table view is a no-op!
    pub fn select_tab(&mut self, idx: usize) -> FilesCommand {
        let clamped = idx % SCOPE_TABS.len();
        if clamped == self.active_tab {
            if self.mode == ViewMode::Table {
                return FilesCommand::None;
            }
            self.close_editor();
            return FilesCommand::None;
        }
        self.reset_search();
        self.image = None;
        self.active_tab = clamped;
        self.mode = ViewMode::Table;
        self.editor_dragging = false;
        self.pending_discard = None;
        self.context_menu.close();
        self.path_segments.clear();
        self.selected_row = 0;
        self.scroll_row = 0;
        self.last_row_click = None;
        self.status_notice = None;
        FilesCommand::SwitchTab(clamped)
    }

    /// Guard a navigation that would discard unsaved edits in Editor mode.
    fn request_or_confirm_discard(&mut self, action: PendingDiscard) -> (bool, FilesCommand) {
        if self.mode == ViewMode::Editor && self.editor.dirty {
            if self.pending_discard == Some(action) {
                self.pending_discard = None;
                return self.execute_discard(action);
            }
            self.pending_discard = Some(action);
            return (true, FilesCommand::None);
        }
        self.execute_discard(action)
    }

    fn execute_discard(&mut self, action: PendingDiscard) -> (bool, FilesCommand) {
        match action {
            PendingDiscard::CloseEditor => {
                if self.standalone {
                    return (true, FilesCommand::Pick);
                }
                self.close_editor();
                (true, FilesCommand::None)
            }
            PendingDiscard::NewDocument => {
                if self.mode == ViewMode::Table || !self.standalone {
                    return (true, FilesCommand::NewText);
                }
                let name = self.next_available_doc_name();
                self.open_new_document(name);
                (true, FilesCommand::ResetDocument)
            }
            PendingDiscard::SwitchTab(idx) => {
                let cmd = self.select_tab(idx);
                (cmd != FilesCommand::None || self.mode == ViewMode::Table, cmd)
            }
        }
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
        if !self.editor.is_writable() {
            self.set_notice(self.editor.read_only_reason.clone());
            return (true, FilesCommand::None);
        }
        let name = if self.editor.filename.is_empty() { self.next_available_doc_name() } else { self.editor.filename.clone() };
        (true, FilesCommand::SaveDocument { name, content: self.editor.content.clone() })
    }

    fn build_context_menu_items(&self) -> Vec<ContextMenuItem<'static>> {
        match self.mode {
            ViewMode::Table => {
                let has_row = self.selected_row < self.entries.len();
                let file = self.entries.get(self.selected_row).is_some_and(|e| !e.is_dir);
                let can_write = !self.revoked && self.volume_mounted && !self.volume_read_only;
                alloc::vec![
                    ContextMenuItem {
                        id: CTX_OPEN,
                        label: "Open",
                        shortcut: "Enter",
                        enabled: has_row && !self.revoked,
                        separator_after: false
                    },
                    ContextMenuItem { id: OPEN_WITH, label: "Open With…", shortcut: "Ctrl+O", enabled: file, separator_after: false },
                    ContextMenuItem { id: PREVIEW, label: "Quick Preview", shortcut: "Space", enabled: file, separator_after: false },
                    ContextMenuItem { id: INFO, label: "Get Info", shortcut: "Ctrl+I", enabled: has_row, separator_after: true },
                    ContextMenuItem { id: RENAME, label: "Rename", shortcut: "F2", enabled: has_row && can_write, separator_after: false },
                    ContextMenuItem {
                        id: CTX_COPY,
                        label: "Copy",
                        shortcut: "Ctrl+C",
                        enabled: has_row && !self.drives_root(),
                        separator_after: false
                    },
                    ContextMenuItem {
                        id: CTX_CUT,
                        label: "Cut",
                        shortcut: "Ctrl+X",
                        enabled: has_row && can_write,
                        separator_after: false
                    },
                    ContextMenuItem { id: CTX_PASTE, label: "Paste", shortcut: "Ctrl+V", enabled: can_write, separator_after: true },
                    ContextMenuItem {
                        id: CTX_NEW_FILE,
                        label: "New Text Document",
                        shortcut: "Ctrl+N",
                        enabled: !self.revoked,
                        separator_after: false
                    },
                    ContextMenuItem { id: CTX_NEW_FOLDER, label: "New Folder", shortcut: "", enabled: can_write, separator_after: true },
                    ContextMenuItem {
                        id: CTX_DELETE,
                        label: if self.active_tab == 4 { "Move to Home" } else { "Move to Trash" },
                        shortcut: "Del",
                        enabled: has_row && can_write,
                        separator_after: false
                    },
                ]
            }
            ViewMode::Editor => {
                let has_sel = self.editor.has_selection();
                let writable = self.editor.is_writable();
                alloc::vec![
                    ContextMenuItem { id: CTX_CUT, label: "Cut", shortcut: "Ctrl+X", enabled: has_sel && writable, separator_after: false },
                    ContextMenuItem { id: CTX_COPY, label: "Copy", shortcut: "Ctrl+C", enabled: has_sel, separator_after: false },
                    ContextMenuItem { id: CTX_PASTE, label: "Paste", shortcut: "Ctrl+V", enabled: writable, separator_after: true },
                    ContextMenuItem {
                        id: CTX_SELECT_ALL,
                        label: "Select All",
                        shortcut: "Ctrl+A",
                        enabled: !self.editor.content.is_empty(),
                        separator_after: false,
                    },
                ]
            }
        }
    }

    fn execute_context_menu_action(&mut self, id: u32) -> (bool, FilesCommand) {
        if self.mode == ViewMode::Table && id >= CTX_CUT {
            return self.browser_action(id);
        }
        match id {
            CTX_OPEN => self.activate_selected_row(),
            CTX_NEW_FILE => self.request_or_confirm_discard(PendingDiscard::NewDocument),
            CTX_NEW_FOLDER => {
                let name = self.next_available_folder_name();
                (true, FilesCommand::CreateDir(name))
            }
            CTX_DELETE => {
                if let Some(entry) = self.entries.get(self.selected_row).cloned() {
                    (true, FilesCommand::DeleteEntry(entry.name))
                } else {
                    (false, FilesCommand::None)
                }
            }
            CTX_CUT => {
                if self.editor.has_selection() && self.editor.is_writable() {
                    let cut = String::from(self.editor.selected_text());
                    self.editor.delete_selection();
                    self.ensure_cursor_visible = true;
                    (true, FilesCommand::ClipboardSet(cut))
                } else {
                    (false, FilesCommand::None)
                }
            }
            CTX_COPY => {
                if self.editor.has_selection() {
                    let copied = String::from(self.editor.selected_text());
                    (false, FilesCommand::ClipboardSet(copied))
                } else {
                    (false, FilesCommand::None)
                }
            }
            CTX_PASTE => {
                if self.editor.is_writable() {
                    (false, FilesCommand::ClipboardGet)
                } else {
                    (false, FilesCommand::None)
                }
            }
            CTX_SELECT_ALL => {
                self.editor.select_all();
                (true, FilesCommand::None)
            }
            _ => (false, FilesCommand::None),
        }
    }

    /// Handle one decoded [`UiEvent`] with a fallback non-double-click synthetic timestamp.
    pub fn handle_event(&mut self, ev: UiEvent) -> (bool, FilesCommand) {
        self.synthetic_clock_ns = self.synthetic_clock_ns.saturating_add(DOUBLE_CLICK_NS + 100_000_000);
        let ts = self.synthetic_clock_ns;
        self.handle_event_at(ev, ts)
    }

    /// Handle one decoded [`UiEvent`] at monotonic timestamp `now_ns` (enables accurate 400 ms double-click).
    pub fn handle_event_at(&mut self, ev: UiEvent, now_ns: u64) -> (bool, FilesCommand) {
        if self.browser.sheet.is_some() {
            return self.sheet_event(ev);
        }
        match ev {
            UiEvent::Key { usage, pressed: true, mods, ch, .. } => self.handle_key(usage, mods, ch),
            UiEvent::Text { .. } => {
                if let Some(s) = ev.text_str() {
                    let mut dirty = false;
                    for c in s.chars() {
                        if !c.is_control() {
                            let (d, _) = self.handle_key(0, 0, c as u32);
                            dirty |= d;
                        }
                    }
                    return (dirty, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            UiEvent::PointerMove { x, y, .. } => self.handle_pointer_move(x, y),
            UiEvent::PointerButton { button: 1, pressed: true, x, y, mods } => self.handle_left_down(x, y, now_ns, mods),
            UiEvent::PointerButton { button: 1, pressed: false, x, y, .. } => self.handle_left_up(x, y),
            UiEvent::PointerButton { button: 2, pressed: true, x, y, .. } => self.handle_right_down(x, y),
            UiEvent::PointerWheel { dy, .. } => self.handle_wheel(dy),
            UiEvent::PointerLeave => (self.clear_hovers(), FilesCommand::None),
            UiEvent::Configure { flags, .. } if flags & CONFIGURE_FOCUSED == 0 => {
                self.context_menu.close();
                self.editor_dragging = false;
                (self.clear_hovers(), FilesCommand::None)
            }
            UiEvent::Close => (false, FilesCommand::WindowClose),
            _ => (false, FilesCommand::None),
        }
    }

    fn clear_hovers(&mut self) -> bool {
        let mut dirty = false;
        if self.hovered_tab.take().is_some() {
            dirty = true;
        }
        if self.hovered_row.take().is_some() {
            dirty = true;
        }
        if self.hovered_editor {
            self.hovered_editor = false;
            dirty = true;
        }
        if self.hovered_header_btn.take().is_some() {
            dirty = true;
        }
        if self.table_scrollbar.hovered {
            self.table_scrollbar.pointer_leave();
            dirty = true;
        }
        if self.editor_scrollbar.hovered {
            self.editor_scrollbar.pointer_leave();
            dirty = true;
        }
        dirty |= self.up_btn_state.pointer_leave();
        dirty |= self.new_btn_state.pointer_leave();
        dirty |= self.refresh_btn_state.pointer_leave();
        dirty |= self.save_btn_state.pointer_leave();
        dirty |= self.back_btn_state.pointer_leave();
        dirty |= self.banner_save_btn_state.pointer_leave();
        dirty |= self.banner_discard_btn_state.pointer_leave();
        dirty
    }

    fn header_btn_at(&self, x: i32, y: i32) -> Option<WindowHeaderButton> {
        if self.hits.header.minimize.contains(x, y) {
            Some(WindowHeaderButton::Minimize)
        } else if self.hits.header.split.contains(x, y) {
            Some(WindowHeaderButton::Split)
        } else if self.hits.header.expand.contains(x, y) {
            Some(WindowHeaderButton::Expand)
        } else if self.hits.header.close.contains(x, y) {
            Some(WindowHeaderButton::Close)
        } else {
            None
        }
    }

    fn editor_byte_at(&self, x: i32, y: i32) -> usize {
        let tr = self.hits.editor_text_rect;
        if tr.is_empty() {
            return self.editor.cursor;
        }
        let ranges = self.editor.line_byte_ranges();
        let rel_row = if y < tr.y { 0usize } else { ((y - tr.y) / EDITOR_LINE_H) as usize };
        let line_idx = self.editor.scroll_lines.saturating_add(rel_row).min(ranges.len().saturating_sub(1));
        let (ls, le) = ranges[line_idx];
        let line = &self.editor.content[ls..le];
        let rel_x = x - tr.x + self.editor.scroll_x;
        let col_byte = char_index_at_x(FontFamily::Mono, EDITOR_FONT_SIZE, Weight::Regular, line, rel_x);
        ls + col_byte
    }

    fn handle_key(&mut self, usage: u16, mods: u8, ch: u32) -> (bool, FilesCommand) {
        if self.context_menu.open {
            let items = self.build_context_menu_items();
            match self.context_menu.handle_key(usage, &items) {
                ContextMenuEvent::Triggered(id) => return self.execute_context_menu_action(id),
                ContextMenuEvent::Dismissed => return (true, FilesCommand::None),
                ContextMenuEvent::None => return (true, FilesCommand::None),
            }
        }

        let ctrl = (mods & MOD_CTRL) != 0;
        let shift = (mods & MOD_SHIFT) != 0;
        let alt_or_super = (mods & (MOD_ALT | MOD_SUPER)) != 0;

        if self.mode == ViewMode::Table
            && !alt_or_super
            && let Some(result) = self.browser_key(usage, ch, mods)
        {
            return result;
        }
        if self.standalone {
            if ctrl && usage == KEY_TAB || usage == KEY_ESC {
                return (false, FilesCommand::None);
            }
            if ctrl && usage == 0x12 {
                return self.request_or_confirm_discard(PendingDiscard::CloseEditor);
            }
            if ctrl && shift && usage == KEY_S {
                return (true, FilesCommand::SaveAs);
            }
        }
        // Global Ctrl shortcuts.
        if ctrl && !alt_or_super {
            if usage == KEY_TAB {
                let next = if shift {
                    (self.active_tab + SCOPE_TABS.len() - 1) % SCOPE_TABS.len()
                } else {
                    (self.active_tab + 1) % SCOPE_TABS.len()
                };
                return self.request_or_confirm_discard(PendingDiscard::SwitchTab(next));
            }
            if usage == KEY_S || ch == b's' as u32 || ch == b'S' as u32 || ch == 0x13 {
                return self.request_save();
            }
            if usage == KEY_N || ch == b'n' as u32 || ch == b'N' as u32 || ch == 0x0E {
                return self.request_or_confirm_discard(PendingDiscard::NewDocument);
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
                    self.ensure_selection_visible = true;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_DOWN => {
                if !self.entries.is_empty() && self.selected_row + 1 < self.entries.len() {
                    self.selected_row += 1;
                    self.ensure_selection_visible = true;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_HOME => {
                if self.selected_row != 0 {
                    self.selected_row = 0;
                    self.scroll_row = 0;
                    self.ensure_selection_visible = true;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_END => {
                let last = self.entries.len().saturating_sub(1);
                if self.selected_row != last {
                    self.selected_row = last;
                    self.ensure_selection_visible = true;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_PAGE_UP => {
                let next = self.selected_row.saturating_sub(8);
                if next != self.selected_row {
                    self.selected_row = next;
                    self.ensure_selection_visible = true;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            KEY_PAGE_DOWN => {
                let last = self.entries.len().saturating_sub(1);
                let next = self.selected_row.saturating_add(8).min(last);
                if next != self.selected_row {
                    self.selected_row = next;
                    self.ensure_selection_visible = true;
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
            KEY_DELETE => {
                if !self.revoked
                    && self.volume_mounted
                    && !self.volume_read_only
                    && let Some(entry) = self.entries.get(self.selected_row).cloned()
                {
                    return (true, FilesCommand::DeleteEntry(entry.name));
                }
                (false, FilesCommand::None)
            }
            _ => (false, FilesCommand::None),
        }
    }

    fn handle_editor_key(&mut self, usage: u16, mods: u8, ch: u32) -> (bool, FilesCommand) {
        let ctrl = (mods & MOD_CTRL) != 0;
        let shift = (mods & MOD_SHIFT) != 0;
        let alt_or_super = (mods & (MOD_ALT | MOD_SUPER)) != 0;

        if alt_or_super {
            return (false, FilesCommand::None);
        }

        // Ctrl editor shortcuts: Ctrl+A, Ctrl+C, Ctrl+X, Ctrl+V, Ctrl+Home, Ctrl+End
        if ctrl {
            match usage {
                KEY_A => {
                    self.editor.select_all();
                    return (true, FilesCommand::None);
                }
                KEY_C => {
                    if self.editor.has_selection() {
                        return (false, FilesCommand::ClipboardSet(String::from(self.editor.selected_text())));
                    }
                    return (false, FilesCommand::None);
                }
                KEY_X => {
                    if self.editor.has_selection() && self.editor.is_writable() {
                        let cut = String::from(self.editor.selected_text());
                        self.editor.delete_selection();
                        self.ensure_cursor_visible = true;
                        self.pending_discard = None;
                        return (true, FilesCommand::ClipboardSet(cut));
                    }
                    return (false, FilesCommand::None);
                }
                KEY_V => {
                    if self.editor.is_writable() {
                        return (false, FilesCommand::ClipboardGet);
                    }
                    return (false, FilesCommand::None);
                }
                KEY_HOME => {
                    let changed = self.editor.move_doc_start(shift);
                    if changed {
                        self.ensure_cursor_visible = true;
                    }
                    return (changed, FilesCommand::None);
                }
                KEY_END => {
                    let changed = self.editor.move_doc_end(shift);
                    if changed {
                        self.ensure_cursor_visible = true;
                    }
                    return (changed, FilesCommand::None);
                }
                _ => return (false, FilesCommand::None),
            }
        }

        match usage {
            KEY_ESC => self.request_or_confirm_discard(PendingDiscard::CloseEditor),
            KEY_ENTER | KEY_KP_ENTER => {
                let changed = self.editor.insert_char('\n');
                if changed {
                    self.ensure_cursor_visible = true;
                    self.pending_discard = None;
                }
                (changed, FilesCommand::None)
            }
            KEY_BACKSPACE => {
                let changed = self.editor.backspace();
                if changed {
                    self.ensure_cursor_visible = true;
                    self.pending_discard = None;
                }
                (changed, FilesCommand::None)
            }
            KEY_DELETE => {
                let changed = self.editor.delete();
                if changed {
                    self.ensure_cursor_visible = true;
                    self.pending_discard = None;
                }
                (changed, FilesCommand::None)
            }
            KEY_LEFT => {
                let changed = self.editor.move_left_sel(shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_RIGHT => {
                let changed = self.editor.move_right_sel(shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_UP => {
                let changed = self.editor.move_lines(-1, shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_DOWN => {
                let changed = self.editor.move_lines(1, shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_PAGE_UP => {
                let step = self.editor_vis_lines.max(1) as isize;
                let changed = self.editor.move_lines(-step, shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_PAGE_DOWN => {
                let step = self.editor_vis_lines.max(1) as isize;
                let changed = self.editor.move_lines(step, shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_HOME => {
                let changed = self.editor.move_home_sel(shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_END => {
                let changed = self.editor.move_end_sel(shift);
                if changed {
                    self.ensure_cursor_visible = true;
                }
                (changed, FilesCommand::None)
            }
            KEY_TAB => {
                let changed = self.editor.insert_str("  ");
                if changed {
                    self.ensure_cursor_visible = true;
                    self.pending_discard = None;
                }
                (changed, FilesCommand::None)
            }
            _ => {
                let scalar = if ch == b'\r' as u32 || ch == b'\n' as u32 {
                    Some('\n')
                } else if ch == 0x08 || ch == 0x7F {
                    let changed = self.editor.backspace();
                    if changed {
                        self.ensure_cursor_visible = true;
                        self.pending_discard = None;
                    }
                    return (changed, FilesCommand::None);
                } else if ch >= 0x20 && ch != 0x7F {
                    char::from_u32(ch)
                } else {
                    hid_usage_to_ascii(usage, shift)
                };
                if let Some(c) = scalar {
                    let changed = self.editor.insert_char(c);
                    if changed {
                        self.ensure_cursor_visible = true;
                        self.pending_discard = None;
                    }
                    (changed, FilesCommand::None)
                } else {
                    (false, FilesCommand::None)
                }
            }
        }
    }

    fn handle_pointer_move(&mut self, x: i32, y: i32) -> (bool, FilesCommand) {
        if self.context_menu.open {
            let items = self.build_context_menu_items();
            let changed = self.context_menu.pointer_move(x, y, &self.context_menu_layout, &items);
            return (changed, FilesCommand::None);
        }

        // Active scrollbar drags
        if self.mode == ViewMode::Table && self.table_scrollbar.dragging {
            if let ScrollbarEvent::Scrolled(off) = self.table_scrollbar.pointer_move(x, y, self.hits.table_scrollbar) {
                self.scroll_row = off as usize;
                self.ensure_selection_visible = false;
                return (true, FilesCommand::None);
            }
            return (false, FilesCommand::None);
        }
        if self.mode == ViewMode::Editor && self.editor_scrollbar.dragging {
            if let ScrollbarEvent::Scrolled(off) = self.editor_scrollbar.pointer_move(x, y, self.hits.editor_scrollbar) {
                self.editor.scroll_lines = off as usize;
                self.ensure_cursor_visible = false;
                return (true, FilesCommand::None);
            }
            return (false, FilesCommand::None);
        }

        // Active editor drag selection
        if self.mode == ViewMode::Editor && self.editor_dragging {
            let next_cur = self.editor_byte_at(x, y);
            if next_cur != self.editor.cursor {
                self.editor.cursor = next_cur;
                self.ensure_cursor_visible = true;
                return (true, FilesCommand::None);
            }
            return (false, FilesCommand::None);
        }

        let mut dirty = false;

        let next_hdr = self.header_btn_at(x, y);
        if next_hdr != self.hovered_header_btn {
            self.hovered_header_btn = next_hdr;
            dirty = true;
        }

        let next_tab = self.hits.header.tabs.iter().enumerate().find(|(_, r)| r.contains(x, y)).map(|(i, _)| i);
        if next_tab != self.hovered_tab {
            self.hovered_tab = next_tab;
            dirty = true;
        }

        match self.mode {
            ViewMode::Table => {
                dirty |= self.up_btn_state.pointer_move(x, y, self.hits.up_btn);
                dirty |= self.new_btn_state.pointer_move(x, y, self.hits.new_btn);
                dirty |= self.refresh_btn_state.pointer_move(x, y, self.hits.refresh_btn);
                if self.table_scrollbar.is_visible() {
                    let prev = self.table_scrollbar.hovered;
                    let _ = self.table_scrollbar.pointer_move(x, y, self.hits.table_scrollbar);
                    if prev != self.table_scrollbar.hovered {
                        dirty = true;
                    }
                }
                let next_row = self.hits.rows.iter().find(|(_, r)| r.contains(x, y)).map(|&(idx, _)| idx);
                if next_row != self.hovered_row {
                    self.hovered_row = next_row;
                    dirty = true;
                }
                self.hovered_editor = false;
            }
            ViewMode::Editor => {
                let save_enabled = !self.revoked && self.editor.is_writable();
                if save_enabled {
                    dirty |= self.save_btn_state.pointer_move(x, y, self.hits.save_btn);
                } else {
                    dirty |= self.save_btn_state.pointer_leave();
                }
                dirty |= self.back_btn_state.pointer_move(x, y, self.hits.back_btn);
                if self.pending_discard.is_some() {
                    dirty |= self.banner_save_btn_state.pointer_move(x, y, self.hits.banner_save_btn);
                    dirty |= self.banner_discard_btn_state.pointer_move(x, y, self.hits.banner_discard_btn);
                }
                if self.editor_scrollbar.is_visible() {
                    let prev = self.editor_scrollbar.hovered;
                    let _ = self.editor_scrollbar.pointer_move(x, y, self.hits.editor_scrollbar);
                    if prev != self.editor_scrollbar.hovered {
                        dirty = true;
                    }
                }
                let next_ed_hov = self.hits.editor_area.contains(x, y) && !self.hits.editor_scrollbar.contains(x, y);
                if next_ed_hov != self.hovered_editor {
                    self.hovered_editor = next_ed_hov;
                    dirty = true;
                }
                self.hovered_row = None;
            }
        }

        (dirty, FilesCommand::None)
    }

    fn handle_left_down(&mut self, x: i32, y: i32, now_ns: u64, mods: u8) -> (bool, FilesCommand) {
        if self.context_menu.open {
            let items = self.build_context_menu_items();
            match self.context_menu.pointer_down(x, y, &self.context_menu_layout, &items) {
                ContextMenuEvent::Triggered(id) => return self.execute_context_menu_action(id),
                ContextMenuEvent::Dismissed => return (true, FilesCommand::None),
                ContextMenuEvent::None => return (false, FilesCommand::None),
            }
        }

        if let Some(&(_, id)) = self.browser.tools.iter().find(|(r, _)| r.contains(x, y)) {
            if id == SEARCH || id == RENAME {
                let inner = self.browser.input_rect;
                let action = self.browser_action(id);
                self.browser.input().pointer_down(
                    x,
                    y,
                    Rect::new(inner.x - silica_ui::widgets::TextInputState::TEXT_PAD_X, inner.y, inner.w + 16, inner.h),
                    now_ns,
                    mods,
                );
                return action;
            }
            return self.browser_action(id);
        }
        self.browser.search.focused = false;
        self.browser.rename = None;
        self.status_notice = None;
        // Window header buttons (press-capture-release-inside)
        if let Some(btn) = self.header_btn_at(x, y) {
            self.pressed_header_btn = Some(btn);
            self.hovered_header_btn = Some(btn);
            return (true, FilesCommand::None);
        }

        // Scope tabs
        for (idx, tab_rect) in self.hits.header.tabs.iter().enumerate() {
            if tab_rect.contains(x, y) {
                if idx == self.active_tab && self.mode == ViewMode::Table {
                    return (false, FilesCommand::None);
                }
                return self.request_or_confirm_discard(PendingDiscard::SwitchTab(idx));
            }
        }

        match self.mode {
            ViewMode::Table => {
                if !self.path_segments.is_empty() && self.up_btn_state.pointer_down(x, y, self.hits.up_btn) {
                    return (true, FilesCommand::None);
                }
                if self.new_btn_state.pointer_down(x, y, self.hits.new_btn) {
                    return (true, FilesCommand::None);
                }
                if self.refresh_btn_state.pointer_down(x, y, self.hits.refresh_btn) {
                    return (true, FilesCommand::None);
                }
                if self.table_scrollbar.is_visible() && self.hits.table_scrollbar.contains(x, y) {
                    if let ScrollbarEvent::Scrolled(off) = self.table_scrollbar.pointer_down(x, y, self.hits.table_scrollbar) {
                        self.scroll_row = off as usize;
                        self.ensure_selection_visible = false;
                    }
                    return (true, FilesCommand::None);
                }
                let hit_row = self.hits.rows.iter().find(|(_, r)| r.contains(x, y)).map(|&(idx, _)| idx);
                if let Some(idx) = hit_row {
                    let is_double = self
                        .last_row_click
                        .is_some_and(|(prev_idx, prev_ns)| prev_idx == idx && now_ns.saturating_sub(prev_ns) <= DOUBLE_CLICK_NS);
                    self.selected_row = idx;
                    if is_double {
                        self.last_row_click = None;
                        return self.activate_selected_row();
                    }
                    self.last_row_click = Some((idx, now_ns));
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
            ViewMode::Editor => {
                if self.pending_discard.is_some() {
                    if self.banner_save_btn_state.pointer_down(x, y, self.hits.banner_save_btn) {
                        return (true, FilesCommand::None);
                    }
                    if self.banner_discard_btn_state.pointer_down(x, y, self.hits.banner_discard_btn) {
                        return (true, FilesCommand::None);
                    }
                }
                if !self.revoked && self.editor.is_writable() && self.save_btn_state.pointer_down(x, y, self.hits.save_btn) {
                    return (true, FilesCommand::None);
                }
                if self.back_btn_state.pointer_down(x, y, self.hits.back_btn) {
                    return (true, FilesCommand::None);
                }
                if self.editor_scrollbar.is_visible() && self.hits.editor_scrollbar.contains(x, y) {
                    if let ScrollbarEvent::Scrolled(off) = self.editor_scrollbar.pointer_down(x, y, self.hits.editor_scrollbar) {
                        self.editor.scroll_lines = off as usize;
                        self.ensure_cursor_visible = false;
                    }
                    return (true, FilesCommand::None);
                }
                if self.hits.editor_area.contains(x, y) {
                    let byte_pos = self.editor_byte_at(x, y);
                    let is_double = self.last_editor_click.is_some_and(|(lx, ly, lt)| {
                        now_ns.saturating_sub(lt) <= DOUBLE_CLICK_NS && (x - lx).abs() <= 6 && (y - ly).abs() <= 6
                    });
                    if is_double {
                        self.last_editor_click = None;
                        self.editor.select_word_at(byte_pos);
                        self.editor_dragging = false;
                    } else {
                        self.last_editor_click = Some((x, y, now_ns));
                        self.editor.cursor = byte_pos;
                        if (mods & MOD_SHIFT) == 0 {
                            self.editor.anchor = byte_pos;
                        }
                        self.editor_dragging = true;
                    }
                    self.ensure_cursor_visible = true;
                    return (true, FilesCommand::None);
                }
                (false, FilesCommand::None)
            }
        }
    }

    fn handle_left_up(&mut self, x: i32, y: i32) -> (bool, FilesCommand) {
        if self.table_scrollbar.dragging {
            self.table_scrollbar.pointer_up(x, y, self.hits.table_scrollbar);
            return (true, FilesCommand::None);
        }
        if self.editor_scrollbar.dragging {
            self.editor_scrollbar.pointer_up(x, y, self.hits.editor_scrollbar);
            return (true, FilesCommand::None);
        }
        if self.editor_dragging {
            self.editor_dragging = false;
            return (false, FilesCommand::None);
        }

        if let Some(pressed) = self.pressed_header_btn.take() {
            let hit = self.header_btn_at(x, y);
            self.hovered_header_btn = hit;
            if hit == Some(pressed) {
                let cmd = match pressed {
                    WindowHeaderButton::Minimize => FilesCommand::WindowMinimize,
                    WindowHeaderButton::Split => FilesCommand::WindowTile,
                    WindowHeaderButton::Expand => FilesCommand::WindowExpand,
                    WindowHeaderButton::Close => FilesCommand::WindowClose,
                };
                return (true, cmd);
            }
            return (true, FilesCommand::None);
        }

        match self.mode {
            ViewMode::Table => {
                let any_armed = self.up_btn_state.pressed || self.new_btn_state.pressed || self.refresh_btn_state.pressed;
                if self.up_btn_state.pointer_up(x, y, self.hits.up_btn) && !self.path_segments.is_empty() {
                    return (true, FilesCommand::NavigateUp);
                }
                if self.new_btn_state.pointer_up(x, y, self.hits.new_btn) {
                    return self.request_or_confirm_discard(PendingDiscard::NewDocument);
                }
                if self.refresh_btn_state.pointer_up(x, y, self.hits.refresh_btn) {
                    return (true, FilesCommand::Refresh);
                }
                (any_armed, FilesCommand::None)
            }
            ViewMode::Editor => {
                let any_armed = self.save_btn_state.pressed
                    || self.back_btn_state.pressed
                    || self.banner_save_btn_state.pressed
                    || self.banner_discard_btn_state.pressed;
                if self.pending_discard.is_some() {
                    if self.banner_save_btn_state.pointer_up(x, y, self.hits.banner_save_btn) {
                        return self.request_save();
                    }
                    if self.banner_discard_btn_state.pointer_up(x, y, self.hits.banner_discard_btn)
                        && let Some(action) = self.pending_discard.take()
                    {
                        return self.execute_discard(action);
                    }
                }
                if self.save_btn_state.pointer_up(x, y, self.hits.save_btn) {
                    return self.request_save();
                }
                if self.back_btn_state.pointer_up(x, y, self.hits.back_btn) {
                    return self.request_or_confirm_discard(PendingDiscard::CloseEditor);
                }
                (any_armed, FilesCommand::None)
            }
        }
    }

    fn handle_right_down(&mut self, x: i32, y: i32) -> (bool, FilesCommand) {
        if self.mode == ViewMode::Table {
            if let Some(&(idx, _)) = self.hits.rows.iter().find(|(_, r)| r.contains(x, y)) {
                self.selected_row = idx;
            }
            if y >= self.hits.header.header.bottom() {
                self.context_menu.open_at(x, y);
                let items = self.build_context_menu_items();
                self.context_menu_layout = self.context_menu.layout(&items, self.viewport_rect);
                return (true, FilesCommand::None);
            }
        } else if self.mode == ViewMode::Editor && self.hits.editor_area.contains(x, y) {
            self.context_menu.open_at(x, y);
            let items = self.build_context_menu_items();
            self.context_menu_layout = self.context_menu.layout(&items, self.viewport_rect);
            return (true, FilesCommand::None);
        }
        (false, FilesCommand::None)
    }

    fn handle_wheel(&mut self, dy: i32) -> (bool, FilesCommand) {
        if dy == 0 {
            return (false, FilesCommand::None);
        }
        if self.context_menu.open {
            self.context_menu.close();
            return (true, FilesCommand::None);
        }
        match self.mode {
            ViewMode::Table => {
                if self.entries.is_empty() {
                    return (false, FilesCommand::None);
                }
                self.ensure_selection_visible = false;
                if self.table_scrollbar.is_visible() {
                    if let ScrollbarEvent::Scrolled(off) = self.table_scrollbar.wheel(dy, 3) {
                        self.scroll_row = off as usize;
                        return (true, FilesCommand::None);
                    }
                    return (false, FilesCommand::None);
                }
                let prev = self.scroll_row;
                let step = (dy.unsigned_abs() as usize).saturating_mul(3).max(1);
                if dy > 0 {
                    self.scroll_row = self.scroll_row.saturating_sub(step);
                } else {
                    let max_scroll = self.entries.len().saturating_sub(1);
                    self.scroll_row = self.scroll_row.saturating_add(step).min(max_scroll);
                }
                (self.scroll_row != prev, FilesCommand::None)
            }
            ViewMode::Editor => {
                self.ensure_cursor_visible = false;
                if self.editor_scrollbar.is_visible() {
                    if let ScrollbarEvent::Scrolled(off) = self.editor_scrollbar.wheel(dy, 3) {
                        self.editor.scroll_lines = off as usize;
                        return (true, FilesCommand::None);
                    }
                    return (false, FilesCommand::None);
                }
                let total_lines = self.editor.line_count();
                let prev = self.editor.scroll_lines;
                let step = (dy.unsigned_abs() as usize).saturating_mul(3).max(1);
                if dy > 0 {
                    self.editor.scroll_lines = self.editor.scroll_lines.saturating_sub(step);
                } else {
                    let max_scroll = total_lines.saturating_sub(1);
                    self.editor.scroll_lines = self.editor.scroll_lines.saturating_add(step).min(max_scroll);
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
            (A11yTarget::Tool(id), Action::Activate) => Ok(self.browser_action(id)),
            (A11yTarget::WindowMinimize, Action::Activate) => Ok((false, FilesCommand::WindowMinimize)),
            (A11yTarget::WindowTile, Action::Activate) => Ok((false, FilesCommand::WindowTile)),
            (A11yTarget::WindowExpand, Action::Activate) => Ok((false, FilesCommand::WindowExpand)),
            (A11yTarget::WindowClose, Action::Activate | Action::Dismiss) => Ok((false, FilesCommand::WindowClose)),
            (A11yTarget::Tab(idx), Action::Activate) => Ok(self.request_or_confirm_discard(PendingDiscard::SwitchTab(idx))),
            (A11yTarget::Row(idx), Action::Activate) => {
                if idx < self.entries.len() {
                    self.selected_row = idx;
                    Ok(self.activate_selected_row())
                } else {
                    Err(A11yError::UnknownNode)
                }
            }
            (A11yTarget::BtnUp, Action::Activate) => Ok((true, FilesCommand::NavigateUp)),
            (A11yTarget::BtnNew, Action::Activate) => Ok(self.request_or_confirm_discard(PendingDiscard::NewDocument)),
            (A11yTarget::BtnRefresh, Action::Activate) => Ok((true, FilesCommand::Refresh)),
            (A11yTarget::BtnSave, Action::Activate) => Ok(self.request_save()),
            (A11yTarget::BtnBack, Action::Activate | Action::Dismiss) => Ok(self.request_or_confirm_discard(PendingDiscard::CloseEditor)),
            (A11yTarget::Editor, Action::Dismiss) => Ok(self.request_or_confirm_discard(PendingDiscard::CloseEditor)),
            _ => Err(A11yError::UnsupportedAction),
        }
    }

    /// Render the full Files window into `canvas` and populate `a11y` with a complete,
    /// non-overlapping accessibility tree rooted at `Role::Window`.
    pub fn render(&mut self, canvas: &mut Canvas<'_>, atlas: &mut GlyphAtlas, theme_kind: ThemeKind, focused: bool, a11y: &mut A11yTree) {
        let w = canvas.width;
        let h = canvas.height;
        self.hits = FilesHits::default();
        self.browser.tools.clear();
        self.a11y_targets.clear();
        a11y.clear();
        if w == 0 || h == 0 {
            return;
        }

        let th = &glass::palette(&Theme::with_accent(theme_kind, self.accent));
        let full = Rect::new(0, 0, w, h);
        self.viewport_rect = full;

        // Fill rectangular reading surface; outer 16 px corners and border rim are owned by the compositor.
        canvas.fill_rect(full, if self.mode == ViewMode::Table && !th.kind.is_dark() { th.surface_elevated } else { th.surface_primary });

        let (pill_text, pill_ok) = self.status_pill();
        let title = if self.standalone { "Text" } else { "Files" };
        let win_id = a11y.push(
            A11yNode::new(0, Role::Window, title, pill_text, full)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS | ACTION_DISMISS),
        );

        let table = self.mode == ViewMode::Table;
        let rail = if table && w >= 590 && h >= 320 { 184 } else { 0 };
        let compact = table && rail == 0;
        let hdr_h = if compact { HEADER_HEIGHT } else { 44 }.min(h);
        let hdr_rect = Rect::new(rail as i32, 0, w - rail, hdr_h);
        let opts = WindowHeaderOpts {
            title,
            badge: (!pill_text.is_empty()).then_some((pill_text, pill_ok)),
            tabs: if compact { &["Home", "Docs", "Down", "Pics", "Trash", "Drives"] } else { &[] },
            active_tab: self.active_tab,
            hovered_tab: self.hovered_tab,
            focused,
            maximized_or_tiled: self.maximized_or_tiled,
            hovered_btn: self.hovered_header_btn,
            pressed_btn: self.pressed_header_btn,
        };
        let mut hdr_a11y = A11yTree::new();
        let hdr_hits =
            glass::header(canvas, atlas, th, hdr_rect, &opts, &mut hdr_a11y, if self.standalone { SvgIcon::Text } else { SvgIcon::Files });
        let controls = hdr_hits.a11y;
        self.hits.header = hdr_hits;
        if rail > 0 {
            self.favorites(canvas, atlas, th, Rect::new(0, 0, rail, h), &mut hdr_a11y)
        }
        self.merge_header_a11y(a11y, win_id, &hdr_a11y, controls);

        // 2. Crisp Tier-2 workspace body below the header.
        if h <= hdr_h + 8 {
            return;
        }
        let body_rect = Rect::new(rail as i32, hdr_h as i32, w - rail, h - hdr_h);
        let crumb = self.breadcrumb();
        let body_id = a11y.push(A11yNode::new(win_id, Role::Panel, "Workspace", crumb.as_str(), body_rect));

        // 2a. Action & breadcrumb toolbar strip (48 px).
        let toolbar_h = 48u32.min(body_rect.h);
        let toolbar_rect = Rect::new(body_rect.x, body_rect.y, body_rect.w, toolbar_h);
        self.render_toolbar(canvas, atlas, th, toolbar_rect, &crumb, body_id, a11y);

        let mut cur_y = toolbar_rect.bottom();
        if table && body_rect.bottom() - cur_y >= 90 {
            self.tools(canvas, atlas, th, Rect::new(body_rect.x, cur_y, body_rect.w, 40), body_id, a11y);
            cur_y += 40;
        }
        if let Some(msg) = &self.status_notice
            && !self.revoked
            && body_rect.bottom() - cur_y >= 60
        {
            let r = Rect::new(body_rect.x + 12, cur_y, body_rect.w.saturating_sub(24), 30);
            fill_rounded_rect(canvas, r, 9., th.accent_tint);
            draw_text_truncated(
                canvas,
                atlas,
                r.x + 10,
                r.y + 7,
                r.w.saturating_sub(20),
                FontFamily::Sans,
                12,
                Weight::Medium,
                th.text_primary,
                msg,
            );
            a11y.push(A11yNode::new(body_id, Role::Label, msg.clone(), "", r));
            cur_y += 34;
        }

        // 2b. Capability revocation banner (graceful non-panicking state when revoked mid-run).
        if self.revoked && body_rect.bottom() - cur_y >= 56 {
            let banner_rect = Rect::new(body_rect.x + 12, cur_y + 8, body_rect.w.saturating_sub(24), 48);
            self.render_revoked_banner(canvas, atlas, th, banner_rect, body_id, a11y);
            cur_y = banner_rect.bottom() + 4;
        } else if self.mode == ViewMode::Editor && self.pending_discard.is_some() && body_rect.bottom() - cur_y >= 52 {
            let banner_rect = Rect::new(body_rect.x + 12, cur_y + 8, body_rect.w.saturating_sub(24), 40);
            self.render_unsaved_banner(canvas, atlas, th, banner_rect, body_id, a11y);
            cur_y = banner_rect.bottom() + 4;
        } else if self.mode == ViewMode::Editor && !self.editor.is_writable() && body_rect.bottom() - cur_y >= 46 {
            let banner_rect = Rect::new(body_rect.x + 12, cur_y + 8, body_rect.w.saturating_sub(24), 34);
            self.render_readonly_banner(canvas, atlas, th, banner_rect, body_id, a11y);
            cur_y = banner_rect.bottom() + 4;
        }

        // 2c. Main content pane (File Table or Built-in Document Editor).
        let rem_h = (body_rect.bottom() - cur_y).max(0) as u32;
        if rem_h >= 24 {
            let content_rect = Rect::new(body_rect.x, cur_y, body_rect.w, rem_h);
            match self.mode {
                ViewMode::Table => self.render_table(canvas, atlas, th, content_rect, focused, body_id, a11y),
                ViewMode::Editor => {
                    if let Some(image) = &self.image {
                        glass::bitmap(canvas, content_rect.inset(12), &image.pixels, image.width, image.height, false);
                        a11y.push(A11yNode::new(body_id, Role::Label, self.editor.filename.clone(), "PNG", content_rect));
                    } else {
                        self.render_editor(canvas, atlas, th, content_rect, focused, body_id, a11y)
                    }
                }
            }
        }

        if self.browser.sheet.is_some() {
            self.render_sheet(canvas, atlas, th, a11y);
        }
        // 3. Context menu overlay on top of everything when open.
        if self.context_menu.open {
            let items = self.build_context_menu_items();
            self.context_menu_layout = self.context_menu.layout(&items, full);
            draw_context_menu(canvas, atlas, &self.context_menu_layout, &items, &self.context_menu, th);
        }
    }

    /// Window controls are recognised by the IDs the header drew them with, never by name.
    fn merge_header_a11y(&mut self, dst: &mut A11yTree, win_id: u32, hdr_tree: &A11yTree, controls: WindowHeaderA11yIds) {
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

            match (controls.control(src.id), src.role) {
                (Some(WindowHeaderButton::Minimize), _) => self.a11y_targets.push((new_id, A11yTarget::WindowMinimize)),
                (Some(WindowHeaderButton::Split), _) => self.a11y_targets.push((new_id, A11yTarget::WindowTile)),
                (Some(WindowHeaderButton::Expand), _) => self.a11y_targets.push((new_id, A11yTarget::WindowExpand)),
                (Some(WindowHeaderButton::Close), _) => self.a11y_targets.push((new_id, A11yTarget::WindowClose)),
                (None, Role::Tab) => {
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

        let btn_h = 30u32.min(rect.h.saturating_sub(6)).max(16);
        let btn_y = rect.y + ((rect.h as i32 - btn_h as i32) / 2);
        let mut right_x = rect.right() - 12;

        match self.mode {
            ViewMode::Table => {
                let ref_w = 34u32;
                if right_x - (ref_w as i32) > rect.x + 120 {
                    let r = Rect::new(right_x - (ref_w as i32), btn_y, ref_w, btn_h);
                    glass::action(
                        canvas,
                        atlas,
                        r,
                        "",
                        Some(Icon::Refresh),
                        ButtonStyle::Secondary,
                        &self.refresh_btn_state,
                        true,
                        false,
                        th,
                    );
                    self.hits.refresh_btn = r;
                    let id =
                        a11y.push(A11yNode::new(tb_id, Role::Button, "Refresh", "Ctrl+R", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                    self.a11y_targets.push((id, A11yTarget::BtnRefresh));
                    right_x = r.x - 8;
                }

                let new_w = 82u32;
                if right_x - (new_w as i32) > rect.x + 100 {
                    let r = Rect::new(right_x - (new_w as i32), btn_y, new_w, btn_h);
                    glass::action(canvas, atlas, r, "New", Some(Icon::Plus), ButtonStyle::Primary, &self.new_btn_state, true, false, th);
                    self.hits.new_btn = r;
                    let id = a11y
                        .push(A11yNode::new(tb_id, Role::Button, "New Document", "Ctrl+N", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                    self.a11y_targets.push((id, A11yTarget::BtnNew));
                    right_x = r.x - 8;
                }

                if !self.path_segments.is_empty() {
                    let up_w = 48u32;
                    if right_x - (up_w as i32) > rect.x + 80 {
                        let r = Rect::new(right_x - (up_w as i32), btn_y, up_w, btn_h);
                        glass::action(canvas, atlas, r, "Up", None, ButtonStyle::Secondary, &self.up_btn_state, true, false, th);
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
                let save_enabled = !self.revoked && self.editor.is_writable();
                let save_w = 80u32;
                if self.editor.is_writable() && right_x - (save_w as i32) > rect.x + 120 {
                    let r = Rect::new(right_x - (save_w as i32), btn_y, save_w, btn_h);
                    glass::action(canvas, atlas, r, "Save", None, ButtonStyle::Primary, &self.save_btn_state, save_enabled, false, th);
                    self.hits.save_btn = r;
                    let mut node = A11yNode::new(tb_id, Role::Button, "Save", "Ctrl+S", r).with_actions(ACTION_ACTIVATE | ACTION_FOCUS);
                    if !save_enabled {
                        node = node.with_state(STATE_DISABLED);
                    }
                    let id = a11y.push(node);
                    self.a11y_targets.push((id, A11yTarget::BtnSave));
                    right_x = r.x - 8;
                }

                let back_w = 90u32;
                let back = if self.standalone { "Open…" } else { "Back" };
                if right_x - (back_w as i32) > rect.x + 100 {
                    let r = Rect::new(right_x - (back_w as i32), btn_y, back_w, btn_h);
                    glass::action(
                        canvas,
                        atlas,
                        r,
                        back,
                        if self.standalone { Some(Icon::Folder) } else { Some(Icon::Back) },
                        ButtonStyle::Secondary,
                        &self.back_btn_state,
                        true,
                        false,
                        th,
                    );
                    self.hits.back_btn = r;
                    let id = a11y.push(
                        A11yNode::new(tb_id, Role::Button, back, if self.standalone { "Ctrl+O" } else { "Esc" }, r)
                            .with_actions(ACTION_ACTIVATE | ACTION_FOCUS | ACTION_DISMISS),
                    );
                    self.a11y_targets.push((id, A11yTarget::BtnBack));
                    right_x = r.x - 8;
                }
            }
        }

        // Left-aligned breadcrumb strictly disjoint from right-aligned buttons.
        let crumb_x = rect.x + 46;
        draw_icon(
            canvas,
            if self.mode == ViewMode::Editor { Icon::File } else { Icon::Folder },
            Rect::new(rect.x + 18, rect.y + rect.h as i32 / 2 - 10, 20, 20),
            th.accent_primary,
        );
        let crumb_max_w = (right_x - crumb_x - 4).max(24) as u32;
        if self.mode == ViewMode::Table {
            self.path_bar(canvas, atlas, th, Rect::new(crumb_x, rect.y + 4, crumb_max_w, rect.h.saturating_sub(8)), tb_id, a11y);
            return;
        }
        let (_, lh) = measure_text(FontFamily::Sans, 14, Weight::Medium, crumb);
        let crumb_y = rect.y + ((rect.h as i32 - lh as i32) / 2);
        draw_text_truncated(canvas, atlas, crumb_x, crumb_y, crumb_max_w, FontFamily::Sans, 14, Weight::Medium, th.text_primary, crumb);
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
    fn render_unsaved_banner(
        &mut self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        th: &Theme,
        rect: Rect,
        parent_id: u32,
        a11y: &mut A11yTree,
    ) {
        fill_rounded_rect(canvas, rect, 8.0, th.surface_elevated);
        stroke_rounded_rect(canvas, rect, 8.0, 1.0, th.status_warn);

        let btn_h = 26u32;
        let btn_y = rect.y + ((rect.h as i32 - btn_h as i32) / 2);
        let disc_w = 72u32;
        let save_w = 64u32;
        let disc_r = Rect::new(rect.right() - 10 - (disc_w as i32), btn_y, disc_w, btn_h);
        let save_r = Rect::new(disc_r.x - 8 - (save_w as i32), btn_y, save_w, btn_h);
        self.hits.banner_discard_btn = disc_r;
        self.hits.banner_save_btn = save_r;

        glass::action(canvas, atlas, save_r, "Save", None, ButtonStyle::Primary, &self.banner_save_btn_state, true, false, th);
        glass::action(canvas, atlas, disc_r, "Discard", None, ButtonStyle::Danger, &self.banner_discard_btn_state, true, false, th);

        let msg = "Unsaved changes — press again or click Discard / Save";
        let max_w = (save_r.x - (rect.x + 12) - 8).max(40) as u32;
        let (_, lh) = measure_text(FontFamily::Sans, 12, Weight::Medium, msg);
        draw_text_truncated(
            canvas,
            atlas,
            rect.x + 12,
            rect.y + ((rect.h as i32 - lh as i32) / 2),
            max_w,
            FontFamily::Sans,
            12,
            Weight::Medium,
            th.status_warn,
            msg,
        );
        a11y.push(A11yNode::new(parent_id, Role::Badge, "Unsaved Changes", msg, rect));
    }

    #[allow(clippy::too_many_arguments)]
    fn render_readonly_banner(
        &self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        th: &Theme,
        rect: Rect,
        parent_id: u32,
        a11y: &mut A11yTree,
    ) {
        fill_rounded_rect(canvas, rect, 8.0, th.surface_elevated);
        stroke_rounded_rect(canvas, rect, 8.0, 1.0, th.status_warn);
        let msg = self.editor.read_only_reason.as_deref().unwrap_or("Read-only file");
        let (_, lh) = measure_text(FontFamily::Sans, 12, Weight::Medium, msg);
        draw_text_truncated(
            canvas,
            atlas,
            rect.x + 12,
            rect.y + ((rect.h as i32 - lh as i32) / 2),
            rect.w.saturating_sub(24),
            FontFamily::Sans,
            12,
            Weight::Medium,
            th.status_warn,
            msg,
        );
        a11y.push(A11yNode::new(parent_id, Role::Badge, "Read-Only File", msg, rect));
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
            self.volume_label.clone()
        } else {
            format!("{} items · {}", self.entries.len(), self.volume_label)
        };
        let table_id = a11y.push(A11yNode::new(parent_id, Role::Table, self.active_tab_name(), table_val, rect));

        // Column header strip (28 px).
        let grid = self.browser.grid;
        let col_hdr_h = if grid { 0 } else { 28u32.min(rect.h) };
        let rows_top = rect.y + (col_hdr_h as i32) + 4;
        let rows_avail_h = (rect.bottom() - rows_top - 8).max(0) as u32;
        let cols = if grid { (rect.w / 116).max(1) as usize } else { 1 };
        let row_h = if grid { 88 } else { 36 };
        let visible_cap = (rows_avail_h / row_h).max(1) as usize * cols;

        // Update vertical scrollbar metrics (NEVER snap back unless ensure_selection_visible is true!).
        self.table_scrollbar.set_metrics(self.entries.len() as u32, visible_cap as u32);
        let sb_visible = self.table_scrollbar.is_visible();
        let right_gutter: i32 = if sb_visible { 14 } else { 0 };

        let show_detail = self.entries.iter().any(|e| !e.modified.is_empty());
        let mod_col_w = if show_detail { 128i32.min((rect.w as i32) / 4) } else { 0 };
        let size_col_w = 88i32.min((rect.w as i32) / 5);
        let mod_col_x = rect.right() - 16 - right_gutter - mod_col_w;
        let size_col_x = mod_col_x - 12 - size_col_w;
        let name_col_x = rect.x + 54;

        if !grid {
            draw_text(canvas, atlas, name_col_x, rect.y + 7, FontFamily::Sans, 12, Weight::Medium, th.text_secondary, "Name");
            draw_text(canvas, atlas, size_col_x, rect.y + 7, FontFamily::Sans, 12, Weight::Medium, th.text_secondary, "Size");
            if show_detail {
                draw_text(canvas, atlas, mod_col_x, rect.y + 7, FontFamily::Sans, 12, Weight::Medium, th.text_secondary, "Details");
            }
            canvas.blend_rect(Rect::new(rect.x + 12, rect.y + (col_hdr_h as i32) - 1, rect.w.saturating_sub(24), 1), th.divider_hairline);
        }
        if self.entries.is_empty() {
            let empty_rect = Rect::new(rect.x + 16, rows_top, rect.w.saturating_sub(32).max(1), rows_avail_h.max(1));
            let (headline, subline) = if self.revoked {
                ("Access Revoked", "Directory listing unavailable after capability revocation.")
            } else if !self.volume_mounted {
                if self.active_tab == 5 {
                    ("No USB drive connected", "Attach a FAT or exFAT removable drive and click Refresh.")
                } else {
                    ("No mounted data volume", "Press Ctrl+N to draft notes.txt or attach a data volume.")
                }
            } else if let Some(ref notice) = self.status_notice {
                (notice.as_str(), "Click Refresh or switch tabs to browse another location.")
            } else {
                ("Directory is empty", "Press Ctrl+N to create a new document or right-click to add a folder.")
            };
            let cy = rows_top + (rows_avail_h as i32 / 2).max(12);
            if rows_avail_h > 130 {
                let r = Rect::new(rect.x + rect.w as i32 / 2 - 28, cy - 68, 56, 56);
                fill_rounded_rect(canvas, r, 28., th.accent_tint);
                draw_icon(canvas, if self.revoked { Icon::Lock } else { Icon::Folder }, r.inset(12), th.accent_primary);
            }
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

        // Only reveal selected_row when keyboard navigation asked for it — NEVER undo wheel/scrollbar scroll!
        if self.ensure_selection_visible {
            if self.selected_row < self.scroll_row {
                self.scroll_row = self.selected_row;
            } else if self.selected_row >= self.scroll_row + visible_cap {
                self.scroll_row = self.selected_row + 1 - visible_cap;
            }
            self.ensure_selection_visible = false;
        }
        let max_scroll = self.entries.len().saturating_sub(visible_cap);
        self.scroll_row = self.scroll_row.min(max_scroll);
        self.table_scrollbar.set_offset(self.scroll_row as u32);

        let name_max_w = (size_col_x - name_col_x - 12).max(40) as u32;
        let end_idx = (self.scroll_row + visible_cap).min(self.entries.len());
        let row_w = rect.w.saturating_sub((16 + right_gutter) as u32);

        for (vis_idx, idx) in (self.scroll_row..end_idx).enumerate() {
            let entry = &self.entries[idx];
            let ry = rows_top + ((vis_idx / cols) as i32) * (row_h as i32);
            if ry + (row_h as i32) > rect.bottom() {
                break;
            }
            let cell = row_w / cols as u32;
            let rr = Rect::new(rect.x + 8 + (vis_idx % cols) as i32 * cell as i32, ry, cell, row_h);
            let is_sel = idx == self.selected_row;
            let is_hov = self.hovered_row == Some(idx);

            if is_sel || is_hov || (!grid && vis_idx % 2 == 1) {
                let fill = if is_sel {
                    th.accent_primary.with_alpha(if th.kind.is_dark() { 45 } else { 56 })
                } else if is_hov {
                    th.accent_tint
                } else {
                    th.divider_hairline.with_alpha(if th.kind.is_dark() { 6 } else { 11 })
                };
                fill_rounded_rect(canvas, rr.inset(1), 9., fill);
            }
            let size_str = format_entry_size(entry.size, entry.is_dir);
            if grid {
                let icon = Rect::new(rr.x + rr.w as i32 / 2 - 23, rr.y + 9, 46, 46);
                if entry.is_dir {
                    let blue = Color::rgb(31, 129, 238);
                    fill_rounded_rect(canvas, Rect::new(icon.x, icon.y + 6, 23, 13), 5., blue);
                    fill_rounded_rect(canvas, Rect::new(icon.x, icon.y + 10, 46, 30), 6., blue);
                    glass::gradient(canvas, Rect::new(icon.x, icon.y + 14, 46, 28), 5., Color::rgb(110, 214, 255), blue);
                } else {
                    silica_ui::icons::draw_svg_icon(canvas, SvgIcon::Text, icon, th.accent_primary);
                }
                glass::centered(
                    canvas,
                    atlas,
                    Rect::new(rr.x + 4, rr.y + 54, rr.w.saturating_sub(8), 25),
                    12,
                    Weight::Medium,
                    th.text_primary,
                    &entry.name,
                );
            } else {
                let x = rr.x + 12;
                let y = rr.y + 8;
                if entry.is_dir {
                    let blue = Color::rgb(36, 126, 234);
                    fill_rounded_rect(canvas, Rect::new(x, y + 1, 11, 8), 2.5, blue);
                    fill_rounded_rect(canvas, Rect::new(x, y + 4, 23, 15), 3., blue);
                    glass::gradient(canvas, Rect::new(x, y + 6, 23, 14), 3., Color::rgb(109, 212, 255), blue);
                    canvas.blend_rect(Rect::new(x + 2, y + 6, 19, 1), Color::rgba(255, 255, 255, 150));
                } else {
                    let page = Rect::new(x + 3, y, 16, 20);
                    fill_rounded_rect(canvas, page, 3., th.surface_elevated);
                    stroke_rounded_rect(canvas, page, 3., 1., th.text_secondary.with_alpha(115));
                    for (dy, w) in [(5, 9), (9, 9), (13, 6)] {
                        canvas.blend_rect(Rect::new(x + 7, y + dy, w, 1), if dy == 5 { th.accent_primary } else { th.text_muted });
                    }
                }

                draw_text_truncated(
                    canvas,
                    atlas,
                    name_col_x,
                    rr.y + 9,
                    name_max_w,
                    FontFamily::Sans,
                    14,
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
            }
            self.hits.rows.push((idx, rr));

            let mut flags = 0;
            if is_sel {
                flags |= STATE_SELECTED;
                if focused {
                    flags |= STATE_FOCUSED;
                }
            }
            let row_val = if entry.modified.is_empty() { size_str } else { format!("{size_str} · {}", entry.modified) };
            let row_id = a11y.push(
                A11yNode::new(table_id, Role::Row, entry.name.clone(), row_val, rr)
                    .with_state(flags)
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
            self.a11y_targets.push((row_id, A11yTarget::Row(idx)));
        }

        if sb_visible && rows_avail_h > 16 {
            let track = Rect::new(rect.right() - 12, rows_top, 8, rows_avail_h);
            self.hits.table_scrollbar = track;
            draw_scrollbar(canvas, track, &self.table_scrollbar, th);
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

        fill_rounded_rect(canvas, ed_rect, 13., th.surface_elevated);
        stroke_rounded_rect(canvas, ed_rect, 13., 1., if focused { th.accent_tint } else { th.divider_hairline });

        let ed_id = a11y.push(
            A11yNode::new(parent_id, Role::TextInput, self.editor.filename.clone(), self.editor.content.clone(), ed_rect)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS | ACTION_DISMISS),
        );
        self.a11y_targets.push((ed_id, A11yTarget::Editor));

        let inner = ed_rect.inset(12);
        let line_ranges = self.editor.line_byte_ranges();
        let total_lines = line_ranges.len().max(1);
        let vis_lines = ((inner.h as i32) / EDITOR_LINE_H).max(1) as usize;
        self.editor_vis_lines = vis_lines;

        self.editor_scrollbar.set_metrics(total_lines as u32, vis_lines as u32);
        let sb_visible = self.editor_scrollbar.is_visible();
        let sb_reserve = if sb_visible { 12u32 } else { 0 };

        let (cur_line, cur_col) = self.editor.cursor_line_col();

        // Only auto-scroll vertically to keep cursor visible when keyboard/editing requested it!
        if self.ensure_cursor_visible {
            if cur_line < self.editor.scroll_lines {
                self.editor.scroll_lines = cur_line;
            } else if cur_line >= self.editor.scroll_lines + vis_lines {
                self.editor.scroll_lines = cur_line + 1 - vis_lines;
            }
        }
        let max_vscroll = total_lines.saturating_sub(vis_lines);
        self.editor.scroll_lines = self.editor.scroll_lines.min(max_vscroll);
        self.editor_scrollbar.set_offset(self.editor.scroll_lines as u32);

        if !inner.is_empty() {
            // Dynamic right-aligned gutter sized for total_lines so 4+ digit line numbers never bleed.
            let max_num_s = format!("{total_lines}");
            let (max_nw, _) = measure_text(FontFamily::Mono, 11, Weight::Regular, &max_num_s);
            let gutter_w: i32 = (max_nw as i32 + 12).max(34).min((inner.w as i32) / 3);
            let gutter_rect = Rect::new(inner.x, inner.y, gutter_w as u32, inner.h);
            let text_x = inner.x + gutter_w + 8;
            let text_w = inner.w.saturating_sub((gutter_w as u32) + 8 + sb_reserve).max(16);
            let text_rect = Rect::new(text_x, inner.y, text_w, inner.h);
            self.hits.editor_text_rect = text_rect;

            // Keep caret horizontally visible inside `text_rect` when editing/navigating.
            if self.ensure_cursor_visible {
                let (ls, le) = line_ranges[cur_line.min(line_ranges.len() - 1)];
                let line = &self.editor.content[ls..le];
                let cur_in_line = self.editor.clamped_cursor().saturating_sub(ls).min(line.len());
                let caret_rel_x = x_for_char_index(FontFamily::Mono, EDITOR_FONT_SIZE, Weight::Regular, line, cur_in_line);
                let view_w = text_rect.w as i32;
                if caret_rel_x - self.editor.scroll_x > view_w - 6 {
                    self.editor.scroll_x = (caret_rel_x - (view_w - 6)).max(0);
                } else if caret_rel_x - self.editor.scroll_x < 0 {
                    self.editor.scroll_x = caret_rel_x.max(0);
                }
                self.ensure_cursor_visible = false;
            }

            // Gutter separator hairline.
            canvas.blend_rect(Rect::new(inner.x + gutter_w, inner.y, 1, inner.h), th.divider_hairline);

            let start_line = self.editor.scroll_lines;
            let end_line = (start_line + vis_lines).min(line_ranges.len());
            let (sel_start, sel_end) = self.editor.selection_range();

            // Draw right-aligned line numbers strictly clipped inside the gutter.
            {
                let mut gutter_clip = canvas.with_clip(gutter_rect);
                for (vis_idx, line_idx) in (start_line..end_line).enumerate() {
                    let ly = inner.y + (vis_idx as i32) * EDITOR_LINE_H + 3;
                    let line_num = format!("{}", line_idx + 1);
                    let (nw, _) = measure_text(FontFamily::Mono, 11, Weight::Regular, &line_num);
                    let nx = gutter_rect.right() - 6 - (nw as i32);
                    draw_text(&mut gutter_clip, atlas, nx, ly, FontFamily::Mono, 11, Weight::Regular, th.text_muted, &line_num);
                }
            }

            // Draw selection highlight, horizontally-scrolled text, and caret strictly clipped to `text_rect`.
            {
                let mut text_clip = canvas.with_clip(text_rect);
                for (vis_idx, line_idx) in (start_line..end_line).enumerate() {
                    let ly = inner.y + (vis_idx as i32) * EDITOR_LINE_H + 2;
                    let (ls, le) = line_ranges[line_idx];
                    let line = &self.editor.content[ls..le];

                    // Selection highlight intersecting this line
                    if sel_start < sel_end && sel_end > ls && sel_start <= le {
                        let s0 = sel_start.max(ls) - ls;
                        let s1 = sel_end.min(le) - ls;
                        let sx0 = text_rect.x + x_for_char_index(FontFamily::Mono, EDITOR_FONT_SIZE, Weight::Regular, line, s0)
                            - self.editor.scroll_x;
                        let mut sx1 = text_rect.x + x_for_char_index(FontFamily::Mono, EDITOR_FONT_SIZE, Weight::Regular, line, s1)
                            - self.editor.scroll_x;
                        // Extend highlight slightly across newline when selection spans past line end
                        if sel_end > le {
                            sx1 += 8;
                        }
                        if sx1 > sx0 {
                            let sr = Rect::new(sx0, ly.saturating_sub(1), (sx1 - sx0) as u32, EDITOR_LINE_H as u32 - 2);
                            fill_rounded_rect(&mut text_clip, sr, 3.0, th.selection_bg);
                        }
                    }

                    draw_text(
                        &mut text_clip,
                        atlas,
                        text_rect.x - self.editor.scroll_x,
                        ly,
                        FontFamily::Mono,
                        EDITOR_FONT_SIZE,
                        Weight::Regular,
                        th.text_primary,
                        line,
                    );

                    if line_idx == cur_line && focused {
                        let cur_in_line = self.editor.clamped_cursor().saturating_sub(ls).min(line.len());
                        let cw = x_for_char_index(FontFamily::Mono, EDITOR_FONT_SIZE, Weight::Regular, line, cur_in_line);
                        let caret_x = text_rect.x + cw - self.editor.scroll_x;
                        fill_rounded_rect(&mut text_clip, Rect::new(caret_x, ly, 2, 16), 1.0, th.accent_primary);
                    }
                }
            }

            if sb_visible && inner.h > 16 {
                let track = Rect::new(ed_rect.right() - 12, inner.y, 8, inner.h);
                self.hits.editor_scrollbar = track;
                draw_scrollbar(canvas, track, &self.editor_scrollbar, th);
            }
        }

        // Compact editor footer status bar strictly below `ed_rect`.
        let footer_y = ed_rect.bottom() + pad_gap;
        let footer_avail = (rect.bottom() - footer_y).max(0) as u32;
        if footer_avail >= 12 {
            let footer_rect = Rect::new(rect.x + 12, footer_y, rect.w.saturating_sub(24).max(20), footer_avail.min(footer_h));
            let note = self.editor.save_note.as_deref().unwrap_or(if !self.editor.is_writable() {
                "Read-only preview · Copy allowed"
            } else if self.editor.dirty {
                "Edited · Ctrl+S to save"
            } else {
                "UTF-8 · Ctrl+Shift+S to save a copy"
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
    fn sheets_are_modal_and_keep_the_chosen_name() {
        for (w, h) in [(320, 240), (860, 560)] {
            let mut s = FilesState::new();
            s.set_entries(sample_entries(), true, false, "Home");
            s.selected_row = 2;
            let mut buf = vec![0; (w * h) as usize];
            let mut atlas = GlyphAtlas::new();
            let mut tree = A11yTree::new();
            let key = |usage| UiEvent::Key { usage, mods: 0, pressed: true, ch: 0, repeat: false };
            for id in [INFO, OPEN_WITH] {
                s.browser_action(id);
                s.render(&mut Canvas::new(&mut buf, w, h, w), &mut atlas, ThemeKind::DarkPrism, true, &mut tree);
                verify_entire_a11y_tree(&tree, Rect::new(0, 0, w, h));
                assert_eq!(tree.nodes()[0].value, "notes.txt");
                assert_eq!(s.handle_event(key(KEY_DELETE)).1, FilesCommand::None);
                if id == INFO {
                    assert!(tree.nodes().iter().any(|n| n.name == "Size" && n.value == "128 bytes"));
                    s.handle_event(key(KEY_ESC));
                } else {
                    s.handle_event(key(KEY_DOWN));
                    assert_eq!(s.handle_event(key(KEY_ENTER)).1, FilesCommand::OpenText("notes.txt".into()));
                }
                assert!(s.browser.sheet.is_none());
            }
        }
    }
    #[test]
    fn path_actions_and_copy_use_the_selected_entry() {
        let mut s = FilesState::new();
        s.push_dir("Projects");
        s.push_dir("Drafts");
        s.set_entries(sample_entries(), true, false, "Home");
        assert_eq!(s.browser_action(CTX_COPY).1, FilesCommand::Transfer("architecture".into(), false));
        let mut buf = vec![0; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut tree = A11yTree::new();
        s.render(
            &mut Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH),
            &mut GlyphAtlas::new(),
            ThemeKind::DaylightQuartz,
            true,
            &mut tree,
        );
        verify_entire_a11y_tree(&tree, Rect::new(0, 0, DEFAULT_WIDTH, DEFAULT_HEIGHT));
        let id = tree.nodes().iter().find(|n| n.role == Role::Button && n.name == "Projects").unwrap().id;
        assert_eq!(s.perform_a11y_action(&mut tree, id, Action::Activate).unwrap().1, FilesCommand::Ancestor(1));
        s.selected_row = 2;
        s.browser_action(RENAME);
        s.paste_text("report");
        assert_eq!(s.handle_key(KEY_ENTER, 0, 0).1, FilesCommand::Rename("notes.txt".into(), "report.txt".into()));
    }

    #[test]
    fn filtering_and_rename_preserve_the_real_entry_name() {
        let mut s = FilesState::new();
        s.set_entries(sample_entries(), true, false, "Home");
        s.browser_action(SEARCH);
        for ch in "NOTES".chars() {
            s.handle_key(0, 0, ch as u32);
        }
        s.handle_key(KEY_ENTER, 0, 0);
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.browser_action(PREVIEW).1, FilesCommand::Preview("notes.txt".into()));
        s.browser_action(RENAME);
        s.handle_key(KEY_A, MOD_CTRL, 0);
        for ch in "résumé.txt".chars() {
            s.handle_key(0, 0, ch as u32);
        }
        assert_eq!(s.handle_key(KEY_ENTER, 0, 0).1, FilesCommand::Rename("notes.txt".into(), "résumé.txt".into()));
        s.handle_key(KEY_ESC, 0, 0);
        assert_eq!(s.entries.len(), 4);
        let mut text = FilesState::text();
        assert_eq!(text.handle_key(0x12, MOD_CTRL, 0).1, FilesCommand::Pick);
        assert_eq!(text.handle_key(KEY_S, MOD_CTRL | MOD_SHIFT, 0).1, FilesCommand::SaveAs);
        assert!(!text.is_read_only());
    }

    #[test]
    fn tab_switching_via_ctrl_tab_and_pointer_click() {
        let mut state = FilesState::new();
        assert_eq!(state.active_tab(), 0);
        assert_eq!(state.active_tab_name(), "Home");
        // Unmounted volumes always report their state
        assert_eq!(state.status_pill(), ("No Volume", false));

        // Ctrl+Tab cycles forward through all three horizontal tabs.
        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_TAB, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(1));
        assert_eq!(state.active_tab_name(), "Documents");

        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_TAB, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(2));
        assert_eq!(state.active_tab_name(), "Downloads");

        // Ctrl+Shift+Tab cycles backward.
        let (dirty, cmd) =
            state.handle_event(UiEvent::Key { usage: KEY_TAB, pressed: true, repeat: false, mods: MOD_CTRL | MOD_SHIFT, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(1));

        // Render once so pointer hit targets for tabs are populated.
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        assert_eq!(state.hits().header.tabs.len(), 6);

        // Clicking already-active tab 1 is a no-op!
        let tab1 = state.hits().header.tabs[1];
        let (dirty, cmd) = state.handle_event(UiEvent::PointerButton { button: 1, pressed: true, x: tab1.x + 4, y: tab1.y + 4, mods: 0 });
        assert!(!dirty);
        assert_eq!(cmd, FilesCommand::None);

        // Pointer click on tab 0 ("Home") switches cleanly back to tab 0.
        let tab0 = state.hits().header.tabs[0];
        let (dirty, cmd) = state.handle_event(UiEvent::PointerButton { button: 1, pressed: true, x: tab0.x + 4, y: tab0.y + 4, mods: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SwitchTab(0));
        assert_eq!(state.active_tab(), 0);
    }

    #[test]
    fn wheel_scrolling_persists_across_render_in_table_and_editor() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();

        // 1. Table wheel scroll must NOT snap back to selected_row == 0 during render()!
        let mut state = FilesState::new();
        let many: Vec<FileEntry> = (0..40).map(|i| FileEntry::new(format!("file-{i:02}.txt"), false, 128, "Today")).collect();
        state.set_entries(many, true, false, "Silica CoW");
        {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut c, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        assert!(state.table_scrollbar().is_visible());
        assert_eq!(state.scroll_row(), 0);

        let (dirty, _) = state.handle_event(UiEvent::PointerWheel { dx: 0, dy: -2, dx_120: 0, dy_120: -240, mods: 0 });
        assert!(dirty);
        let scrolled = state.scroll_row();
        assert!(scrolled > 0, "wheel down must scroll table");

        // Re-render: MUST stay scrolled!
        {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut c, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        assert_eq!(state.scroll_row(), scrolled, "render() must NEVER snap table scroll back to selected_row");

        // 2. Editor wheel scroll must NOT snap back to cursor line during render()!
        let mut doc = String::new();
        for i in 0..80 {
            doc.push_str(&format!("line {i:03} — silica durable document\n"));
        }
        state.open_editor("long.txt", doc);
        {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut c, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        assert!(state.editor_scrollbar().is_visible());
        let at_bottom = state.editor().scroll_lines;
        assert!(at_bottom > 0);

        let (dirty, _) = state.handle_event(UiEvent::PointerWheel { dx: 0, dy: 4, dx_120: 0, dy_120: 480, mods: 0 });
        assert!(dirty);
        let scrolled_up = state.editor().scroll_lines;
        assert!(scrolled_up < at_bottom, "wheel up must scroll editor upward");

        // Re-render: MUST stay scrolled!
        {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut c, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        assert_eq!(state.editor().scroll_lines, scrolled_up, "render() must NEVER snap editor scroll back to cursor");
    }

    #[test]
    fn single_click_row0_selects_without_opening_and_double_click_opens() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        let mut state = FilesState::new();
        state.set_entries(sample_entries(), true, false, "Silica CoW");
        {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut c, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }

        let row0_rect = state.hits().rows[0].1;
        // Single-click on already-selected row 0 must NOT open it!
        let (_, cmd1) = state.handle_event_at(
            UiEvent::PointerButton { button: 1, pressed: true, x: row0_rect.x + 20, y: row0_rect.y + 12, mods: 0 },
            1_000_000_000,
        );
        assert_eq!(cmd1, FilesCommand::None, "single click on row 0 must select without opening");
        assert_eq!(state.selected_row(), 0);

        // Slow second click (> 400 ms later) must still NOT open it!
        let (_, cmd_slow) = state.handle_event_at(
            UiEvent::PointerButton { button: 1, pressed: true, x: row0_rect.x + 20, y: row0_rect.y + 12, mods: 0 },
            1_600_000_000,
        );
        assert_eq!(cmd_slow, FilesCommand::None, "click > 400ms later is not a double-click");

        // Fast second click (within 400 ms) opens row 0 ("architecture")!
        let (_, cmd_dbl) = state.handle_event_at(
            UiEvent::PointerButton { button: 1, pressed: true, x: row0_rect.x + 20, y: row0_rect.y + 12, mods: 0 },
            1_800_000_000,
        );
        assert_eq!(cmd_dbl, FilesCommand::OpenDir(String::from("architecture")));
    }

    #[test]
    fn editor_click_caret_placement_drag_selection_clipboard_and_unsaved_guard() {
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        let mut state = FilesState::new();
        state.set_entries(sample_entries(), true, false, "Silica CoW");
        state.open_editor("notes.txt", "Hello Silica\nSecond line");
        {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut c, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }

        // Click at start of "Silica" on line 0 and drag to end of "Silica"
        let tr = state.hits().editor_text_rect;
        let x0 = tr.x + x_for_char_index(FontFamily::Mono, EDITOR_FONT_SIZE, Weight::Regular, "Hello Silica", 6);
        let x1 = tr.x + x_for_char_index(FontFamily::Mono, EDITOR_FONT_SIZE, Weight::Regular, "Hello Silica", 12);
        let y0 = tr.y + 8;

        state.handle_event_at(UiEvent::PointerButton { button: 1, pressed: true, x: x0, y: y0, mods: 0 }, 1_000_000_000);
        assert_eq!(state.editor().cursor, 6);
        state.handle_event_at(UiEvent::PointerMove { x: x1, y: y0, mods: 0 }, 1_050_000_000);
        state.handle_event_at(UiEvent::PointerButton { button: 1, pressed: false, x: x1, y: y0, mods: 0 }, 1_080_000_000);
        assert_eq!(state.editor().selected_text(), "Silica");

        // Ctrl+C copies selection via ClipboardSet
        let (_, copy_cmd) = state.handle_event(UiEvent::Key { usage: KEY_C, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert_eq!(copy_cmd, FilesCommand::ClipboardSet(String::from("Silica")));

        // Ctrl+X cuts selection & marks dirty
        let (dirty, cut_cmd) = state.handle_event(UiEvent::Key { usage: KEY_X, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cut_cmd, FilesCommand::ClipboardSet(String::from("Silica")));
        assert_eq!(state.editor().content, "Hello \nSecond line");
        assert!(state.editor().dirty);

        // Ctrl+V emits ClipboardGet and paste_text inserts cleanly
        let (_, paste_cmd) = state.handle_event(UiEvent::Key { usage: KEY_V, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert_eq!(paste_cmd, FilesCommand::ClipboardGet);
        assert!(state.paste_text("OS"));
        assert_eq!(state.editor().content, "Hello OS\nSecond line");

        // First Esc shows non-destructive unsaved-changes banner instead of discarding edits!
        let (dirty, _) = state.handle_event(UiEvent::Key { usage: KEY_ESC, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert!(dirty);
        assert_eq!(state.mode(), ViewMode::Editor);
        assert!(state.has_pending_discard());

        // Second Esc confirms discard cleanly
        let (dirty, _) = state.handle_event(UiEvent::Key { usage: KEY_ESC, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert!(dirty);
        assert_eq!(state.mode(), ViewMode::Table);

        // Files delegates new documents to Text.
        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_N, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::NewText);
        assert_eq!(state.next_available_doc_name(), "notes-2.txt");

        // Read-only binary / truncated file blocks edits & saves
        state.open_editor_read_only("big.bin", "preview", "Read-only: binary file contains NUL bytes");
        assert!(!state.editor().is_writable());
        assert_eq!(state.status_pill(), ("Read-only", false));
        let (edited, _) = state.handle_event(UiEvent::Key { usage: 0, pressed: true, repeat: false, mods: 0, ch: 'A' as u32 });
        assert!(!edited);
        let (_, save_cmd) = state.handle_event(UiEvent::Key { usage: KEY_S, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert_eq!(save_cmd, FilesCommand::None);
    }

    #[test]
    fn row_navigation_editor_typing_dirty_flag_and_save_sync_confirmation() {
        let mut state = FilesState::new();
        state.set_entries(sample_entries(), true, false, "Silica CoW");
        assert_eq!(state.status_pill(), ("", false));
        assert_eq!(state.selected_row(), 0);
        assert!(state.entries()[0].is_dir);

        // Press Enter on directory -> emits OpenDir.
        let (_, cmd) = state.handle_event(UiEvent::Key { usage: KEY_ENTER, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert_eq!(cmd, FilesCommand::OpenDir(String::from("architecture")));

        // Navigate down to "notes.txt"
        state.handle_event(UiEvent::Key { usage: KEY_DOWN, pressed: true, repeat: false, mods: 0, ch: 0 });
        state.handle_event(UiEvent::Key { usage: KEY_DOWN, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert_eq!(state.entries()[state.selected_row()].name, "notes.txt");

        let (_, cmd) = state.handle_event(UiEvent::Key { usage: KEY_ENTER, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert_eq!(cmd, FilesCommand::LoadFile(String::from("notes.txt")));

        state.open_editor("notes.txt", "Hello");
        assert_eq!(state.mode(), ViewMode::Editor);
        assert!(!state.editor().dirty);
        assert_eq!(state.status_pill(), ("", false));

        for c in " Silica!".chars() {
            let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: 0, pressed: true, repeat: false, mods: 0, ch: c as u32 });
            assert!(dirty);
            assert_eq!(cmd, FilesCommand::None);
        }
        state.handle_event(UiEvent::Key { usage: KEY_ENTER, pressed: true, repeat: false, mods: 0, ch: 0 });
        state.handle_event(UiEvent::Key { usage: 0x12, pressed: true, repeat: false, mods: 0, ch: 0 }); // 'o'
        state.handle_event(UiEvent::Key { usage: 0x0E, pressed: true, repeat: false, mods: 0, ch: 0 }); // 'k'
        state.handle_event(UiEvent::Key { usage: KEY_BACKSPACE, pressed: true, repeat: false, mods: 0, ch: 0 });

        assert_eq!(state.editor().content, "Hello Silica!\no");
        assert!(state.editor().dirty);
        assert_eq!(state.status_pill(), ("Modified · Ctrl+S", false));

        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_S, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::SaveDocument { name: String::from("notes.txt"), content: String::from("Hello Silica!\no") });

        state.mark_saved();
        assert!(!state.editor().dirty);
        assert_eq!(state.status_pill(), ("", false));

        // Esc returns cleanly to Table view when clean.
        state.handle_event(UiEvent::Key { usage: KEY_ESC, pressed: true, repeat: false, mods: 0, ch: 0 });
        assert_eq!(state.mode(), ViewMode::Table);
    }

    #[test]
    fn mid_run_capability_revocation_transitions_cleanly_without_panicking() {
        let mut state = FilesState::new();
        state.set_entries(sample_entries(), true, false, "Silica CoW");
        state.open_new_document(DEFAULT_NEW_DOC_NAME);
        state.handle_event(UiEvent::Key { usage: 0, pressed: true, repeat: false, mods: 0, ch: 'X' as u32 });
        assert_eq!(state.status_pill(), ("Modified · Ctrl+S", false));

        state.set_revoked(true);
        assert!(state.is_revoked());
        assert_eq!(state.status_pill(), ("Access Revoked", false));

        let (dirty, cmd) = state.handle_event(UiEvent::Key { usage: KEY_S, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 });
        assert!(dirty);
        assert_eq!(cmd, FilesCommand::None);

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
        assert_eq!(light_tbl_a, light_tbl_b, "Light table render must be deterministic");

        let (dark_tbl_a, _) = render_scene(ThemeKind::DarkPrism, false);
        let (dark_tbl_b, _) = render_scene(ThemeKind::DarkPrism, false);
        assert_eq!(dark_tbl_a, dark_tbl_b, "Dark table render must be deterministic");
        assert_ne!(light_tbl_a, dark_tbl_a, "Light and dark themes must produce distinct pixels");

        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::Window && n.name == "Files"));
        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::TabList));
        assert_eq!(a11y_tbl.nodes().iter().filter(|n| n.role == Role::Tab).count(), 6);
        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::Table));
        assert_eq!(a11y_tbl.nodes().iter().filter(|n| n.role == Role::Row).count(), 4);
        assert!(a11y_tbl.nodes().iter().any(|n| n.role == Role::Button && n.name == "New Document"));

        let (light_ed_a, a11y_ed) = render_scene(ThemeKind::DaylightQuartz, true);
        let (light_ed_b, _) = render_scene(ThemeKind::DaylightQuartz, true);
        assert_eq!(light_ed_a, light_ed_b, "Light editor render must be deterministic");

        let (dark_ed_a, _) = render_scene(ThemeKind::DarkPrism, true);
        let (dark_ed_b, _) = render_scene(ThemeKind::DarkPrism, true);
        assert_eq!(dark_ed_a, dark_ed_b, "Dark editor render must be deterministic");
        assert_ne!(light_ed_a, dark_ed_a);
        assert_ne!(light_tbl_a, light_ed_a);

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

        {
            let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }
        verify_entire_a11y_tree(&a11y, viewport);
        assert!(a11y.nodes().iter().any(|n| n.role == Role::Label && n.name == "No mounted data volume"));

        let new_id = a11y.nodes().iter().find(|n| n.role == Role::Button && n.name == "New Document").expect("New button").id;
        let (redraw, cmd) = state.perform_a11y_action(&mut a11y, new_id, Action::Activate).expect("activate New");
        assert!(redraw);
        assert_eq!(cmd, FilesCommand::NewText);
        assert_eq!(state.mode(), ViewMode::Table);
        state.open_editor_read_only("preview.txt", "Hello", "Preview");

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

    #[test]
    fn live_accent_change_updates_rendered_pixels() {
        let mut state = FilesState::new();
        state.set_entries(vec![FileEntry::new("notes.txt", false, 42, "")], true, false, String::from("Your files · RW"));
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();

        let mut teal = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        {
            let mut canvas = Canvas::new(&mut teal, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }

        assert!(!state.set_accent(AccentColor::SilicaTeal));
        assert!(state.set_accent(AccentColor::Rose));
        assert_eq!(state.accent(), AccentColor::Rose);

        let mut rose = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        {
            let mut canvas = Canvas::new(&mut rose, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            state.render(&mut canvas, &mut atlas, ThemeKind::DaylightQuartz, true, &mut a11y);
        }

        assert_ne!(teal, rose, "Files must repaint with the live system accent color");
    }
}
