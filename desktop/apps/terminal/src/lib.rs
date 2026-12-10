//! Pure `#![no_std]` M6 Silica desktop **Terminal** engine.
//!
//! Owns the bounded scrollback buffer, `console_grid::Grid` viewport cell
//! synchronization, command history, control-character sanitization via
//! `silica_rt::text::printable`, interactive Silica shell commands backed by
//! injected `silica.system.Manager` & `silica.session.Manager` telemetry,
//! keyboard/pointer event handling, frosted-glass single-row window chrome +
//! high-contrast ink rendering (`silica-ui`), and full `silica.ui.A11y` tree
//! publication.
//!
//! Strictly `#![no_std]` and `#![forbid(unsafe_code)]` with zero kernel
//! syscalls so the entire engine and renderer are tested directly on the host.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use console_grid::Grid;
use silica_protocols::ui::events::{MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, UiEvent};
use silica_rt::text::printable;
use silica_ui::a11y::{A11yNode, A11yTree, ACTION_FOCUS, ACTION_SCROLL_DOWN, ACTION_SCROLL_UP, Role, STATE_FOCUSED};
use silica_ui::chrome::{WindowHeaderHits, draw_window_header};
use silica_ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, draw_text, measure_text};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{Color, DARK_PRISM, ThemeKind, theme};

/// Default logical window width in pixels.
pub const DEFAULT_WIDTH: u32 = 640;
/// Default logical window height in pixels.
pub const DEFAULT_HEIGHT: u32 = 420;
/// Single-row frosted-glass header height in pixels (`36 px` per M6 design system).
pub const HEADER_HEIGHT: u32 = 36;
/// Horizontal inner padding inside the terminal ink pane (strict 4 px grid).
pub const PANE_PAD_X: i32 = 16;
/// Vertical inner padding inside the terminal ink pane (strict 4 px grid).
pub const PANE_PAD_Y: i32 = 12;
/// Monospace font size in pixels (`NotoSansMono`, `13 px / 20 px`).
pub const FONT_SIZE_PX: u16 = 13;
/// Line height in pixels for terminal rows (`20 px`).
pub const LINE_HEIGHT_PX: u32 = 20;
/// Maximum retained logical lines in scrollback history.
pub const MAX_SCROLLBACK_LINES: usize = 256;
/// Maximum retained submitted command history entries.
pub const MAX_HISTORY_ENTRIES: usize = 64;
/// Maximum interactive input line length in Unicode scalars.
pub const MAX_INPUT_CHARS: usize = 256;
/// Default prompt username when `session.Manager` is unavailable.
pub const DEFAULT_USER: &str = "silica";
/// Host label shown in the local prompt (`<user>@workstation:~$ `).
pub const PROMPT_HOST: &str = "workstation";

/// USB HID keyboard usage codes (Page 7) handled by the terminal.
pub mod hid {
    pub const KEY_A: u16 = 0x04;
    pub const KEY_C: u16 = 0x06;
    pub const KEY_E: u16 = 0x08;
    pub const KEY_L: u16 = 0x0F;
    pub const KEY_U: u16 = 0x18;
    pub const KEY_ENTER: u16 = 0x28;
    pub const KEY_BACKSPACE: u16 = 0x2A;
    pub const KEY_HOME: u16 = 0x4A;
    pub const KEY_PAGE_UP: u16 = 0x4B;
    pub const KEY_DELETE: u16 = 0x4C;
    pub const KEY_END: u16 = 0x4D;
    pub const KEY_PAGE_DOWN: u16 = 0x4E;
    pub const KEY_RIGHT: u16 = 0x4F;
    pub const KEY_LEFT: u16 = 0x50;
    pub const KEY_DOWN: u16 = 0x51;
    pub const KEY_UP: u16 = 0x52;
    pub const KEY_KP_ENTER: u16 = 0x58;
}

/// Semantic color category for one terminal line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Normal,
    Accent,
    Ok,
    Warn,
    Danger,
    Muted,
}

impl LineKind {
    /// Foreground ink color guaranteed WCAG AA (`>= 4.5:1`) against `surface_terminal`
    /// in both Daylight Quartz (`#1E2022`) and Dark Prism (`#0E161E`).
    #[inline]
    pub const fn color(self) -> Color {
        match self {
            Self::Normal => DARK_PRISM.text_primary,
            Self::Accent => DARK_PRISM.accent_primary,
            Self::Ok => DARK_PRISM.status_ok,
            Self::Warn => DARK_PRISM.status_warn,
            Self::Danger => DARK_PRISM.status_danger,
            Self::Muted => DARK_PRISM.text_secondary,
        }
    }
}

/// One sanitized logical line in the terminal scrollback history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalLine {
    /// Optional colored prompt prefix (rendered in cyan accent before `text`).
    pub prefix: String,
    /// Sanitized line body text.
    pub text: String,
    /// Semantic ink color for `text`.
    pub kind: LineKind,
}

/// Service summary record injected from `silica.system.Manager::list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRow {
    pub name: String,
    pub state: &'static str,
    pub failures: u32,
    pub provides: String,
}

/// Capability grant record injected from `silica.session.Manager::list_grants`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRow {
    pub grant_id: u64,
    pub app_name: String,
    pub scope_label: String,
    pub active: bool,
}

/// Live desktop session snapshot injected from `silica.session.Manager::status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub user: String,
    pub state: &'static str,
    pub tpm_verified: bool,
    pub dark_theme: bool,
    pub compositor_restarts: u32,
}

/// Error returned when a live capability-backed telemetry call fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelemetryError {
    /// The capability was revoked mid-run (`TransportError::Revoked` or deleted slot).
    Revoked,
    /// The peer service is restarting or temporarily unreachable.
    Unavailable,
}

/// Abstract telemetry source backing built-in shell commands (`uptime`, `status`,
/// `services`, `grants`). Implemented by real IPC clients in `src/main.rs` and by
/// deterministic mocks in host unit tests.
pub trait TelemetryProvider {
    fn uptime_secs(&self) -> u64;
    fn session_status(&mut self) -> Result<SessionSnapshot, TelemetryError>;
    fn list_grants(&mut self) -> Result<Vec<GrantRow>, TelemetryError>;
    fn list_services(&mut self) -> Result<Vec<ServiceRow>, TelemetryError>;
}

/// High-level action requested by terminal input or pointer handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalAction {
    /// No visible state changed.
    None,
    /// Terminal contents or cursor changed; redraw & commit surface.
    Redraw,
    /// User clicked `[split]` hairline chrome button.
    RequestSplit,
    /// User clicked `[expand]` hairline chrome button.
    RequestExpand,
    /// User clicked `[x]` hairline button or ran `exit`.
    RequestClose,
}

/// One wrapped visual row projected onto the terminal viewport.
#[derive(Clone, Debug)]
struct VisualRow {
    text: String,
    kind: LineKind,
    prefix_chars: usize,
}

/// Sanitize arbitrary untrusted text into printable single-line segments using
/// `silica_rt::text::printable`, stripping/replacing ANSI escape sequences, C0/C1/DEL
/// controls, and bare carriage returns so hostile output can never forge lines or
/// alter terminal state.
pub fn sanitize_text(raw: &str) -> Vec<String> {
    let safe = printable(raw);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for ch in safe.chars() {
        match ch {
            '\n' => {
                lines.push(core::mem::take(&mut cur));
            }
            '\r' => {}
            '\t' => cur.push_str("    "),
            c if c.is_control() => cur.push('?'),
            c => cur.push(c),
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

/// Sanitize a single-line string (replacing any embedded newlines or controls with `?`).
pub fn sanitize_inline(raw: &str) -> String {
    let safe = printable(raw);
    let mut out = String::with_capacity(safe.len());
    for ch in safe.chars() {
        match ch {
            '\n' | '\r' => out.push('?'),
            '\t' => out.push(' '),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

/// Decode a USB HID keyboard usage (Page 7) to an ASCII printable character when a
/// `UiEvent::Key` carries `ch == 0`.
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

/// Complete `#![no_std]` state for the Silica M6 Terminal application.
pub struct TerminalState {
    user: String,
    scrollback: Vec<TerminalLine>,
    history: Vec<String>,
    history_cursor: Option<usize>,
    draft_input: String,
    input: Vec<char>,
    cursor: usize,
    scroll_offset: usize,
    width: u32,
    height: u32,
    cell_w: u32,
    cols: u32,
    rows: u32,
    grid: Grid,
    visible_meta: Vec<(LineKind, usize)>,
    cursor_visual_row: Option<usize>,
    cursor_visual_col: usize,
}

impl Default for TerminalState {
    fn default() -> Self {
        Self::new(DEFAULT_WIDTH, DEFAULT_HEIGHT)
    }
}

impl TerminalState {
    /// Construct a fresh terminal sized for `(width, height)` logical pixels with a welcome banner.
    pub fn new(width: u32, height: u32) -> Self {
        let cell_w = measure_text(FontFamily::Mono, FONT_SIZE_PX, Weight::Regular, "M").0.max(7);
        let (cols, rows) = compute_grid_dims(width, height, cell_w);
        let grid = Grid::new(cols, rows).unwrap_or_else(|| Grid::new(1, 1).expect("1x1 grid fits"));
        let mut term = Self {
            user: String::from(DEFAULT_USER),
            scrollback: Vec::new(),
            history: Vec::new(),
            history_cursor: None,
            draft_input: String::new(),
            input: Vec::new(),
            cursor: 0,
            scroll_offset: 0,
            width: width.max(1),
            height: height.max(1),
            cell_w,
            cols,
            rows,
            grid,
            visible_meta: Vec::new(),
            cursor_visual_row: Some(0),
            cursor_visual_col: 0,
        };
        term.push_welcome_banner();
        term.sync_grid();
        term
    }

    /// Append the initial welcome banner lines.
    pub fn push_welcome_banner(&mut self) {
        self.push_line("Silica Terminal — capability-scoped local shell", LineKind::Accent);
        self.push_line("Type 'help' for commands, 'status --capabilities' for live grants.", LineKind::Muted);
        self.sync_grid();
    }

    /// Update the active username displayed in the prompt (sanitized).
    pub fn set_user(&mut self, user: &str) {
        let clean = sanitize_inline(user);
        if !clean.is_empty() && clean != self.user {
            self.user = clean;
            self.sync_grid();
        }
    }

    /// Formatted prompt string (`"<user>@workstation:~$ "`).
    pub fn prompt(&self) -> String {
        format!("{}@{}:~$ ", self.user, PROMPT_HOST)
    }

    /// Current surface pixel dimensions `(width, height)`.
    #[inline]
    pub const fn pixel_size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Current terminal character grid dimensions `(cols, rows)`.
    #[inline]
    pub const fn grid_size(&self) -> (u32, u32) {
        (self.cols, self.rows)
    }

    /// Borrow the synchronized `console_grid::Grid` holding the visible viewport cells.
    #[inline]
    pub fn grid(&self) -> &Grid {
        &self.grid
    }

    /// Current scrollback lines (oldest to newest).
    #[inline]
    pub fn scrollback(&self) -> &[TerminalLine] {
        &self.scrollback
    }

    /// Current command history entries (oldest to newest).
    #[inline]
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Current interactive input line as a `String`.
    pub fn input_text(&self) -> String {
        self.input.iter().collect()
    }

    /// Current cursor offset within `input_text()` (in Unicode scalars).
    #[inline]
    pub const fn cursor_index(&self) -> usize {
        self.cursor
    }

    /// Lines scrolled upward from the bottom live prompt (`0` = live prompt visible).
    #[inline]
    pub const fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    /// Resize the terminal to `(width, height)` logical pixels, reflowing wrapped rows
    /// and resizing `console_grid::Grid`.
    pub fn resize_pixels(&mut self, width: u32, height: u32) {
        let w = width.max(1);
        let h = height.max(1);
        self.width = w;
        self.height = h;
        let (cols, rows) = compute_grid_dims(w, h, self.cell_w);
        if cols != self.cols || rows != self.rows {
            self.cols = cols;
            self.rows = rows;
            let _ = self.grid.resize(cols, rows);
        }
        self.sync_grid();
    }

    /// Append sanitized text to scrollback, splitting on `\n` and enforcing [`MAX_SCROLLBACK_LINES`].
    pub fn push_line(&mut self, raw: &str, kind: LineKind) {
        for line in sanitize_text(raw) {
            self.push_raw_entry(String::new(), line, kind);
        }
    }

    /// Append a line with a cyan prompt prefix and sanitized body text.
    fn push_prompt_line(&mut self, prefix: String, body: &str, kind: LineKind) {
        let clean_body = sanitize_inline(body);
        self.push_raw_entry(prefix, clean_body, kind);
    }

    fn push_raw_entry(&mut self, prefix: String, text: String, kind: LineKind) {
        self.scrollback.push(TerminalLine { prefix, text, kind });
        if self.scrollback.len() > MAX_SCROLLBACK_LINES {
            let excess = self.scrollback.len() - MAX_SCROLLBACK_LINES;
            self.scrollback.drain(..excess);
        }
    }

    /// Clear all scrollback lines and reset scroll offset to 0.
    pub fn clear_scrollback(&mut self) {
        self.scrollback.clear();
        self.scroll_offset = 0;
        self.sync_grid();
    }

    /// Scroll upward into history by `lines` visual rows. Returns `true` if offset changed.
    pub fn scroll_up(&mut self, lines: usize) -> bool {
        if lines == 0 {
            return false;
        }
        let max_off = self.max_scroll_offset();
        let next = self.scroll_offset.saturating_add(lines).min(max_off);
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.sync_grid();
            true
        } else {
            false
        }
    }

    /// Scroll downward toward the live prompt by `lines` visual rows. Returns `true` if offset changed.
    pub fn scroll_down(&mut self, lines: usize) -> bool {
        if lines == 0 || self.scroll_offset == 0 {
            return false;
        }
        let next = self.scroll_offset.saturating_sub(lines);
        if next != self.scroll_offset {
            self.scroll_offset = next;
            self.sync_grid();
            true
        } else {
            false
        }
    }

    /// Handle pointer scroll wheel deltas (`dy > 0` scrolls up into history, `dy < 0` down).
    pub fn handle_wheel(&mut self, dy: i32) -> TerminalAction {
        if dy == 0 {
            return TerminalAction::None;
        }
        let step = (dy.unsigned_abs() as usize).saturating_mul(3).clamp(1, 12);
        let changed = if dy > 0 { self.scroll_up(step) } else { self.scroll_down(step) };
        if changed { TerminalAction::Redraw } else { TerminalAction::None }
    }

    /// Handle a pointer button event against the latest [`WindowHeaderHits`].
    pub fn handle_pointer_button(&mut self, button: u16, pressed: bool, x: i32, y: i32, hits: &WindowHeaderHits) -> TerminalAction {
        if button != 1 || !pressed {
            return TerminalAction::None;
        }
        if hits.close.contains(x, y) {
            return TerminalAction::RequestClose;
        }
        if hits.expand.contains(x, y) {
            return TerminalAction::RequestExpand;
        }
        if hits.split.contains(x, y) {
            return TerminalAction::RequestSplit;
        }
        TerminalAction::None
    }

    /// Handle a decoded [`UiEvent`] (keyboard, pointer wheel, pointer button).
    pub fn handle_ui_event(&mut self, ev: UiEvent, hits: &WindowHeaderHits, provider: &mut impl TelemetryProvider) -> TerminalAction {
        match ev {
            UiEvent::Key { usage, pressed: true, mods, ch } => self.handle_key(usage, mods, ch, provider),
            UiEvent::PointerWheel { dy, .. } => self.handle_wheel(dy),
            UiEvent::PointerButton { button, pressed, x, y, .. } => self.handle_pointer_button(button, pressed, x, y, hits),
            UiEvent::Close => TerminalAction::RequestClose,
            _ => TerminalAction::None,
        }
    }

    /// Process a single key press event.
    pub fn handle_key(&mut self, usage: u16, mods: u8, ch: u32, provider: &mut impl TelemetryProvider) -> TerminalAction {
        let ctrl = (mods & MOD_CTRL) != 0;
        let shift = (mods & MOD_SHIFT) != 0;
        let alt_or_super = (mods & (MOD_ALT | MOD_SUPER)) != 0;

        // Ctrl shortcuts
        if ctrl && !alt_or_super {
            match usage {
                hid::KEY_L => {
                    self.clear_scrollback();
                    return TerminalAction::Redraw;
                }
                hid::KEY_C => {
                    let prefix = self.prompt();
                    let mut cancelled = self.input_text();
                    cancelled.push_str("^C");
                    self.push_prompt_line(prefix, &cancelled, LineKind::Warn);
                    self.input.clear();
                    self.cursor = 0;
                    self.history_cursor = None;
                    self.draft_input.clear();
                    self.scroll_offset = 0;
                    self.sync_grid();
                    return TerminalAction::Redraw;
                }
                hid::KEY_A => {
                    if self.cursor != 0 {
                        self.cursor = 0;
                        self.sync_grid();
                        return TerminalAction::Redraw;
                    }
                    return TerminalAction::None;
                }
                hid::KEY_E => {
                    let end = self.input.len();
                    if self.cursor != end {
                        self.cursor = end;
                        self.sync_grid();
                        return TerminalAction::Redraw;
                    }
                    return TerminalAction::None;
                }
                hid::KEY_U => {
                    if self.cursor > 0 {
                        self.input.drain(..self.cursor);
                        self.cursor = 0;
                        self.scroll_offset = 0;
                        self.sync_grid();
                        return TerminalAction::Redraw;
                    }
                    return TerminalAction::None;
                }
                _ => return TerminalAction::None,
            }
        }

        if alt_or_super {
            return TerminalAction::None;
        }

        // Scrollback paging (`Shift+PgUp` / `Shift+PgDn`, or bare `PgUp` / `PgDn`)
        if usage == hid::KEY_PAGE_UP {
            let page = ((self.rows as usize) / 2).max(1);
            return if self.scroll_up(page) { TerminalAction::Redraw } else { TerminalAction::None };
        }
        if usage == hid::KEY_PAGE_DOWN {
            let page = ((self.rows as usize) / 2).max(1);
            return if self.scroll_down(page) { TerminalAction::Redraw } else { TerminalAction::None };
        }

        // Enter: submit command
        if usage == hid::KEY_ENTER || usage == hid::KEY_KP_ENTER || ch == b'\r' as u32 || ch == b'\n' as u32 {
            let line = self.input_text();
            self.input.clear();
            self.cursor = 0;
            self.history_cursor = None;
            self.draft_input.clear();
            self.scroll_offset = 0;
            return self.execute_line(&line, provider);
        }

        // Backspace
        if usage == hid::KEY_BACKSPACE || ch == 0x08 || ch == 0x7F {
            if self.cursor > 0 {
                self.cursor -= 1;
                self.input.remove(self.cursor);
                self.scroll_offset = 0;
                self.sync_grid();
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }

        // Delete
        if usage == hid::KEY_DELETE {
            if self.cursor < self.input.len() {
                self.input.remove(self.cursor);
                self.scroll_offset = 0;
                self.sync_grid();
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }

        // Horizontal cursor navigation
        if usage == hid::KEY_LEFT {
            if self.cursor > 0 {
                self.cursor -= 1;
                self.sync_grid();
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }
        if usage == hid::KEY_RIGHT {
            if self.cursor < self.input.len() {
                self.cursor += 1;
                self.sync_grid();
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }
        if usage == hid::KEY_HOME {
            if self.cursor != 0 {
                self.cursor = 0;
                self.sync_grid();
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }
        if usage == hid::KEY_END {
            let end = self.input.len();
            if self.cursor != end {
                self.cursor = end;
                self.sync_grid();
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }

        // Command history navigation (`Up` / `Down`)
        if usage == hid::KEY_UP {
            return if self.history_prev() { TerminalAction::Redraw } else { TerminalAction::None };
        }
        if usage == hid::KEY_DOWN {
            return if self.history_next() { TerminalAction::Redraw } else { TerminalAction::None };
        }

        // Printable text insertion
        let scalar = if ch >= 0x20 && ch != 0x7F { char::from_u32(ch) } else { hid_usage_to_ascii(usage, shift) };
        if let Some(c) = scalar
            && !c.is_control()
            && self.input.len() < MAX_INPUT_CHARS
        {
            self.input.insert(self.cursor, c);
            self.cursor += 1;
            self.scroll_offset = 0;
            self.sync_grid();
            return TerminalAction::Redraw;
        }

        TerminalAction::None
    }

    fn history_prev(&mut self) -> bool {
        if self.history.is_empty() {
            return false;
        }
        let next_idx = match self.history_cursor {
            None => {
                self.draft_input = self.input_text();
                self.history.len() - 1
            }
            Some(0) => return false,
            Some(i) => i - 1,
        };
        self.history_cursor = Some(next_idx);
        self.input = self.history[next_idx].chars().collect();
        self.cursor = self.input.len();
        self.scroll_offset = 0;
        self.sync_grid();
        true
    }

    fn history_next(&mut self) -> bool {
        let Some(cur) = self.history_cursor else {
            return false;
        };
        if cur + 1 < self.history.len() {
            let next_idx = cur + 1;
            self.history_cursor = Some(next_idx);
            self.input = self.history[next_idx].chars().collect();
        } else {
            self.history_cursor = None;
            let draft = core::mem::take(&mut self.draft_input);
            self.input = draft.chars().collect();
        }
        self.cursor = self.input.len();
        self.scroll_offset = 0;
        self.sync_grid();
        true
    }

    /// Execute one submitted command line (echoing it with the prompt, updating history,
    /// and querying live telemetry via `provider`).
    pub fn execute_line(&mut self, raw_line: &str, provider: &mut impl TelemetryProvider) -> TerminalAction {
        let clean = sanitize_inline(raw_line);
        let prefix = self.prompt();
        self.push_prompt_line(prefix, &clean, LineKind::Normal);

        let trimmed = clean.trim();
        if trimmed.is_empty() {
            self.sync_grid();
            return TerminalAction::Redraw;
        }

        // Record in bounded command history (skip consecutive duplicates).
        if self.history.last().map(String::as_str) != Some(trimmed) {
            if self.history.len() >= MAX_HISTORY_ENTRIES {
                self.history.remove(0);
            }
            self.history.push(String::from(trimmed));
        }

        let mut parts = trimmed.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        let arg1 = parts.next().unwrap_or("");

        match cmd {
            "help" => {
                self.push_line("Built-in commands:", LineKind::Accent);
                self.push_line("  help                     Show this command reference", LineKind::Normal);
                self.push_line("  clear                    Clear terminal scrollback", LineKind::Normal);
                self.push_line("  uname                    Display Silica OS kernel & runtime info", LineKind::Normal);
                self.push_line("  uptime                   Display monotonic system uptime", LineKind::Normal);
                self.push_line("  echo <text>              Print sanitized text", LineKind::Normal);
                self.push_line("  status [--capabilities]  Live session, TPM2, grants & services", LineKind::Normal);
                self.push_line("  services                 List services from silica.system.Manager", LineKind::Normal);
                self.push_line("  grants                   List active grants from silica.session.Manager", LineKind::Normal);
                self.push_line("  exit                     Close this Terminal window", LineKind::Normal);
                self.push_line("Keys: Up/Down history · Shift+PgUp/PgDn scroll · Ctrl+L clear · Ctrl+C cancel", LineKind::Muted);
            }
            "clear" => {
                self.scrollback.clear();
                self.scroll_offset = 0;
            }
            "uname" => {
                self.push_line("Silica OS 0.1 (capability-microkernel, no_std, userspace-drivers)", LineKind::Normal);
            }
            "uptime" => {
                let secs = provider.uptime_secs();
                let days = secs / 86_400;
                let hours = (secs / 3_600) % 24;
                let mins = (secs / 60) % 60;
                let rem = secs % 60;
                self.push_line(&format!("up {days}d {hours:02}h {mins:02}m {rem:02}s ({secs} s)"), LineKind::Normal);
            }
            "echo" => {
                let rest = trimmed.strip_prefix("echo").unwrap_or("").trim_start();
                self.push_line(rest, LineKind::Normal);
            }
            "status" => {
                let show_all_caps = arg1 == "--capabilities" || arg1 == "-c";
                self.cmd_status(provider, show_all_caps);
            }
            "services" => {
                self.cmd_services(provider);
            }
            "grants" => {
                self.cmd_grants(provider);
            }
            "exit" => {
                self.push_line("Closing terminal session.", LineKind::Muted);
                self.sync_grid();
                return TerminalAction::RequestClose;
            }
            _ => {
                self.push_line(&format!("{cmd}: command not found (type 'help')"), LineKind::Warn);
            }
        }

        self.sync_grid();
        TerminalAction::Redraw
    }

    fn cmd_status(&mut self, provider: &mut impl TelemetryProvider, detailed_caps: bool) {
        match provider.session_status() {
            Ok(st) => {
                self.set_user(&st.user);
                let tpm = if st.tpm_verified { "TPM2 Verified" } else { "Unverified (no TPM2)" };
                let theme_name = if st.dark_theme { "Dark Prism" } else { "Daylight Quartz" };
                self.push_line(
                    &format!("  session      {} ({}) | theme {} | comp restarts {}", st.user, st.state, theme_name, st.compositor_restarts),
                    LineKind::Normal,
                );
                self.push_line(&format!("  attestation  {tpm}"), if st.tpm_verified { LineKind::Ok } else { LineKind::Warn });
            }
            Err(TelemetryError::Revoked) => {
                self.push_line("  session      capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                self.push_line("  session      service unavailable", LineKind::Warn);
            }
        }

        match provider.list_grants() {
            Ok(grants) => {
                let active_count = grants.iter().filter(|g| g.active).count();
                self.push_line(&format!("  capabilities {active_count} active grant(s)"), LineKind::Ok);
                if detailed_caps || active_count <= 8 {
                    for g in grants.iter().filter(|g| g.active) {
                        self.push_line(
                            &format!("    #{:<3} {:<10} {}", g.grant_id, sanitize_inline(&g.app_name), sanitize_inline(&g.scope_label)),
                            LineKind::Normal,
                        );
                    }
                }
            }
            Err(TelemetryError::Revoked) => {
                self.push_line("  capabilities capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                self.push_line("  capabilities service unavailable", LineKind::Warn);
            }
        }

        match provider.list_services() {
            Ok(svcs) => {
                let running = svcs.iter().filter(|s| s.state == "running").count();
                let failed = svcs.iter().filter(|s| s.state == "failed").count();
                let summary_kind = if failed == 0 { LineKind::Ok } else { LineKind::Warn };
                self.push_line(&format!("  services     {running}/{} running, {failed} failed", svcs.len()), summary_kind);
                if !detailed_caps {
                    for s in svcs.iter().take(6) {
                        self.push_line(
                            &format!(
                                "    {:<12} {:<8} failures {:<2} {}",
                                sanitize_inline(&s.name),
                                s.state,
                                s.failures,
                                sanitize_inline(&s.provides)
                            ),
                            LineKind::Muted,
                        );
                    }
                    if svcs.len() > 6 {
                        self.push_line(&format!("    ... and {} more (run 'services')", svcs.len() - 6), LineKind::Muted);
                    }
                }
            }
            Err(TelemetryError::Revoked) => {
                self.push_line("  services     capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                self.push_line("  services     service unavailable", LineKind::Warn);
            }
        }
    }

    fn cmd_services(&mut self, provider: &mut impl TelemetryProvider) {
        match provider.list_services() {
            Ok(svcs) => {
                if svcs.is_empty() {
                    self.push_line("services: none reported", LineKind::Muted);
                    return;
                }
                self.push_line("  SERVICE      STATE    FAILS  PROVIDES", LineKind::Accent);
                for s in svcs {
                    let kind = match s.state {
                        "running" => LineKind::Normal,
                        "failed" => LineKind::Danger,
                        _ => LineKind::Muted,
                    };
                    self.push_line(
                        &format!("  {:<12} {:<8} {:<6} {}", sanitize_inline(&s.name), s.state, s.failures, sanitize_inline(&s.provides)),
                        kind,
                    );
                }
            }
            Err(TelemetryError::Revoked) => {
                self.push_line("services: capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                self.push_line("services: service unavailable", LineKind::Warn);
            }
        }
    }

    fn cmd_grants(&mut self, provider: &mut impl TelemetryProvider) {
        match provider.list_grants() {
            Ok(grants) => {
                let active: Vec<&GrantRow> = grants.iter().filter(|g| g.active).collect();
                if active.is_empty() {
                    self.push_line("grants: no active grants", LineKind::Muted);
                    return;
                }
                self.push_line("  ID   APP        SCOPE", LineKind::Accent);
                for g in active {
                    self.push_line(
                        &format!("  #{:<3} {:<10} {}", g.grant_id, sanitize_inline(&g.app_name), sanitize_inline(&g.scope_label)),
                        LineKind::Normal,
                    );
                }
            }
            Err(TelemetryError::Revoked) => {
                self.push_line("grants: capability revoked", LineKind::Danger);
            }
            Err(TelemetryError::Unavailable) => {
                self.push_line("grants: service unavailable", LineKind::Warn);
            }
        }
    }

    /// Project all scrollback lines plus the live prompt/input into wrapped visual rows.
    fn build_visual_rows(&self) -> (Vec<VisualRow>, usize, usize) {
        let cols = (self.cols as usize).max(1);
        let mut out = Vec::new();

        for entry in &self.scrollback {
            let prefix_chars = entry.prefix.chars().count();
            let mut combined = Vec::with_capacity(prefix_chars + entry.text.len());
            combined.extend(entry.prefix.chars());
            combined.extend(entry.text.chars());
            push_wrapped_chars(&mut out, &combined, cols, entry.kind, prefix_chars);
        }

        // Active prompt + input line
        let prompt = self.prompt();
        let prompt_chars = prompt.chars().count();
        let mut active_chars = Vec::with_capacity(prompt_chars + self.input.len());
        active_chars.extend(prompt.chars());
        active_chars.extend(self.input.iter().copied());

        let active_start_row = out.len();
        let cursor_linear = prompt_chars + self.cursor;
        push_wrapped_chars(&mut out, &active_chars, cols, LineKind::Normal, prompt_chars);

        // If the cursor sits right at an exact multiple of `cols` at the end of a non-empty
        // line, allocate a trailing blank row so the block cursor stays visible inside bounds.
        let cursor_row_in_active = cursor_linear / cols;
        let cursor_col = cursor_linear % cols;
        let cursor_abs_row = active_start_row + cursor_row_in_active;
        if cursor_abs_row >= out.len() {
            out.push(VisualRow { text: String::new(), kind: LineKind::Normal, prefix_chars: 0 });
        }

        (out, cursor_abs_row, cursor_col)
    }

    fn max_scroll_offset(&self) -> usize {
        let (rows, _, _) = self.build_visual_rows();
        rows.len().saturating_sub(self.rows as usize)
    }

    /// Synchronize the currently visible viewport slice into `self.grid: console_grid::Grid`.
    fn sync_grid(&mut self) {
        let (all_rows, cursor_abs_row, cursor_col) = self.build_visual_rows();
        let vis_rows = (self.rows as usize).max(1);
        let max_off = all_rows.len().saturating_sub(vis_rows);
        if self.scroll_offset > max_off {
            self.scroll_offset = max_off;
        }
        let end = all_rows.len().saturating_sub(self.scroll_offset);
        let start = end.saturating_sub(vis_rows);
        let slice = &all_rows[start..end];

        let mut fresh = Grid::new(self.cols, self.rows).unwrap_or_else(|| Grid::new(1, 1).expect("1x1 grid fits"));
        self.visible_meta.clear();
        for (idx, vrow) in slice.iter().enumerate() {
            if idx > 0 {
                fresh.write("\n");
            }
            fresh.write(&vrow.text);
            self.visible_meta.push((vrow.kind, vrow.prefix_chars));
        }
        self.grid = fresh;

        if self.scroll_offset == 0 && cursor_abs_row >= start && cursor_abs_row < end {
            self.cursor_visual_row = Some(cursor_abs_row - start);
            self.cursor_visual_col = cursor_col.min((self.cols as usize).saturating_sub(1));
        } else {
            self.cursor_visual_row = None;
            self.cursor_visual_col = 0;
        }
    }

    /// Concise accessible value summary for the `Role::Terminal` node (prompt + last output line).
    fn a11y_terminal_summary(&self) -> String {
        let mut out = String::new();
        if let Some(last) = self.scrollback.last() {
            let line = format!("{}{}", last.prefix, last.text);
            let truncated: String = line.chars().take(96).collect();
            out.push_str(&truncated);
            out.push_str(" | ");
        }
        let _ = write!(out, "{}{}", self.prompt(), self.input_text());
        if self.scroll_offset > 0 {
            let _ = write!(out, " (scrolled up {} lines)", self.scroll_offset);
        }
        out
    }

    /// Render the complete Terminal window (single-row frosted-glass header, high-contrast
    /// ink pane, `NotoSansMono` 13 px / 20 px text, cyan prompt, crisp block cursor, and
    /// subtle scrollback indicator) into `canvas`, populating `a11y` and returning header hits.
    pub fn render(
        &self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        theme_kind: ThemeKind,
        focused: bool,
        a11y: &mut A11yTree,
    ) -> WindowHeaderHits {
        let th = theme(theme_kind);
        let bounds = canvas.bounds();
        a11y.clear();
        if bounds.is_empty() {
            return WindowHeaderHits::default();
        }

        // Clear to transparent so the 12 px outer rounded corners composite cleanly.
        canvas.pixels.fill(0);

        let header_h = HEADER_HEIGHT.min(bounds.h);
        let header_rect = Rect::new(0, 0, bounds.w, header_h);
        let pane_rect = Rect::new(0, header_h as i32, bounds.w, bounds.h.saturating_sub(header_h));

        // 1. Pre-tint the top header backing with `canvas_bg_mid` inside the 12 px top corners
        //    so `draw_window_header`'s optical glass fill blends to WCAG-verified contrast
        //    in both Daylight Quartz and Dark Prism.
        {
            let mut hdr_clip = canvas.with_clip(header_rect);
            let extended_top = Rect::new(0, 0, bounds.w, header_h.saturating_add(12));
            fill_rounded_rect(&mut hdr_clip, extended_top, 12.0, th.canvas_bg_mid);
        }

        // 2. Render single-row frosted-glass window header (`36 px`, "Terminal", `[local]` badge,
        //    bare hairline `[split][expand][x]` controls) into a temporary A11y tree so we can
        //    parent it cleanly under our root `Role::Window` node with zero sibling overlap.
        let mut hdr_a11y = A11yTree::new();
        let hits = draw_window_header(canvas, atlas, th, header_rect, "Terminal", Some(("local", false)), &[], 0, focused, &mut hdr_a11y);

        // 3. Render Tier-2 high-contrast ink terminal pane (`theme.surface_terminal` in BOTH themes)
        //    with flush top meeting the header and 12 px sculpted bottom corners.
        if !pane_rect.is_empty() {
            let mut pane_clip = canvas.with_clip(pane_rect);
            let extended_bot = Rect::new(0, pane_rect.y - 12, bounds.w, pane_rect.h.saturating_add(12));
            fill_rounded_rect(&mut pane_clip, extended_bot, 12.0, th.surface_terminal);

            let cols = self.grid.size().0 as usize;
            let cells = self.grid.cells();
            let text_x = PANE_PAD_X;
            let base_y = pane_rect.y + PANE_PAD_Y;

            for (row_idx, &(kind, prefix_chars)) in self.visible_meta.iter().enumerate() {
                let row_y = base_y + (row_idx as i32) * (LINE_HEIGHT_PX as i32);
                if row_y + (LINE_HEIGHT_PX as i32) > pane_rect.bottom() - 4 {
                    break;
                }
                let cell_start = row_idx * cols;
                if cell_start + cols > cells.len() {
                    break;
                }
                let row_slice = &cells[cell_start..cell_start + cols];
                let trimmed_len = row_slice.iter().rposition(|&c| c != ' ').map_or(0, |p| p + 1);
                if trimmed_len == 0 {
                    continue;
                }

                if prefix_chars > 0 {
                    let split = prefix_chars.min(trimmed_len);
                    let prefix_str: String = row_slice[..split].iter().collect();
                    let next_x = draw_text(
                        &mut pane_clip,
                        atlas,
                        text_x,
                        row_y,
                        FontFamily::Mono,
                        FONT_SIZE_PX,
                        Weight::Regular,
                        DARK_PRISM.accent_primary,
                        &prefix_str,
                    );
                    if split < trimmed_len {
                        let rest_str: String = row_slice[split..trimmed_len].iter().collect();
                        draw_text(
                            &mut pane_clip,
                            atlas,
                            next_x,
                            row_y,
                            FontFamily::Mono,
                            FONT_SIZE_PX,
                            Weight::Regular,
                            kind.color(),
                            &rest_str,
                        );
                    }
                } else {
                    let line_str: String = row_slice[..trimmed_len].iter().collect();
                    draw_text(
                        &mut pane_clip,
                        atlas,
                        text_x,
                        row_y,
                        FontFamily::Mono,
                        FONT_SIZE_PX,
                        Weight::Regular,
                        kind.color(),
                        &line_str,
                    );
                }
            }

            // 4. Clean block cursor (solid accent when focused, hairline outline when unfocused;
            //    zero blinking timer so idle wakeups stay strictly 0).
            if let Some(cur_row) = self.cursor_visual_row {
                let cy = base_y + (cur_row as i32) * (LINE_HEIGHT_PX as i32);
                if cy + (LINE_HEIGHT_PX as i32) <= pane_rect.bottom() - 4 {
                    let cell_start = cur_row * cols;
                    let prefix_to_cursor: String = if cell_start + self.cursor_visual_col <= cells.len() {
                        cells[cell_start..cell_start + self.cursor_visual_col].iter().collect()
                    } else {
                        String::new()
                    };
                    let (pre_w, _) = measure_text(FontFamily::Mono, FONT_SIZE_PX, Weight::Regular, &prefix_to_cursor);
                    let cx = text_x + (pre_w as i32);
                    let cur_w = self.cell_w.max(8);
                    let cur_h = (FONT_SIZE_PX as u32) + 3;
                    let cur_rect = Rect::new(cx, cy + 1, cur_w, cur_h);
                    if cur_rect.right() <= pane_rect.right() - 8 {
                        if focused {
                            fill_rounded_rect(&mut pane_clip, cur_rect, 2.0, DARK_PRISM.accent_primary);
                            // Re-draw character under the block cursor in dark ink for crisp legibility.
                            if cell_start + self.cursor_visual_col < cells.len() {
                                let under = cells[cell_start + self.cursor_visual_col];
                                if under != ' ' {
                                    let mut ch_buf = [0u8; 4];
                                    let s = under.encode_utf8(&mut ch_buf);
                                    draw_text(
                                        &mut pane_clip,
                                        atlas,
                                        cx,
                                        cy,
                                        FontFamily::Mono,
                                        FONT_SIZE_PX,
                                        Weight::Regular,
                                        th.surface_terminal,
                                        s,
                                    );
                                }
                            }
                        } else {
                            stroke_rounded_rect(&mut pane_clip, cur_rect, 2.0, 1.0, DARK_PRISM.accent_primary);
                        }
                    }
                }
            }

            // 5. Subtle vertical scrollbar thumb & badge whenever scrolled back into history.
            let max_off = self.max_scroll_offset();
            if max_off > 0 && pane_rect.h > 32 && pane_rect.w > 48 {
                let track_h = pane_rect.h.saturating_sub(24);
                let total_rows = max_off + (self.rows as usize);
                let thumb_h = (((self.rows as usize) * (track_h as usize)) / total_rows.max(1)).clamp(20, track_h as usize) as u32;
                let travel = track_h.saturating_sub(thumb_h);
                // `scroll_offset == 0` -> thumb at bottom; `scroll_offset == max_off` -> thumb at top.
                let from_top = ((max_off - self.scroll_offset) * (travel as usize)) / max_off.max(1);
                let thumb_rect = Rect::new(pane_rect.right() - 8, pane_rect.y + 12 + (from_top as i32), 4, thumb_h);
                let thumb_col =
                    if self.scroll_offset > 0 { DARK_PRISM.accent_primary.with_alpha(200) } else { DARK_PRISM.text_muted.with_alpha(110) };
                fill_rounded_rect(&mut pane_clip, thumb_rect, 2.0, thumb_col);

                if self.scroll_offset > 0 {
                    let label = format!("+{} lines", self.scroll_offset);
                    let (lw, lh) = measure_text(FontFamily::Sans, 11, Weight::Medium, &label);
                    let bw = lw + 16;
                    let bh = 20u32;
                    let badge_r = Rect::new(pane_rect.right() - 16 - (bw as i32), pane_rect.bottom() - 12 - (bh as i32), bw, bh);
                    if badge_r.x >= pane_rect.x + 8 && badge_r.y >= pane_rect.y + 8 {
                        fill_rounded_rect(&mut pane_clip, badge_r, 4.0, DARK_PRISM.surface_elevated);
                        stroke_rounded_rect(&mut pane_clip, badge_r, 4.0, 1.0, DARK_PRISM.accent_primary);
                        draw_text(
                            &mut pane_clip,
                            atlas,
                            badge_r.x + 8,
                            badge_r.y + ((bh as i32 - lh as i32) / 2),
                            FontFamily::Sans,
                            11,
                            Weight::Medium,
                            DARK_PRISM.accent_primary,
                            &label,
                        );
                    }
                }
            }

            // Crisp 1 px outer perimeter border around the terminal pane (accent when focused).
            let border_col = if focused { th.accent_primary } else { th.glass_border };
            stroke_rounded_rect(&mut pane_clip, extended_bot, 12.0, if focused { 1.5 } else { 1.0 }, border_col);
        }

        // 6. Populate complete `A11yTree` (Window -> Header controls + Terminal pane)
        //    with zero sibling overlap and strict viewport containment.
        let win_id = a11y.push(
            A11yNode::new(0, Role::Window, "Terminal", if focused { "Focused" } else { "Inactive" }, bounds)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS),
        );
        let mut id_map: Vec<(u32, u32)> = Vec::with_capacity(hdr_a11y.nodes().len());
        for node in hdr_a11y.nodes() {
            let mapped_parent =
                if node.parent == 0 { win_id } else { id_map.iter().find(|&&(old, _)| old == node.parent).map_or(win_id, |&(_, new)| new) };
            let new_id = a11y.push(
                A11yNode::new(mapped_parent, node.role, node.name.clone(), node.value.clone(), node.bounds)
                    .with_state(node.state_flags)
                    .with_actions(node.actions),
            );
            id_map.push((node.id, new_id));
        }
        if !pane_rect.is_empty() {
            a11y.push(
                A11yNode::new(win_id, Role::Terminal, "Terminal Output", self.a11y_terminal_summary(), pane_rect)
                    .with_state(if focused { STATE_FOCUSED } else { 0 })
                    .with_actions(ACTION_FOCUS | ACTION_SCROLL_UP | ACTION_SCROLL_DOWN),
            );
        }

        hits
    }
}

fn compute_grid_dims(width: u32, height: u32, cell_w: u32) -> (u32, u32) {
    let inner_w = width.saturating_sub((PANE_PAD_X as u32) * 2 + 12);
    let inner_h = height.saturating_sub(HEADER_HEIGHT + (PANE_PAD_Y as u32) * 2);
    let cols = (inner_w / cell_w.max(1)).clamp(8, 240);
    let rows = (inner_h / LINE_HEIGHT_PX).clamp(2, 120);
    (cols, rows)
}

fn push_wrapped_chars(out: &mut Vec<VisualRow>, chars: &[char], cols: usize, kind: LineKind, prefix_chars: usize) {
    if chars.is_empty() {
        out.push(VisualRow { text: String::new(), kind, prefix_chars: 0 });
        return;
    }
    let mut offset = 0usize;
    let mut rem_prefix = prefix_chars;
    while offset < chars.len() {
        let end = (offset + cols).min(chars.len());
        let chunk = &chars[offset..end];
        let row_prefix = rem_prefix.min(chunk.len());
        rem_prefix = rem_prefix.saturating_sub(row_prefix);
        out.push(VisualRow { text: chunk.iter().collect(), kind, prefix_chars: row_prefix });
        offset = end;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use silica_ui::a11y::{verify_no_sibling_overlap, verify_within_bounds};
    use silica_ui::png::fnv1a_bgra;
    use silica_ui::tokens::{DARK_PRISM, DAYLIGHT_QUARTZ};

    struct MockTelemetry {
        uptime: u64,
        session: Result<SessionSnapshot, TelemetryError>,
        grants: Result<Vec<GrantRow>, TelemetryError>,
        services: Result<Vec<ServiceRow>, TelemetryError>,
    }

    impl MockTelemetry {
        fn healthy() -> Self {
            Self {
                uptime: 90_061,
                session: Ok(SessionSnapshot {
                    user: String::from("silica"),
                    state: "active",
                    tpm_verified: true,
                    dark_theme: true,
                    compositor_restarts: 0,
                }),
                grants: Ok(vec![
                    GrantRow { grant_id: 1, app_name: String::from("Terminal"), scope_label: String::from("Surface"), active: true },
                    GrantRow { grant_id: 2, app_name: String::from("Terminal"), scope_label: String::from("A11y"), active: true },
                    GrantRow { grant_id: 3, app_name: String::from("Terminal"), scope_label: String::from("Terminal"), active: true },
                ]),
                services: Ok(vec![
                    ServiceRow {
                        name: String::from("compositor"),
                        state: "running",
                        failures: 0,
                        provides: String::from("silica.ui.Compositor"),
                    },
                    ServiceRow {
                        name: String::from("sessiond"),
                        state: "running",
                        failures: 0,
                        provides: String::from("silica.session.Manager"),
                    },
                ]),
            }
        }
    }

    impl TelemetryProvider for MockTelemetry {
        fn uptime_secs(&self) -> u64 {
            self.uptime
        }
        fn session_status(&mut self) -> Result<SessionSnapshot, TelemetryError> {
            self.session.clone()
        }
        fn list_grants(&mut self) -> Result<Vec<GrantRow>, TelemetryError> {
            self.grants.clone()
        }
        fn list_services(&mut self) -> Result<Vec<ServiceRow>, TelemetryError> {
            self.services.clone()
        }
    }

    fn all_scrollback_text(term: &TerminalState) -> String {
        let mut s = String::new();
        for l in term.scrollback() {
            s.push_str(&l.prefix);
            s.push_str(&l.text);
            s.push('\n');
        }
        s
    }

    fn type_str(term: &mut TerminalState, text: &str, prov: &mut MockTelemetry) {
        for c in text.chars() {
            assert_eq!(term.handle_key(0, 0, c as u32, prov), TerminalAction::Redraw);
        }
    }

    #[test]
    fn built_in_commands_telemetry_and_clear() {
        let mut prov = MockTelemetry::healthy();
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);

        assert_eq!(term.execute_line("help", &mut prov), TerminalAction::Redraw);
        let text = all_scrollback_text(&term);
        assert!(text.contains("Built-in commands:"));
        assert!(text.contains("status [--capabilities]"));

        assert_eq!(term.execute_line("uname", &mut prov), TerminalAction::Redraw);
        assert!(all_scrollback_text(&term).contains("Silica OS"));

        assert_eq!(term.execute_line("uptime", &mut prov), TerminalAction::Redraw);
        assert!(all_scrollback_text(&term).contains("up 1d 01h 01m 01s"));

        assert_eq!(term.execute_line("echo hello silica", &mut prov), TerminalAction::Redraw);
        assert!(all_scrollback_text(&term).contains("hello silica"));

        assert_eq!(term.execute_line("status --capabilities", &mut prov), TerminalAction::Redraw);
        let text = all_scrollback_text(&term);
        assert!(text.contains("TPM2 Verified"));
        assert!(text.contains("3 active grant(s)"));
        assert!(text.contains("2/2 running, 0 failed"));

        assert_eq!(term.execute_line("services", &mut prov), TerminalAction::Redraw);
        assert!(all_scrollback_text(&term).contains("silica.ui.Compositor"));

        assert_eq!(term.execute_line("grants", &mut prov), TerminalAction::Redraw);
        assert!(all_scrollback_text(&term).contains("#3"));

        assert_eq!(term.execute_line("clear", &mut prov), TerminalAction::Redraw);
        assert!(term.scrollback().is_empty());

        assert_eq!(term.execute_line("exit", &mut prov), TerminalAction::RequestClose);
    }

    #[test]
    fn revoked_capabilities_report_gracefully_without_panicking() {
        let mut prov = MockTelemetry {
            uptime: 42,
            session: Err(TelemetryError::Revoked),
            grants: Err(TelemetryError::Revoked),
            services: Err(TelemetryError::Revoked),
        };
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);

        assert_eq!(term.execute_line("status --capabilities", &mut prov), TerminalAction::Redraw);
        assert_eq!(term.execute_line("services", &mut prov), TerminalAction::Redraw);
        assert_eq!(term.execute_line("grants", &mut prov), TerminalAction::Redraw);

        let text = all_scrollback_text(&term);
        assert!(text.contains("session      capability revoked"));
        assert!(text.contains("capabilities capability revoked"));
        assert!(text.contains("services     capability revoked"));
        assert!(text.contains("services: capability revoked"));
        assert!(text.contains("grants: capability revoked"));
    }

    #[test]
    fn keyboard_editing_history_and_scrollback() {
        let mut prov = MockTelemetry::healthy();
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);

        // Type "ehco hi", edit with Left/Backspace/Right/Home/End into "echo hi"
        type_str(&mut term, "ehco hi", &mut prov);
        assert_eq!(term.input_text(), "ehco hi");
        assert_eq!(term.handle_key(hid::KEY_HOME, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.cursor_index(), 0);
        assert_eq!(term.handle_key(hid::KEY_RIGHT, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.handle_key(hid::KEY_DELETE, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.handle_key(hid::KEY_RIGHT, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.handle_key(0, 0, 'h' as u32, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "echo hi");
        assert_eq!(term.handle_key(hid::KEY_END, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.cursor_index(), 7);
        assert_eq!(term.handle_key(hid::KEY_ENTER, 0, 0, &mut prov), TerminalAction::Redraw);

        // Second command
        type_str(&mut term, "uname", &mut prov);
        assert_eq!(term.handle_key(hid::KEY_ENTER, 0, 0, &mut prov), TerminalAction::Redraw);

        // Draft preservation + Up/Down history browsing
        type_str(&mut term, "draft", &mut prov);
        assert_eq!(term.handle_key(hid::KEY_UP, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "uname");
        assert_eq!(term.handle_key(hid::KEY_UP, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "echo hi");
        assert_eq!(term.handle_key(hid::KEY_DOWN, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "uname");
        assert_eq!(term.handle_key(hid::KEY_DOWN, 0, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "draft");

        // Ctrl+C cancels draft
        assert_eq!(term.handle_key(hid::KEY_C, MOD_CTRL, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "");
        assert!(all_scrollback_text(&term).contains("draft^C"));

        // Fill scrollback past viewport height & test Shift+PgUp/PgDn + mouse wheel
        for i in 0..40 {
            term.push_line(&format!("line-{i:02}"), LineKind::Normal);
        }
        term.sync_grid();
        assert_eq!(term.scroll_offset(), 0);
        assert_eq!(term.handle_key(hid::KEY_PAGE_UP, MOD_SHIFT, 0, &mut prov), TerminalAction::Redraw);
        assert!(term.scroll_offset() > 0);
        let after_pgup = term.scroll_offset();
        assert_eq!(term.handle_wheel(1), TerminalAction::Redraw);
        assert!(term.scroll_offset() > after_pgup);
        assert_eq!(term.handle_key(hid::KEY_PAGE_DOWN, MOD_SHIFT, 0, &mut prov), TerminalAction::Redraw);
        assert!(term.scroll_offset() < after_pgup + 3);

        // Ctrl+L clears scrollback and resets scroll_offset
        assert_eq!(term.handle_key(hid::KEY_L, MOD_CTRL, 0, &mut prov), TerminalAction::Redraw);
        assert!(term.scrollback().is_empty());
        assert_eq!(term.scroll_offset(), 0);

        // Bounded scrollback invariant (<= MAX_SCROLLBACK_LINES)
        for i in 0..(MAX_SCROLLBACK_LINES + 50) {
            term.push_line(&format!("row-{i}"), LineKind::Normal);
        }
        assert_eq!(term.scrollback().len(), MAX_SCROLLBACK_LINES);
    }

    #[test]
    fn control_character_sanitization_strips_hostile_escapes() {
        let mut prov = MockTelemetry::healthy();
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);

        let hostile = "echo \x1b[31mred\x1b[0m \x1b]0;pwned\x07 real\rforged \u{009b}2J\u{007f}";
        term.execute_line(hostile, &mut prov);

        let text = all_scrollback_text(&term);
        assert!(!text.contains('\x1b'), "ESC must never survive sanitization");
        assert!(!text.contains('\x07'), "BEL must never survive sanitization");
        assert!(!text.contains('\r'), "raw CR must never survive sanitization");
        assert!(!text.contains('\u{009b}'), "C1 CSI must never survive sanitization");
        assert!(!text.contains('\u{007f}'), "DEL must never survive sanitization");
        assert!(text.contains("?[31mred?[0m"));
        assert!(text.contains("real?forged"));

        // Verify hostile service/grant strings are also sanitized cleanly.
        prov.services = Ok(vec![ServiceRow {
            name: String::from("evil\x1b[2Jsvc"),
            state: "running",
            failures: 0,
            provides: String::from("proto\rspoof"),
        }]);
        term.execute_line("services", &mut prov);
        let text2 = all_scrollback_text(&term);
        assert!(!text2.contains('\x1b'));
        assert!(!text2.contains('\r'));
        assert!(text2.contains("evil?[2Jsvc"));
        assert!(text2.contains("proto?spoof"));
    }

    #[test]
    fn render_both_themes_a11y_invariants_wcag_and_determinism() {
        // Verify all terminal ink colors meet WCAG AA >= 4.5:1 on both theme terminal surfaces.
        for th in [&DAYLIGHT_QUARTZ, &DARK_PRISM] {
            for kind in [LineKind::Normal, LineKind::Accent, LineKind::Ok, LineKind::Warn, LineKind::Danger, LineKind::Muted] {
                let ratio = Color::contrast_ratio(kind.color(), th.surface_terminal);
                assert!(ratio >= 4.5, "terminal {:?} on {:?} contrast {ratio:.2} < 4.5", kind, th.kind);
            }
        }

        let mut prov = MockTelemetry::healthy();
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        term.execute_line("status --capabilities", &mut prov);
        type_str(&mut term, "uptime", &mut prov);

        let mut atlas = GlyphAtlas::new();
        let viewport = Rect::new(0, 0, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        let px_count = (DEFAULT_WIDTH as usize) * (DEFAULT_HEIGHT as usize);

        let mut hashes = [0u64; 2];
        for (idx, kind) in [ThemeKind::DaylightQuartz, ThemeKind::DarkPrism].iter().enumerate() {
            let mut buf_a = vec![0u32; px_count];
            let mut a11y_a = A11yTree::new();
            let hits = {
                let mut canvas = Canvas::new(&mut buf_a, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
                term.render(&mut canvas, &mut atlas, *kind, true, &mut a11y_a)
            };

            // Deterministic second render into fresh buffer
            let mut buf_b = vec![0u32; px_count];
            let mut a11y_b = A11yTree::new();
            {
                let mut canvas = Canvas::new(&mut buf_b, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
                term.render(&mut canvas, &mut atlas, *kind, true, &mut a11y_b);
            }

            let h_a = fnv1a_bgra(&buf_a);
            let h_b = fnv1a_bgra(&buf_b);
            assert_eq!(h_a, h_b, "{kind:?} render must be bit-deterministic");
            assert_ne!(h_a, 0);
            hashes[idx] = h_a;

            // Header hit targets valid & responsive
            assert!(!hits.split.is_empty() && !hits.expand.is_empty() && !hits.close.is_empty());
            assert_eq!(term.handle_pointer_button(1, true, hits.close.x + 2, hits.close.y + 2, &hits), TerminalAction::RequestClose);
            assert_eq!(term.handle_pointer_button(1, true, hits.expand.x + 2, hits.expand.y + 2, &hits), TerminalAction::RequestExpand);
            assert_eq!(term.handle_pointer_button(1, true, hits.split.x + 2, hits.split.y + 2, &hits), TerminalAction::RequestSplit);

            // A11y invariants: non-empty, contains Window + header buttons + Terminal node,
            // strictly inside viewport, zero sibling overlap under every parent.
            assert!(!a11y_a.nodes().is_empty());
            assert!(a11y_a.nodes().iter().any(|n| n.role == Role::Window));
            let term_node = a11y_a.nodes().iter().find(|n| n.role == Role::Terminal).expect("Role::Terminal node present");
            assert_eq!(term_node.actions, ACTION_FOCUS | ACTION_SCROLL_UP | ACTION_SCROLL_DOWN);
            assert!(term_node.value.contains("uptime"));

            verify_within_bounds(&a11y_a, viewport).expect("all a11y bounds within viewport");
            verify_no_sibling_overlap(&a11y_a, 0).expect("root siblings non-overlapping");
            for n in a11y_a.nodes() {
                verify_no_sibling_overlap(&a11y_a, n.id).expect("children non-overlapping");
            }
        }
        assert_ne!(hashes[0], hashes[1], "Daylight Quartz and Dark Prism renders must differ");
    }

    #[test]
    fn grid_sync_and_resize_preserve_scrollback_and_history() {
        let mut prov = MockTelemetry::healthy();
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);

        term.execute_line("echo alpha-one", &mut prov);
        term.execute_line("echo beta-two", &mut prov);
        type_str(&mut term, "partial-cmd", &mut prov);

        let before_scrollback = term.scrollback().to_vec();
        let before_history = term.history().to_vec();
        let (cols0, rows0) = term.grid().size();
        assert!(cols0 >= 8 && rows0 >= 2);
        let grid_text: String = term.grid().cells().iter().collect();
        assert!(grid_text.contains("alpha-one"));
        assert!(grid_text.contains("beta-two"));
        assert!(grid_text.contains("partial-cmd"));

        // Resize smaller (tiled) and larger (maximized): scrollback, history, and input stay intact.
        term.resize_pixels(360, 220);
        assert_eq!(term.scrollback(), before_scrollback.as_slice());
        assert_eq!(term.history(), before_history.as_slice());
        assert_eq!(term.input_text(), "partial-cmd");

        term.resize_pixels(1280, 720);
        let (cols1, rows1) = term.grid().size();
        assert!(cols1 > cols0 && rows1 > rows0);
        assert_eq!(term.scrollback(), before_scrollback.as_slice());
        assert_eq!(term.history(), before_history.as_slice());
        let resized_grid_text: String = term.grid().cells().iter().collect();
        assert!(resized_grid_text.contains("beta-two"));
        assert!(resized_grid_text.contains("partial-cmd"));
    }
}
