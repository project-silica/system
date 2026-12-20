//! Pure `#![no_std]` M6 Silica desktop **Terminal** engine.
//!
//! Owns the bounded scrollback buffer, `console_grid::Grid` viewport cell
//! synchronization, command history, control-character sanitization via
//! `silica_rt::text::printable`, interactive Silica shell commands backed by
//! injected `silica.system.Manager` & `silica.session.Manager` telemetry,
//! real `silica-ui` widgets (`ScrollbarState`, `ButtonState`, `ContextMenuState`),
//! click-and-drag text selection + focus-gated clipboard (`Ctrl+Shift+C`/`V`),
//! frosted-glass single-row window chrome (`glass::header`) + high-contrast
//! ink rendering, and full `silica.ui.A11y` tree publication.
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
use silica_protocols::ui::a11y::{Action as A11yAction, Error as A11yError};
use silica_protocols::ui::events::{CONFIGURE_FOCUSED, MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER, UiEvent};
use silica_protocols::ui::surface::Cursor;
use silica_rt::text::printable;
use silica_ui::a11y::{A11yNode, A11yTree, ACTION_FOCUS, ACTION_SCROLL_DOWN, ACTION_SCROLL_UP, Role, STATE_FOCUSED};
use silica_ui::chrome::{WINDOW_HEADER_TABBED_H, WindowHeaderButton, WindowHeaderHits, WindowHeaderOpts, graft_header_a11y};
use silica_ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_ui::font::{FontFamily, GlyphAtlas, Weight, char_index_at_x, draw_text, measure_text, x_for_char_index};
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::icons::SvgIcon;
use silica_ui::kit::glass;
use silica_ui::tokens::{AccentColor, Color, DARK_PRISM, Theme, ThemeKind};
use silica_ui::widgets::{
    ButtonState, ContextMenuEvent, ContextMenuItem, ContextMenuLayout, ContextMenuState, ScrollbarEvent, ScrollbarState, draw_context_menu,
    draw_scrollbar,
};

/// Default logical window width in pixels.
pub const DEFAULT_WIDTH: u32 = 640;
/// Default logical window height in pixels.
pub const DEFAULT_HEIGHT: u32 = 420;
/// Glass title and session strip.
pub const HEADER_HEIGHT: u32 = WINDOW_HEADER_TABBED_H;
/// Horizontal inner padding inside the terminal ink pane (strict 4 px grid).
pub const PANE_PAD_X: i32 = 20;
/// Vertical inner padding inside the terminal ink pane (strict 4 px grid).
pub const PANE_PAD_Y: i32 = 16;
/// Reserved right-side scrollbar gutter width so text and block cursor never clip.
const SCROLLBAR_GUTTER_W: u32 = 16;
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

// Right-click context menu item IDs.
const CTX_COPY: u32 = 1;
const CTX_PASTE: u32 = 2;
const CTX_CLEAR: u32 = 3;

/// USB HID keyboard usage codes (Page 7) re-exported from [`silica_ui::keys`].
pub use silica_ui::keys as hid;
pub use silica_ui::keys::hid_usage_to_ascii;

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

fn terminal_paper(th: &Theme) -> Color {
    if th.kind.is_dark() { Color::rgb(14, 18, 28) } else { Color::rgb(253, 254, 255) }
}

impl LineKind {
    /// Foreground ink color guaranteed WCAG AA (`>= 4.5:1`) against `surface_terminal`
    /// in both Light (`#1E2022`) and Dark (`#0E161E`).
    #[inline]
    pub const fn color(self) -> Color {
        self.ink(&DARK_PRISM)
    }

    const fn ink(self, th: &Theme) -> Color {
        match self {
            Self::Normal => th.text_primary,
            Self::Accent => th.accent_primary,
            Self::Ok => th.status_ok,
            Self::Warn => th.status_warn,
            Self::Danger => th.status_danger,
            Self::Muted => th.text_secondary,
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminalAction {
    /// No visible state changed.
    None,
    /// Terminal contents or cursor changed; redraw & commit surface.
    Redraw,
    /// Store selected UTF-8 text in the focus-gated desktop clipboard (`surface.clipboard_set`).
    Copy(String),
    /// Request UTF-8 text from the focus-gated desktop clipboard (`surface.clipboard_get`).
    RequestPaste,
    /// User clicked `[minimize]` hairline chrome button.
    RequestMinimize,
    /// User clicked `[split]` hairline chrome button.
    RequestSplit,
    /// User clicked `[expand]` / `[restore]` hairline chrome button.
    RequestExpand,
    /// User clicked `[x]` hairline button, ran `exit`, or pressed `Ctrl+D` on empty line.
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

mod tabs;
pub use tabs::TerminalWindow;

/// Complete `#![no_std]` state for the Silica M6 Terminal application.
pub struct TerminalState {
    shell: shell::Shell,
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
    maximized_or_tiled: bool,
    accent: AccentColor,
    cell_w: u32,
    cols: u32,
    rows: u32,
    grid: Grid,
    cached_visual_rows: Vec<VisualRow>,
    viewport_start_row: usize,
    visible_meta: Vec<(LineKind, usize)>,
    cursor_visual_row: Option<usize>,
    cursor_visual_col: usize,
    scrollbar: ScrollbarState,
    scrollbar_track_rect: Rect,
    pill_btn: ButtonState,
    pill_rect: Rect,
    pane_rect: Rect,
    header_hits: WindowHeaderHits,
    hovered_header_btn: Option<WindowHeaderButton>,
    pressed_header_btn: Option<WindowHeaderButton>,
    hovered_pane: bool,
    sel_anchor: Option<(usize, usize)>,
    sel_cursor: Option<(usize, usize)>,
    selecting: bool,
    search: Option<String>,
    found: Option<usize>,
    current_tab: usize,
    tab_count: usize,
    context_menu: ContextMenuState,
    context_menu_layout: ContextMenuLayout,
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
        let w = width.max(1);
        let h = height.max(1);
        let (cols, rows) = compute_grid_dims(w, h, cell_w);
        let grid = Grid::new(cols, rows).unwrap_or_else(|| Grid::new(1, 1).expect("1x1 grid fits"));
        let mut term = Self {
            shell: shell::Shell::default(),
            user: String::from(DEFAULT_USER),
            scrollback: Vec::new(),
            history: Vec::new(),
            history_cursor: None,
            draft_input: String::new(),
            input: Vec::new(),
            cursor: 0,
            scroll_offset: 0,
            width: w,
            height: h,
            maximized_or_tiled: false,
            accent: AccentColor::SilicaTeal,
            cell_w,
            cols,
            rows,
            grid,
            cached_visual_rows: Vec::new(),
            viewport_start_row: 0,
            visible_meta: Vec::new(),
            cursor_visual_row: Some(0),
            cursor_visual_col: 0,
            scrollbar: ScrollbarState::default(),
            scrollbar_track_rect: Rect::EMPTY,
            pill_btn: ButtonState::new(),
            pill_rect: Rect::EMPTY,
            pane_rect: Rect::new(0, HEADER_HEIGHT.min(h) as i32, w, h.saturating_sub(HEADER_HEIGHT.min(h))),
            header_hits: WindowHeaderHits::default(),
            hovered_header_btn: None,
            pressed_header_btn: None,
            hovered_pane: false,
            sel_anchor: None,
            sel_cursor: None,
            selecting: false,
            search: None,
            found: None,
            current_tab: 0,
            tab_count: 1,
            context_menu: ContextMenuState::new(),
            context_menu_layout: ContextMenuLayout::default(),
        };
        term.recompute_layout_rects();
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

    /// Update the live system accent palette used when rendering Terminal.
    pub fn set_accent(&mut self, accent: AccentColor) -> bool {
        if self.accent == accent {
            return false;
        }
        self.accent = accent;
        true
    }

    /// Update maximized/tiled presentation mode (0 px vs 12 px corners & Restore icon).
    pub fn set_maximized_or_tiled(&mut self, val: bool) -> bool {
        if self.maximized_or_tiled == val {
            return false;
        }
        self.maximized_or_tiled = val;
        true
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
        format!("{}@{}:{}$ ", self.user, PROMPT_HOST, self.shell.path())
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

    /// Current vertical scrollbar widget state.
    #[inline]
    pub const fn scrollbar(&self) -> &ScrollbarState {
        &self.scrollbar
    }

    /// Current scrollbar track rect from the most recent layout/render.
    #[inline]
    pub const fn scrollbar_track_rect(&self) -> Rect {
        self.scrollbar_track_rect
    }

    /// Current clickable `"+N lines"` pill rect (empty when `scroll_offset == 0`).
    #[inline]
    pub const fn pill_rect(&self) -> Rect {
        self.pill_rect
    }

    /// Current terminal pane rect.
    #[inline]
    pub const fn pane_rect(&self) -> Rect {
        self.pane_rect
    }

    /// Whether a non-empty text selection is active.
    pub fn has_selection(&self) -> bool {
        matches!((self.sel_anchor, self.sel_cursor), (Some(a), Some(b)) if a != b)
    }

    /// Extract currently selected text across wrapped visual rows, joining rows with `'\n'`.
    pub fn selected_text(&self) -> Option<String> {
        let (Some(a), Some(b)) = (self.sel_anchor, self.sel_cursor) else {
            return None;
        };
        if a == b || self.cached_visual_rows.is_empty() {
            return None;
        }
        let ((r0, c0), (r1, c1)) = if a <= b { (a, b) } else { (b, a) };
        let last_row = self.cached_visual_rows.len().saturating_sub(1);
        let r0 = r0.min(last_row);
        let r1 = r1.min(last_row);
        let mut out = String::new();
        for (r, vrow) in self.cached_visual_rows.iter().enumerate().take(r1 + 1).skip(r0) {
            if r > r0 {
                out.push('\n');
            }
            let row_chars: Vec<char> = vrow.text.chars().collect();
            let start = if r == r0 { c0.min(row_chars.len()) } else { 0 };
            let end = if r == r1 { c1.min(row_chars.len()) } else { row_chars.len() };
            if start < end {
                let seg: String = row_chars[start..end].iter().collect();
                out.push_str(seg.trim_end_matches(' '));
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    /// Clear any active mouse text selection.
    pub fn clear_selection(&mut self) {
        self.sel_anchor = None;
        self.sel_cursor = None;
        self.selecting = false;
    }

    /// Paste UTF-8 text received from `surface.clipboard_get()` at the input cursor.
    pub fn paste_text(&mut self, text: &str) -> bool {
        if let Some(query) = &mut self.search {
            query.extend(text.chars().filter(|c| !c.is_control()).take(128usize.saturating_sub(query.chars().count())));
            self.found = None;
            self.find(false);
            return true;
        }
        let clean = sanitize_inline(text);
        if clean.is_empty() {
            return false;
        }
        let mut inserted = false;
        for ch in clean.chars() {
            if self.input.len() >= MAX_INPUT_CHARS {
                break;
            }
            if !ch.is_control() {
                self.input.insert(self.cursor, ch);
                self.cursor += 1;
                inserted = true;
            }
        }
        if inserted {
            self.scroll_offset = 0;
            self.clear_selection();
            self.sync_grid();
        }
        inserted
    }

    /// Desired compositor cursor shape for the current hover/drag state.
    pub fn desired_cursor(&self) -> Cursor {
        if self.scrollbar.dragging {
            return Cursor::Grabbing;
        }
        if self.context_menu.open {
            if self.context_menu.hovered.is_some() {
                return Cursor::Pointer;
            }
            return Cursor::Default;
        }
        if self.hovered_header_btn.is_some() || self.scrollbar.hovered || self.pill_btn.hovered {
            return Cursor::Pointer;
        }
        if self.selecting || self.hovered_pane {
            return Cursor::Text;
        }
        Cursor::Default
    }

    /// Recompute pane, scrollbar track, and header button rects immediately after resize
    /// so hits are NEVER stale even when `Configure` + pointer events arrive in the same batch.
    fn recompute_layout_rects(&mut self) {
        let w = self.width;
        let h = self.height;
        let header_h = HEADER_HEIGHT.min(h);
        let header_rect = Rect::new(0, 0, w, header_h);
        self.pane_rect = Rect::new(0, header_h as i32, w, h.saturating_sub(header_h));

        // Exact header button geometry matching `glass::header` (single-row 36 px)
        let ctrl_size: u32 = 24;
        let ctrl_gap: i32 = 4;
        let ctrl_y = header_h.min(35) as i32 / 2 - ctrl_size as i32 / 2;
        let close_x = (w as i32) - 10 - (ctrl_size as i32);
        let expand_x = close_x - ctrl_gap - (ctrl_size as i32);
        let split_x = expand_x - ctrl_gap - (ctrl_size as i32);
        let min_x = split_x - ctrl_gap - (ctrl_size as i32);
        self.header_hits = WindowHeaderHits {
            header: header_rect,
            minimize: Rect::new(min_x, ctrl_y, ctrl_size, ctrl_size),
            split: Rect::new(split_x, ctrl_y, ctrl_size, ctrl_size),
            expand: Rect::new(expand_x, ctrl_y, ctrl_size, ctrl_size),
            close: Rect::new(close_x, ctrl_y, ctrl_size, ctrl_size),
            tabs: Vec::new(),
            a11y: Default::default(),
        };

        if self.pane_rect.h > 32 && self.pane_rect.w > 48 {
            self.scrollbar_track_rect =
                Rect::new(self.pane_rect.right() - 12, self.pane_rect.y + 10, 8, self.pane_rect.h.saturating_sub(20));
        } else {
            self.scrollbar_track_rect = Rect::EMPTY;
        }
    }

    /// Resize the terminal to `(width, height)` logical pixels, reflowing wrapped rows,
    /// updating layout rects immediately, and resizing `console_grid::Grid`.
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
        self.clear_selection();
        self.recompute_layout_rects();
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
        self.clear_selection();
        self.sync_grid();
    }

    /// What `silica.ui.A11y::perform` of `action` on `node` asks for. Window
    /// controls are the nodes whose IDs the header recorded in `hits.a11y`;
    /// node names are never consulted.
    pub fn perform_a11y(&mut self, node: u32, action: A11yAction, hits: &WindowHeaderHits) -> Result<TerminalAction, A11yError> {
        match action {
            A11yAction::Focus => Ok(TerminalAction::Redraw),
            A11yAction::ScrollUp => Ok(if self.scroll_up(3) { TerminalAction::Redraw } else { TerminalAction::None }),
            A11yAction::ScrollDown => Ok(if self.scroll_down(3) { TerminalAction::Redraw } else { TerminalAction::None }),
            A11yAction::Activate => match hits.a11y.control(node) {
                Some(WindowHeaderButton::Minimize) => Ok(TerminalAction::RequestMinimize),
                Some(WindowHeaderButton::Split) => Ok(TerminalAction::RequestSplit),
                Some(WindowHeaderButton::Expand) => Ok(TerminalAction::RequestExpand),
                Some(WindowHeaderButton::Close) => Ok(TerminalAction::RequestClose),
                None => Err(A11yError::UnsupportedAction),
            },
            _ => Err(A11yError::UnsupportedAction),
        }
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

    /// Jump smoothly to the oldest scrollback row.
    pub fn scroll_to_top(&mut self) -> bool {
        let max_off = self.max_scroll_offset();
        if self.scroll_offset != max_off {
            self.scroll_offset = max_off;
            self.sync_grid();
            true
        } else {
            false
        }
    }

    /// Jump smoothly to the live prompt at the bottom (`scroll_offset = 0`).
    pub fn scroll_to_bottom(&mut self) -> bool {
        if self.scroll_offset != 0 {
            self.scroll_offset = 0;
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
        if self.context_menu.open {
            self.context_menu.close();
            return TerminalAction::Redraw;
        }
        let step = (dy.unsigned_abs() as usize).saturating_mul(3).clamp(1, 12);
        let changed = if dy > 0 { self.scroll_up(step) } else { self.scroll_down(step) };
        if changed { TerminalAction::Redraw } else { TerminalAction::None }
    }

    fn header_btn_at(&self, x: i32, y: i32, hits: &WindowHeaderHits) -> Option<WindowHeaderButton> {
        if hits.minimize.contains(x, y) {
            Some(WindowHeaderButton::Minimize)
        } else if hits.split.contains(x, y) {
            Some(WindowHeaderButton::Split)
        } else if hits.expand.contains(x, y) {
            Some(WindowHeaderButton::Expand)
        } else if hits.close.contains(x, y) {
            Some(WindowHeaderButton::Close)
        } else {
            None
        }
    }

    fn build_context_menu_items(&self) -> Vec<ContextMenuItem<'static>> {
        alloc::vec![
            ContextMenuItem {
                id: CTX_COPY,
                label: "Copy",
                shortcut: "Ctrl+Shift+C",
                enabled: self.has_selection(),
                separator_after: false
            },
            ContextMenuItem { id: CTX_PASTE, label: "Paste", shortcut: "Ctrl+Shift+V", enabled: true, separator_after: true },
            ContextMenuItem {
                id: CTX_CLEAR,
                label: "Clear Scrollback",
                shortcut: "Ctrl+L",
                enabled: !self.scrollback.is_empty(),
                separator_after: false,
            },
        ]
    }

    fn execute_context_menu_action(&mut self, id: u32) -> TerminalAction {
        match id {
            CTX_COPY => match self.selected_text() {
                Some(text) => TerminalAction::Copy(text),
                None => TerminalAction::None,
            },
            CTX_PASTE => TerminalAction::RequestPaste,
            CTX_CLEAR => {
                self.clear_scrollback();
                TerminalAction::Redraw
            }
            _ => TerminalAction::None,
        }
    }

    fn cell_pos_at(&self, x: i32, y: i32) -> Option<(usize, usize)> {
        if self.cached_visual_rows.is_empty() || self.pane_rect.is_empty() {
            return None;
        }
        let base_y = self.pane_rect.y + PANE_PAD_Y;
        let vis_row = if y < base_y { 0usize } else { ((y - base_y) / (LINE_HEIGHT_PX as i32)) as usize };
        let abs_row = self.viewport_start_row.saturating_add(vis_row).min(self.cached_visual_rows.len() - 1);
        let row_text = &self.cached_visual_rows[abs_row].text;
        let rel_x = x - PANE_PAD_X;
        let byte_idx = char_index_at_x(FontFamily::Mono, FONT_SIZE_PX, Weight::Regular, row_text, rel_x);
        let char_col = row_text[..byte_idx].chars().count();
        Some((abs_row, char_col))
    }

    /// Handle a pointer button event against the latest [`WindowHeaderHits`].
    pub fn handle_pointer_button(&mut self, button: u16, pressed: bool, x: i32, y: i32, hits: &WindowHeaderHits) -> TerminalAction {
        // Right-click opens context menu inside terminal pane
        if button == 2 && pressed {
            if self.pane_rect.contains(x, y) {
                self.context_menu.open_at(x, y);
                let items = self.build_context_menu_items();
                let vp = Rect::new(0, 0, self.width, self.height);
                self.context_menu_layout = self.context_menu.layout(&items, vp);
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }

        if button != 1 {
            return TerminalAction::None;
        }

        if pressed {
            // 1. Open context menu intercepts left click
            if self.context_menu.open {
                let items = self.build_context_menu_items();
                return match self.context_menu.pointer_down(x, y, &self.context_menu_layout, &items) {
                    ContextMenuEvent::Triggered(id) => self.execute_context_menu_action(id),
                    ContextMenuEvent::Dismissed => TerminalAction::Redraw,
                    ContextMenuEvent::None => TerminalAction::None,
                };
            }

            // 2. Header buttons (arm press-capture)
            if let Some(btn) = self.header_btn_at(x, y, hits) {
                self.pressed_header_btn = Some(btn);
                self.hovered_header_btn = Some(btn);
                return TerminalAction::Redraw;
            }

            // 3. Clickable "+N lines" pill
            if self.scroll_offset > 0 && self.pill_btn.pointer_down(x, y, self.pill_rect) {
                return TerminalAction::Redraw;
            }

            // 4. Draggable vertical scrollbar
            if self.scrollbar.is_visible() && self.scrollbar_track_rect.contains(x, y) {
                if let ScrollbarEvent::Scrolled(sb_off) = self.scrollbar.pointer_down(x, y, self.scrollbar_track_rect) {
                    self.scroll_offset = self.scrollbar.max_offset().saturating_sub(sb_off) as usize;
                    self.sync_grid();
                }
                return TerminalAction::Redraw;
            }

            // 5. Start text selection inside terminal pane
            if self.pane_rect.contains(x, y)
                && let Some(pos) = self.cell_pos_at(x, y)
            {
                let had_sel = self.has_selection();
                self.sel_anchor = Some(pos);
                self.sel_cursor = Some(pos);
                self.selecting = true;
                return if had_sel { TerminalAction::Redraw } else { TerminalAction::None };
            }
            TerminalAction::None
        } else {
            // Left button release
            if self.scrollbar.dragging {
                self.scrollbar.pointer_up(x, y, self.scrollbar_track_rect);
                return TerminalAction::Redraw;
            }

            if self.selecting {
                self.selecting = false;
                if self.sel_anchor == self.sel_cursor {
                    self.sel_anchor = None;
                    self.sel_cursor = None;
                }
                return TerminalAction::Redraw;
            }

            if let Some(pressed_btn) = self.pressed_header_btn.take() {
                let hit = self.header_btn_at(x, y, hits);
                self.hovered_header_btn = hit;
                if hit == Some(pressed_btn) {
                    return match pressed_btn {
                        WindowHeaderButton::Minimize => TerminalAction::RequestMinimize,
                        WindowHeaderButton::Split => TerminalAction::RequestSplit,
                        WindowHeaderButton::Expand => TerminalAction::RequestExpand,
                        WindowHeaderButton::Close => TerminalAction::RequestClose,
                    };
                }
                return TerminalAction::Redraw;
            }

            let pill_was_armed = self.pill_btn.pressed;
            if self.pill_btn.pointer_up(x, y, self.pill_rect) {
                self.scroll_to_bottom();
                return TerminalAction::Redraw;
            }
            if pill_was_armed {
                return TerminalAction::Redraw;
            }

            TerminalAction::None
        }
    }

    fn handle_pointer_move(&mut self, x: i32, y: i32, hits: &WindowHeaderHits) -> TerminalAction {
        if self.context_menu.open {
            let items = self.build_context_menu_items();
            return if self.context_menu.pointer_move(x, y, &self.context_menu_layout, &items) {
                TerminalAction::Redraw
            } else {
                TerminalAction::None
            };
        }

        if self.scrollbar.dragging {
            if let ScrollbarEvent::Scrolled(sb_off) = self.scrollbar.pointer_move(x, y, self.scrollbar_track_rect) {
                self.scroll_offset = self.scrollbar.max_offset().saturating_sub(sb_off) as usize;
                self.sync_grid();
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }

        if self.selecting {
            if let Some(pos) = self.cell_pos_at(x, y)
                && self.sel_cursor != Some(pos)
            {
                self.sel_cursor = Some(pos);
                return TerminalAction::Redraw;
            }
            return TerminalAction::None;
        }

        let mut dirty = false;
        let next_hdr = self.header_btn_at(x, y, hits);
        if next_hdr != self.hovered_header_btn {
            self.hovered_header_btn = next_hdr;
            dirty = true;
        }

        if self.scroll_offset > 0 {
            dirty |= self.pill_btn.pointer_move(x, y, self.pill_rect);
        } else if self.pill_btn.hovered {
            dirty |= self.pill_btn.pointer_leave();
        }

        if self.scrollbar.is_visible() {
            let prev_sb = self.scrollbar.hovered;
            let _ = self.scrollbar.pointer_move(x, y, self.scrollbar_track_rect);
            if prev_sb != self.scrollbar.hovered {
                dirty = true;
            }
        }

        self.hovered_pane = self.pane_rect.contains(x, y) && !self.scrollbar.hovered && !self.pill_btn.hovered;

        if dirty { TerminalAction::Redraw } else { TerminalAction::None }
    }

    fn handle_pointer_leave(&mut self) -> TerminalAction {
        let mut dirty = false;
        if self.hovered_header_btn.take().is_some() {
            dirty = true;
        }
        if self.scrollbar.hovered {
            self.scrollbar.pointer_leave();
            dirty = true;
        }
        dirty |= self.pill_btn.pointer_leave();
        self.hovered_pane = false;
        if dirty { TerminalAction::Redraw } else { TerminalAction::None }
    }

    /// Handle a decoded [`UiEvent`] (keyboard, pointer wheel, pointer move/button/leave).
    pub fn handle_ui_event(&mut self, ev: UiEvent, hits: &WindowHeaderHits, provider: &mut impl TelemetryProvider) -> TerminalAction {
        let eff_hits = if hits.header.is_empty() { self.header_hits.clone() } else { hits.clone() };
        match ev {
            UiEvent::Key { usage, pressed: true, mods, ch, .. } => self.handle_key(usage, mods, ch, provider),
            UiEvent::Text { .. } => {
                if let Some(s) = ev.text_str() {
                    let mut action = TerminalAction::None;
                    for c in s.chars() {
                        if !c.is_control() {
                            let next = self.handle_key(0, 0, c as u32, provider);
                            if action == TerminalAction::None {
                                action = next;
                            }
                        }
                    }
                    return action;
                }
                TerminalAction::None
            }
            UiEvent::PointerWheel { dy, .. } => self.handle_wheel(dy),
            UiEvent::PointerMove { x, y, .. } => self.handle_pointer_move(x, y, &eff_hits),
            UiEvent::PointerButton { button, pressed, x, y, .. } => self.handle_pointer_button(button, pressed, x, y, &eff_hits),
            UiEvent::PointerLeave => self.handle_pointer_leave(),
            UiEvent::Configure { flags, .. } if flags & CONFIGURE_FOCUSED == 0 => {
                self.context_menu.close();
                self.selecting = false;
                self.handle_pointer_leave()
            }
            UiEvent::Close => TerminalAction::RequestClose,
            _ => TerminalAction::None,
        }
    }

    fn find(&mut self, reverse: bool) {
        self.clear_selection();
        let Some(query) = self.search.as_ref().filter(|s| !s.is_empty()) else {
            self.found = None;
            return;
        };
        let query = query.to_lowercase();
        let (rows, _, _) = self.build_visual_rows();
        let count = rows.len();
        let start = self.found.unwrap_or(if reverse { 0 } else { count.saturating_sub(1) }).min(count.saturating_sub(1));
        self.found = (1..=count)
            .map(|i| if reverse { (start + count - i) % count } else { (start + i) % count })
            .find(|i| rows[*i].text.to_lowercase().contains(&query));
        if let Some(idx) = self.found {
            self.scroll_offset = count.saturating_sub(idx + self.rows as usize / 2 + 1).min(self.max_scroll_offset());
            self.sync_grid();
        }
    }

    /// Process a single key press event.
    pub fn handle_key(&mut self, usage: u16, mods: u8, ch: u32, provider: &mut impl TelemetryProvider) -> TerminalAction {
        if self.context_menu.open {
            let items = self.build_context_menu_items();
            return match self.context_menu.handle_key(usage, &items) {
                ContextMenuEvent::Triggered(id) => self.execute_context_menu_action(id),
                ContextMenuEvent::Dismissed | ContextMenuEvent::None => TerminalAction::Redraw,
            };
        }

        let ctrl = (mods & MOD_CTRL) != 0;
        let shift = (mods & MOD_SHIFT) != 0;
        let alt_or_super = (mods & (MOD_ALT | MOD_SUPER)) != 0;

        if ctrl && usage == 0x09 {
            self.search = Some(String::new());
            self.found = None;
            return TerminalAction::Redraw;
        }
        if let Some(query) = &mut self.search
            && !ctrl
        {
            match usage {
                0x29 => {
                    self.search = None;
                    self.found = None;
                }
                0x28 | 0x51 | 0x52 => self.find(shift || usage == 0x52),
                _ => {
                    if usage == 0x2a {
                        query.pop();
                    } else if let Some(c) = char::from_u32(ch)
                        && !c.is_control()
                        && query.chars().count() < 128
                    {
                        query.push(c);
                    }
                    self.found = None;
                    self.find(false);
                }
            }
            return TerminalAction::Redraw;
        }

        // Ctrl+Shift+C (copy selection WITHOUT cancelling command line!) & Ctrl+Shift+V (paste)
        if ctrl && shift && !alt_or_super {
            match usage {
                hid::KEY_C => {
                    return match self.selected_text() {
                        Some(text) => TerminalAction::Copy(text),
                        None => TerminalAction::None,
                    };
                }
                hid::KEY_V => {
                    return TerminalAction::RequestPaste;
                }
                _ => return TerminalAction::None,
            }
        }

        // Ctrl shortcuts (without Shift)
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
                    self.clear_selection();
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
                hid::KEY_K => {
                    if self.cursor < self.input.len() {
                        self.input.truncate(self.cursor);
                        self.scroll_offset = 0;
                        self.sync_grid();
                        return TerminalAction::Redraw;
                    }
                    return TerminalAction::None;
                }
                hid::KEY_W => {
                    if self.cursor > 0 {
                        let mut start = self.cursor;
                        while start > 0 && self.input[start - 1].is_whitespace() {
                            start -= 1;
                        }
                        while start > 0 && !self.input[start - 1].is_whitespace() {
                            start -= 1;
                        }
                        self.input.drain(start..self.cursor);
                        self.cursor = start;
                        self.scroll_offset = 0;
                        self.sync_grid();
                        return TerminalAction::Redraw;
                    }
                    return TerminalAction::None;
                }
                hid::KEY_D => {
                    if self.input.is_empty() {
                        return TerminalAction::RequestClose;
                    }
                    if self.cursor < self.input.len() {
                        self.input.remove(self.cursor);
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

        // Scrollback paging (`Shift+PgUp` / `Shift+PgDn` / `PgUp` / `PgDn`, `Shift+Home` / `Shift+End`)
        if usage == hid::KEY_PAGE_UP {
            let page = ((self.rows as usize) / 2).max(1);
            return if self.scroll_up(page) { TerminalAction::Redraw } else { TerminalAction::None };
        }
        if usage == hid::KEY_PAGE_DOWN {
            let page = ((self.rows as usize) / 2).max(1);
            return if self.scroll_down(page) { TerminalAction::Redraw } else { TerminalAction::None };
        }
        if shift && usage == hid::KEY_HOME {
            return if self.scroll_to_top() { TerminalAction::Redraw } else { TerminalAction::None };
        }
        if shift && usage == hid::KEY_END {
            return if self.scroll_to_bottom() { TerminalAction::Redraw } else { TerminalAction::None };
        }

        // Enter / Keypad Enter: submit command
        if usage == hid::KEY_ENTER || usage == hid::KEY_KP_ENTER || ch == b'\r' as u32 || ch == b'\n' as u32 {
            let line = self.input_text();
            self.input.clear();
            self.cursor = 0;
            self.history_cursor = None;
            self.draft_input.clear();
            self.scroll_offset = 0;
            self.clear_selection();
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
            self.clear_selection();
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
            "ls" | "cd" | "cat" | "cp" | "mv" | "rm" | "open" => {
                let base = silica_rt::slots::FIRST_GRANT;
                let output =
                    self.shell.submit(trimmed, self.cols, self.rows, base + silica_sdk::SLOT_HOME, base + silica_sdk::SLOT_SESSION);
                if !output.is_empty() {
                    self.push_line(output.strip_suffix('\n').unwrap_or(&output), LineKind::Normal);
                }
            }
            "help" => {
                self.push_line("  ls [folder] · cd [folder] · cat file · open file", LineKind::Normal);
                self.push_line("  cp/mv source destination · rm file (move to Trash)", LineKind::Normal);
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
                self.push_line("Keys: Ctrl+Shift+C/V copy/paste · Ctrl+W/K/U/D edit · Shift+PgUp/Home/End scroll", LineKind::Muted);
            }
            "clear" => {
                self.scrollback.clear();
                self.scroll_offset = 0;
            }
            "uname" => {
                self.push_line(&alloc::format!("Silica OS ({}, capability-microkernel)", silica_rt::ARCH), LineKind::Normal);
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
                let theme_name = if st.dark_theme { "Dark" } else { "Light" };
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

        let cursor_row_in_active = cursor_linear / cols;
        let cursor_col = cursor_linear % cols;
        let cursor_abs_row = active_start_row + cursor_row_in_active;
        if cursor_abs_row >= out.len() {
            out.push(VisualRow { text: String::new(), kind: LineKind::Normal, prefix_chars: 0 });
        }

        (out, cursor_abs_row, cursor_col)
    }

    /// O(1) maximum scroll offset computed directly from cached `visual_rows.len()`.
    #[inline]
    pub fn max_scroll_offset(&self) -> usize {
        self.cached_visual_rows.len().saturating_sub(self.rows as usize)
    }

    /// Synchronize the currently visible viewport slice into `self.grid: console_grid::Grid`
    /// and update `cached_visual_rows` and `self.scrollbar` metrics.
    fn sync_grid(&mut self) {
        let (all_rows, cursor_abs_row, cursor_col) = self.build_visual_rows();
        let vis_rows = (self.rows as usize).max(1);
        let max_off = all_rows.len().saturating_sub(vis_rows);
        if self.scroll_offset > max_off {
            self.scroll_offset = max_off;
        }
        let end = all_rows.len().saturating_sub(self.scroll_offset);
        let start = end.saturating_sub(vis_rows);
        self.viewport_start_row = start;

        let mut fresh = Grid::new(self.cols, self.rows).unwrap_or_else(|| Grid::new(1, 1).expect("1x1 grid fits"));
        self.visible_meta.clear();
        for (idx, vrow) in all_rows[start..end].iter().enumerate() {
            if idx > 0 {
                fresh.write("\n");
            }
            fresh.write(&vrow.text);
            self.visible_meta.push((vrow.kind, vrow.prefix_chars));
        }
        self.grid = fresh;

        // Sync ScrollbarState (offset 0 = top/oldest, offset max = bottom/live prompt)
        self.scrollbar.set_metrics(all_rows.len() as u32, vis_rows as u32);
        self.scrollbar.set_offset(max_off.saturating_sub(self.scroll_offset) as u32);

        self.cached_visual_rows = all_rows;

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

    /// Render the complete Terminal window (single-row frosted-glass header v2, high-contrast
    /// ink pane, text selection, crisp block cursor, draggable `ScrollbarState`, clickable
    /// `"+N lines"` pill, and context menu) into `canvas`, populating `a11y` and returning header hits.
    pub fn render(
        &mut self,
        canvas: &mut Canvas<'_>,
        atlas: &mut GlyphAtlas,
        theme_kind: ThemeKind,
        focused: bool,
        a11y: &mut A11yTree,
    ) -> WindowHeaderHits {
        let th = &glass::palette(&Theme::with_accent(theme_kind, self.accent));
        let paper = terminal_paper(th);
        let bounds = canvas.bounds();
        a11y.clear();
        self.pill_rect = Rect::EMPTY;
        self.scrollbar_track_rect = Rect::EMPTY;
        if bounds.is_empty() {
            return WindowHeaderHits::default();
        }

        let header_h = HEADER_HEIGHT.min(bounds.h);
        let header_rect = Rect::new(0, 0, bounds.w, header_h);
        let pane_rect = Rect::new(0, header_h as i32, bounds.w, bounds.h.saturating_sub(header_h));
        self.pane_rect = pane_rect;

        let labels: Vec<_> = (1..=self.tab_count).map(|i| format!("Shell {i}")).collect();
        let mut tabs: Vec<_> = labels.iter().map(String::as_str).collect();
        tabs.extend(["+", if self.search.is_some() { "Done" } else { "Find" }]);
        let opts = WindowHeaderOpts {
            title: "Terminal",
            badge: self.search.is_none().then_some(("Local session", true)),
            tabs: &tabs,
            active_tab: self.current_tab,
            hovered_tab: None,
            focused,
            maximized_or_tiled: self.maximized_or_tiled,
            hovered_btn: self.hovered_header_btn,
            pressed_btn: self.pressed_header_btn,
        };
        let mut hdr_a11y = A11yTree::new();
        let mut hits = glass::header(canvas, atlas, th, header_rect, &opts, &mut hdr_a11y, SvgIcon::Terminal);
        if let Some(query) = &self.search
            && hits.minimize.x >= 180
            && header_h >= 34
        {
            let field = Rect::new(120, 5, (hits.minimize.x - 132) as u32, 25);
            let border = if focused { th.accent_primary } else { th.glass_border };
            fill_rounded_rect(canvas, field, 12., th.surface_elevated);
            stroke_rounded_rect(canvas, field, 12., 1., border);
            let mut input = Rect::new(field.x + 11, field.y, field.w - 22, field.h);
            if input.w >= 206 && !query.is_empty() {
                let hint = if self.found.is_none() { "No matches" } else { "Enter for next" };
                let end = Rect::new(input.right() - 84, input.y, 84, input.h);
                glass::centered(canvas, atlas, end, 11, Weight::Medium, th.text_secondary, hint);
                input.w -= 92;
            }
            let (w, h) = atlas.measure_text(FontFamily::Sans, 13, Weight::Regular, query);
            let x = input.x - (w + 3).saturating_sub(input.w) as i32;
            let mut clip = canvas.with_clip(input);
            let (text, ink) = if query.is_empty() { ("Find in scrollback", th.text_secondary) } else { (query.as_str(), th.text_primary) };
            draw_text(&mut clip, atlas, x, input.y + (input.h as i32 - h as i32) / 2, FontFamily::Sans, 13, Weight::Regular, ink, text);
            if focused {
                clip.fill_rect(Rect::new(x + w as i32, input.y + 5, 2, 15), th.accent_primary);
            }
            let panel = hdr_a11y.nodes()[0].id;
            hdr_a11y.push(A11yNode::new(panel, Role::TextInput, "Find in scrollback", query.as_str(), field).with_state(if focused {
                STATE_FOCUSED
            } else {
                0
            }));
        }
        self.header_hits = hits.clone();

        // 3. Use opaque paper for predictable output contrast in either appearance.
        if !pane_rect.is_empty() {
            let mut pane_clip = canvas.with_clip(pane_rect);
            pane_clip.fill_rect(pane_rect, paper);

            // Compute scrollbar & pill rects upfront so text reserves bottom margin cleanly when scrolled up!
            let max_off = self.max_scroll_offset();
            let sb_track = if max_off > 0 && pane_rect.h > 32 && pane_rect.w > 48 {
                Rect::new(pane_rect.right() - 12, pane_rect.y + 10, 8, pane_rect.h.saturating_sub(20))
            } else {
                Rect::EMPTY
            };
            self.scrollbar_track_rect = sb_track;

            let mut pill_label = String::new();
            let mut pill_r = Rect::EMPTY;
            if self.scroll_offset > 0 && pane_rect.h > 48 && pane_rect.w > 80 {
                pill_label = format!("+{} lines", self.scroll_offset);
                let (lw, _) = measure_text(FontFamily::Sans, 11, Weight::Medium, &pill_label);
                let bw = lw + 18;
                let bh = 22u32;
                let right_edge = if !sb_track.is_empty() { sb_track.x - 8 } else { pane_rect.right() - 12 };
                let bx = (right_edge - (bw as i32)).max(pane_rect.x + 8);
                let by = (pane_rect.bottom() - 8 - (bh as i32)).max(pane_rect.y + 8);
                pill_r = Rect::new(bx, by, bw, bh);
                self.pill_rect = pill_r;
            }

            // Reserve clean bottom margin above pill so scrolled text NEVER overlaps the "+N lines" pill.
            let text_bottom_limit = if !pill_r.is_empty() { pill_r.y - 4 } else { pane_rect.bottom() - 4 };

            let cols = self.grid.size().0 as usize;
            let cells = self.grid.cells();
            let text_x = PANE_PAD_X;
            let base_y = pane_rect.y + PANE_PAD_Y;

            // Ordered selection bounds in absolute visual row coordinates
            let sel_ordered = match (self.sel_anchor, self.sel_cursor) {
                (Some(a), Some(b)) if a != b => Some(if a <= b { (a, b) } else { (b, a) }),
                _ => None,
            };

            for (row_idx, &(kind, prefix_chars)) in self.visible_meta.iter().enumerate() {
                let row_y = base_y + (row_idx as i32) * (LINE_HEIGHT_PX as i32);
                if self.search.is_some() && self.found == Some(self.viewport_start_row + row_idx) {
                    fill_rounded_rect(
                        &mut pane_clip,
                        Rect::new(10, row_y - 1, pane_rect.w.saturating_sub(28), LINE_HEIGHT_PX),
                        6.,
                        th.accent_tint,
                    );
                }
                if row_y + (LINE_HEIGHT_PX as i32) > text_bottom_limit {
                    break;
                }
                let cell_start = row_idx * cols;
                if cell_start + cols > cells.len() {
                    break;
                }
                let row_slice = &cells[cell_start..cell_start + cols];
                let trimmed_len = row_slice.iter().rposition(|&c| c != ' ').map_or(0, |p| p + 1);

                // Selection highlight for this visual row (behind text)
                let abs_row = self.viewport_start_row + row_idx;
                if let Some(((r0, c0), (r1, c1))) = sel_ordered
                    && abs_row >= r0
                    && abs_row <= r1
                {
                    let row_str: String = row_slice[..trimmed_len].iter().collect();
                    let sc = if abs_row == r0 { c0.min(trimmed_len) } else { 0 };
                    let ec = if abs_row == r1 { c1.min(trimmed_len) } else { trimmed_len };
                    if sc < ec {
                        let b0 = row_str.char_indices().nth(sc).map_or(row_str.len(), |(b, _)| b);
                        let b1 = row_str.char_indices().nth(ec).map_or(row_str.len(), |(b, _)| b);
                        let sx0 = text_x + x_for_char_index(FontFamily::Mono, FONT_SIZE_PX, Weight::Regular, &row_str, b0);
                        let sx1 = text_x + x_for_char_index(FontFamily::Mono, FONT_SIZE_PX, Weight::Regular, &row_str, b1);
                        if sx1 > sx0 {
                            fill_rounded_rect(
                                &mut pane_clip,
                                Rect::new(sx0, row_y, (sx1 - sx0) as u32, LINE_HEIGHT_PX.saturating_sub(2)),
                                2.0,
                                th.selection_bg,
                            );
                        }
                    }
                }

                if trimmed_len == 0 {
                    continue;
                }

                if prefix_chars > 0 {
                    // A quiet margin mark distinguishes prompts without moving text cells.
                    fill_rounded_rect(&mut pane_clip, Rect::new(7, row_y + 4, 3, 12), 1.5, th.accent_primary);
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
                        th.accent_primary,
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
                            kind.ink(th),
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
                        kind.ink(th),
                        &line_str,
                    );
                }
            }

            // 4. Clean block cursor (guaranteed inside right scrollbar gutter — zero right-edge clipping!).
            if let Some(cur_row) = self.cursor_visual_row {
                let cy = base_y + (cur_row as i32) * (LINE_HEIGHT_PX as i32);
                if cy + (LINE_HEIGHT_PX as i32) <= text_bottom_limit {
                    let cell_start = cur_row * cols;
                    let prefix_to_cursor: String = if cell_start + self.cursor_visual_col <= cells.len() {
                        cells[cell_start..cell_start + self.cursor_visual_col].iter().collect()
                    } else {
                        String::new()
                    };
                    let (pre_w, _) = measure_text(FontFamily::Mono, FONT_SIZE_PX, Weight::Regular, &prefix_to_cursor);
                    let cur_w = self.cell_w.max(8);
                    let cur_h = (FONT_SIZE_PX as u32) + 3;
                    let right_limit = pane_rect.right() - (SCROLLBAR_GUTTER_W as i32) - 2;
                    let cx = (text_x + (pre_w as i32)).min((right_limit - (cur_w as i32)).max(text_x));
                    let cur_rect = Rect::new(cx, cy + 1, cur_w, cur_h);
                    if focused {
                        fill_rounded_rect(&mut pane_clip, cur_rect, 2.0, th.accent_primary);
                        if cell_start + self.cursor_visual_col < cells.len() {
                            let under = cells[cell_start + self.cursor_visual_col];
                            if under != ' ' {
                                let mut ch_buf = [0u8; 4];
                                let s = under.encode_utf8(&mut ch_buf);
                                draw_text(&mut pane_clip, atlas, cx, cy, FontFamily::Mono, FONT_SIZE_PX, Weight::Regular, paper, s);
                            }
                        }
                    } else {
                        stroke_rounded_rect(&mut pane_clip, cur_rect, 2.0, 1.0, th.accent_primary);
                    }
                }
            }

            // 5. Real draggable `ScrollbarState` & clickable `"+N lines"` scrollback pill.
            if !sb_track.is_empty() {
                draw_scrollbar(&mut pane_clip, sb_track, &self.scrollbar, th);
            }
            if !pill_r.is_empty() {
                let is_pressed = self.pill_btn.pressed && self.pill_btn.hovered;
                let is_hovered = self.pill_btn.hovered && !is_pressed;
                let (bg, fg, border) = if is_pressed {
                    (th.accent_primary, th.text_on_accent, th.accent_primary)
                } else if is_hovered {
                    (th.accent_tint, th.accent_primary, th.accent_hover)
                } else {
                    (th.surface_elevated, th.accent_primary, th.accent_primary)
                };
                fill_rounded_rect(&mut pane_clip, pill_r, 11.0, bg);
                stroke_rounded_rect(&mut pane_clip, pill_r, 11.0, 1.0, border);
                let (_, lh) = measure_text(FontFamily::Sans, 11, Weight::Medium, &pill_label);
                draw_text(
                    &mut pane_clip,
                    atlas,
                    pill_r.x + 9,
                    pill_r.y + ((pill_r.h as i32 - lh as i32) / 2),
                    FontFamily::Sans,
                    11,
                    Weight::Medium,
                    fg,
                    &pill_label,
                );
            }
        }

        // 6. Right-click context menu overlay (on top of everything when open).
        if self.context_menu.open {
            let items = self.build_context_menu_items();
            self.context_menu_layout = self.context_menu.layout(&items, bounds);
            draw_context_menu(canvas, atlas, &self.context_menu_layout, &items, &self.context_menu, th);
        }

        // 7. Populate complete `A11yTree` (Window -> Header controls + Terminal pane)
        //    with zero sibling overlap and strict viewport containment.
        let win_id = a11y.push(
            A11yNode::new(0, Role::Window, "Terminal", if focused { "Focused" } else { "Inactive" }, bounds)
                .with_state(if focused { STATE_FOCUSED } else { 0 })
                .with_actions(ACTION_FOCUS),
        );
        graft_header_a11y(a11y, win_id, &hdr_a11y, &mut hits);
        if !pane_rect.is_empty() {
            a11y.push(
                A11yNode::new(win_id, Role::Terminal, "Terminal Output", self.a11y_terminal_summary(), pane_rect)
                    .with_state(if focused && self.search.is_none() { STATE_FOCUSED } else { 0 })
                    .with_actions(ACTION_FOCUS | ACTION_SCROLL_UP | ACTION_SCROLL_DOWN),
            );
        }

        hits
    }
}

fn compute_grid_dims(width: u32, height: u32, cell_w: u32) -> (u32, u32) {
    // Reserve PANE_PAD_X on the left plus SCROLLBAR_GUTTER_W + right breathing margin so
    // the rightmost column and block cursor never clip against the scrollbar.
    let inner_w = width.saturating_sub((PANE_PAD_X as u32) + SCROLLBAR_GUTTER_W + 10);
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
        assert!(all_scrollback_text(&term).contains(&alloc::format!("Silica OS ({}, capability-microkernel)", silica_rt::ARCH)));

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
    fn find_in_scrollback_wraps_and_returns_focus_to_the_prompt() {
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        let mut provider = MockTelemetry::healthy();
        term.push_line("one MATCH", LineKind::Normal);
        term.push_line("two match", LineKind::Normal);
        term.handle_key(0x09, MOD_CTRL, 0, &mut provider);
        term.paste_text("match");
        let first = term.found.unwrap();
        term.handle_key(0x28, 0, 0, &mut provider);
        assert_eq!(term.found, Some(first + 1));
        term.handle_key(0x28, 0, 0, &mut provider);
        assert_eq!(term.found, Some(first));
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut tree = A11yTree::new();
        let mut canvas = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
        term.render(&mut canvas, &mut atlas, ThemeKind::DarkPrism, true, &mut tree);
        assert!(tree.nodes().iter().any(|n| n.role == Role::TextInput && n.value == "match" && n.state_flags & STATE_FOCUSED != 0));
        term.handle_key(0x29, 0, 0, &mut provider);
        assert!(term.search.is_none() && term.found.is_none());
    }

    #[test]
    fn window_controls_are_found_by_id_in_the_rendered_tree() {
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        // Output a program controls, named like a window control.
        term.push_line("Close Window", LineKind::Normal);
        term.sync_grid();
        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        let hits = {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            term.render(&mut c, &mut atlas, ThemeKind::DarkPrism, true, &mut a11y)
        };

        // Every control ID names the button it stands for in the tree the compositor reads.
        for (id, name) in [(hits.a11y.minimize, "Minimize Window"), (hits.a11y.split, "Tile Window"), (hits.a11y.close, "Close Window")] {
            assert_eq!(a11y.find(id).map(|n| n.name.as_str()), Some(name));
        }
        assert_eq!(term.perform_a11y(hits.a11y.close, A11yAction::Activate, &hits), Ok(TerminalAction::RequestClose));
        assert_eq!(term.perform_a11y(hits.a11y.minimize, A11yAction::Activate, &hits), Ok(TerminalAction::RequestMinimize));

        // No other node in the tree is a window control.
        let controls = [hits.a11y.minimize, hits.a11y.split, hits.a11y.expand, hits.a11y.close];
        for node in a11y.nodes().iter().filter(|n| !controls.contains(&n.id)) {
            assert_eq!(term.perform_a11y(node.id, A11yAction::Activate, &hits), Err(A11yError::UnsupportedAction), "{}", node.name);
        }
    }

    #[test]
    fn scrollbar_drag_pill_click_and_ctrl_shift_c_copy_without_cancel() {
        let mut prov = MockTelemetry::healthy();
        let mut term = TerminalState::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        for i in 0..48 {
            term.push_line(&format!("scrollback-row-{i:02} payload"), LineKind::Normal);
        }
        term.sync_grid();

        let mut buf = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();
        let hits = {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            term.render(&mut c, &mut atlas, ThemeKind::DarkPrism, true, &mut a11y)
        };

        assert!(term.scrollbar().is_visible());
        let track = term.scrollbar_track_rect();
        assert!(!track.is_empty());
        let thumb = term.scrollbar().thumb_rect(track);
        assert!(!thumb.is_empty());

        // Grab thumb near bottom and drag upward -> scroll_offset increases!
        assert_eq!(
            term.handle_ui_event(
                UiEvent::PointerButton { button: 1, pressed: true, x: thumb.x + 3, y: thumb.y + 4, mods: 0 },
                &hits,
                &mut prov
            ),
            TerminalAction::Redraw
        );
        assert_eq!(term.desired_cursor(), Cursor::Grabbing);
        assert_eq!(
            term.handle_ui_event(UiEvent::PointerMove { x: thumb.x + 3, y: track.y + 8, mods: 0 }, &hits, &mut prov),
            TerminalAction::Redraw
        );
        assert!(term.scroll_offset() > 0, "dragging scrollbar thumb up must increase scroll_offset");
        let _ = term.handle_ui_event(
            UiEvent::PointerButton { button: 1, pressed: false, x: thumb.x + 3, y: track.y + 8, mods: 0 },
            &hits,
            &mut prov,
        );

        // Render so "+N lines" pill rect is populated, then click it -> jumps to bottom (scroll_offset == 0)!
        let hits = {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            term.render(&mut c, &mut atlas, ThemeKind::DarkPrism, true, &mut a11y)
        };
        let pill = term.pill_rect();
        assert!(!pill.is_empty());
        let _ = term.handle_ui_event(
            UiEvent::PointerButton { button: 1, pressed: true, x: pill.x + 6, y: pill.y + 6, mods: 0 },
            &hits,
            &mut prov,
        );
        let _ = term.handle_ui_event(
            UiEvent::PointerButton { button: 1, pressed: false, x: pill.x + 6, y: pill.y + 6, mods: 0 },
            &hits,
            &mut prov,
        );
        assert_eq!(term.scroll_offset(), 0, "clicking '+N lines' pill must jump back to bottom");

        // Type an active command, select text on row 0 via click+drag, and press Ctrl+Shift+C:
        // MUST emit Copy(...) WITHOUT cancelling the active command line!
        type_str(&mut term, "keep-me", &mut prov);
        let hits = {
            let mut c = Canvas::new(&mut buf, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            term.render(&mut c, &mut atlas, ThemeKind::DarkPrism, true, &mut a11y)
        };
        let row0_y = term.pane_rect().y + PANE_PAD_Y + 6;
        let _ =
            term.handle_ui_event(UiEvent::PointerButton { button: 1, pressed: true, x: PANE_PAD_X, y: row0_y, mods: 0 }, &hits, &mut prov);
        let _ = term.handle_ui_event(UiEvent::PointerMove { x: PANE_PAD_X + 120, y: row0_y, mods: 0 }, &hits, &mut prov);
        let _ = term.handle_ui_event(
            UiEvent::PointerButton { button: 1, pressed: false, x: PANE_PAD_X + 120, y: row0_y, mods: 0 },
            &hits,
            &mut prov,
        );
        assert!(term.has_selection());

        let act = term.handle_key(hid::KEY_C, MOD_CTRL | MOD_SHIFT, 0, &mut prov);
        match act {
            TerminalAction::Copy(s) => assert!(s.contains("scrollback"), "copied text was: {s}"),
            other => panic!("expected TerminalAction::Copy, got {other:?}"),
        }
        assert_eq!(term.input_text(), "keep-me", "Ctrl+Shift+C must NEVER cancel the command line");

        // Ctrl+Shift+V requests paste, and paste_text inserts cleanly
        assert_eq!(term.handle_key(hid::KEY_V, MOD_CTRL | MOD_SHIFT, 0, &mut prov), TerminalAction::RequestPaste);
        assert!(term.paste_text(" --flag"));
        assert_eq!(term.input_text(), "keep-me --flag");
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

        // Ctrl+W deletes word, Ctrl+K kills to end, Ctrl+D deletes forward or exits on empty
        type_str(&mut term, "alpha beta gamma", &mut prov);
        assert_eq!(term.handle_key(hid::KEY_W, MOD_CTRL, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "alpha beta ");
        assert_eq!(term.handle_key(hid::KEY_HOME, 0, 0, &mut prov), TerminalAction::Redraw);
        for _ in 0..5 {
            let _ = term.handle_key(hid::KEY_RIGHT, 0, 0, &mut prov);
        }
        assert_eq!(term.handle_key(hid::KEY_K, MOD_CTRL, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "alpha");
        assert_eq!(term.handle_key(hid::KEY_U, MOD_CTRL, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.input_text(), "");
        assert_eq!(term.handle_key(hid::KEY_D, MOD_CTRL, 0, &mut prov), TerminalAction::RequestClose);

        // Second command & keypad digit support
        type_str(&mut term, "uname", &mut prov);
        assert_eq!(term.handle_key(hid::KEY_KP_ENTER, 0, 0, &mut prov), TerminalAction::Redraw);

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

        // Fill scrollback past viewport height & test Shift+Home/End/PgUp/PgDn + mouse wheel
        for i in 0..40 {
            term.push_line(&format!("line-{i:02}"), LineKind::Normal);
        }
        term.sync_grid();
        assert_eq!(term.scroll_offset(), 0);
        assert_eq!(term.handle_key(hid::KEY_HOME, MOD_SHIFT, 0, &mut prov), TerminalAction::Redraw);
        assert_eq!(term.scroll_offset(), term.max_scroll_offset());
        assert_eq!(term.handle_key(hid::KEY_END, MOD_SHIFT, 0, &mut prov), TerminalAction::Redraw);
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
        for th in [&DAYLIGHT_QUARTZ, &DARK_PRISM] {
            for kind in [LineKind::Normal, LineKind::Accent, LineKind::Ok, LineKind::Warn, LineKind::Danger, LineKind::Muted] {
                let ink_ratio = Color::contrast_ratio(kind.ink(th), terminal_paper(th));
                assert!(ink_ratio >= 4.5, "{kind:?} ink on {:?} paper has contrast {ink_ratio:.2}", th.kind);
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

            // Header hit targets valid & press-release-inside responsive
            assert!(!hits.minimize.is_empty() && !hits.split.is_empty() && !hits.expand.is_empty() && !hits.close.is_empty());
            assert_eq!(term.handle_pointer_button(1, true, hits.minimize.x + 2, hits.minimize.y + 2, &hits), TerminalAction::Redraw);
            assert_eq!(
                term.handle_pointer_button(1, false, hits.minimize.x + 2, hits.minimize.y + 2, &hits),
                TerminalAction::RequestMinimize
            );
            assert_eq!(term.handle_pointer_button(1, true, hits.close.x + 2, hits.close.y + 2, &hits), TerminalAction::Redraw);
            assert_eq!(term.handle_pointer_button(1, false, hits.close.x + 2, hits.close.y + 2, &hits), TerminalAction::RequestClose);
            assert_eq!(term.handle_pointer_button(1, true, hits.expand.x + 2, hits.expand.y + 2, &hits), TerminalAction::Redraw);
            assert_eq!(term.handle_pointer_button(1, false, hits.expand.x + 2, hits.expand.y + 2, &hits), TerminalAction::RequestExpand);
            assert_eq!(term.handle_pointer_button(1, true, hits.split.x + 2, hits.split.y + 2, &hits), TerminalAction::Redraw);
            assert_eq!(term.handle_pointer_button(1, false, hits.split.x + 2, hits.split.y + 2, &hits), TerminalAction::RequestSplit);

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
        assert_ne!(hashes[0], hashes[1], "Light and Dark renders must differ");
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

    #[test]
    fn live_accent_change_updates_terminal_pixels_and_new_tabs() {
        let mut win = TerminalWindow::new(DEFAULT_WIDTH, DEFAULT_HEIGHT);
        let mut atlas = GlyphAtlas::new();
        let mut a11y = A11yTree::new();

        let mut teal = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        {
            let mut canvas = Canvas::new(&mut teal, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            win.render(&mut canvas, &mut atlas, ThemeKind::DarkPrism, true, &mut a11y);
        }

        assert!(win.set_accent(AccentColor::Amber));
        let mut amber = vec![0u32; (DEFAULT_WIDTH * DEFAULT_HEIGHT) as usize];
        {
            let mut canvas = Canvas::new(&mut amber, DEFAULT_WIDTH, DEFAULT_HEIGHT, DEFAULT_WIDTH);
            win.render(&mut canvas, &mut atlas, ThemeKind::DarkPrism, true, &mut a11y);
        }
        assert_ne!(teal, amber, "Terminal must repaint with the live system accent color");

        // Opening a second tab inherits the live accent color.
        let mut prov = MockTelemetry::healthy();
        let _ = win.handle_ui_event(
            UiEvent::Key { usage: 0x17, pressed: true, repeat: false, mods: MOD_CTRL, ch: 0 },
            &WindowHeaderHits::default(),
            &mut prov,
        );
        assert_eq!(win.accent, AccentColor::Amber);
    }
}
