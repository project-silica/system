//! Directory presentation and keyboard focus. File capabilities stay in the runtime.
use super::*;
use silica_ui::icons::draw_svg_icon;
use silica_ui::widgets::{TextInputAction, TextInputState, draw_text_input_content};

pub(super) const SEARCH: u32 = 20;
pub(super) const GRID: u32 = 21;
pub(super) const SORT: u32 = 22;
pub(super) const RENAME: u32 = 23;
pub(super) const INFO: u32 = 24;
pub(super) const PREVIEW: u32 = 25;
pub(super) const TEXT: u32 = 26;
pub(super) const LIST: u32 = 27;
pub(super) const OPEN_WITH: u32 = 28;
const DISMISS: u32 = 29;
const PATH_BASE: u32 = 100;

#[derive(Clone, Debug)]
pub(super) struct Sheet {
    pub file: FileEntry,
    pub chooser: bool,
    pub index: usize,
    pub bounds: Rect,
}

#[derive(Default, Debug, Clone)]
pub(super) struct Browser {
    pub all: Vec<FileEntry>,
    pub grid: bool,
    size_first: bool,
    pub search: TextInputState,
    pub rename: Option<(String, TextInputState)>,
    pub sheet: Option<Sheet>,
    pub input_rect: Rect,
    pub tools: Vec<(Rect, u32)>,
}
impl FilesState {
    pub(super) fn filter(&mut self) {
        let query = self.browser.search.text.to_lowercase();
        self.entries = self.browser.all.iter().filter(|f| query.is_empty() || f.name.to_lowercase().contains(&query)).cloned().collect();
        if self.browser.size_first {
            self.entries.sort_by_key(|e| (!e.is_dir, core::cmp::Reverse(e.size)));
        }
        self.selected_row = 0;
        self.scroll_row = 0;
        self.hovered_row = None;
        self.ensure_selection_visible = true;
    }
    pub(super) fn reset_search(&mut self) {
        self.browser.search = TextInputState::new(255);
        self.browser.sheet = None;
        self.browser.rename = None;
        self.browser.all.clear();
    }
    pub(super) fn browser_key(&mut self, key: u16, ch: u32, mods: u8) -> Option<(bool, FilesCommand)> {
        let ctrl = mods & MOD_CTRL != 0;
        if ctrl && key == 0x09 {
            return Some(self.browser_action(SEARCH));
        }
        if self.browser.search.focused || self.browser.rename.is_some() {
            let renaming = self.browser.rename.is_some();
            if key == KEY_ESC {
                if !renaming {
                    self.browser.search.set_text("");
                    self.filter();
                }
                self.browser.search.focused = false;
                self.browser.rename = None;
            } else if key == KEY_ENTER || key == KEY_KP_ENTER {
                self.browser.search.focused = false;
                if let Some((from, to)) = self.browser.rename.take() {
                    let to = to.text;
                    if to.is_empty() || to.contains('/') || matches!(to.as_str(), "." | "..") {
                        self.set_notice(Some("Choose a single file name".into()));
                    } else if from != to {
                        return Some((true, FilesCommand::Rename(from, to)));
                    }
                }
            } else {
                let input = self.browser.input();
                let action = input.handle_key(key, mods, char::from_u32(ch).unwrap_or('\0'));
                if !renaming {
                    self.filter();
                }
                return Some((
                    true,
                    match action {
                        TextInputAction::Copy(s) | TextInputAction::Cut(s) => FilesCommand::ClipboardSet(s),
                        TextInputAction::RequestPaste => FilesCommand::ClipboardGet,
                        _ => FilesCommand::None,
                    },
                ));
            }
            return Some((true, FilesCommand::None));
        }
        let action = match (ctrl, key) {
            (true, KEY_C) => CTX_COPY,
            (true, KEY_X) => CTX_CUT,
            (true, KEY_V) => CTX_PASTE,
            (true, 0x0c) => INFO,
            (true, 0x12) => OPEN_WITH,
            (false, 0x3b) => RENAME,
            (false, 0x2c) => PREVIEW,
            (false, KEY_ESC) if !self.browser.search.text.is_empty() => {
                self.browser.search.text.clear();
                self.filter();
                return Some((true, FilesCommand::None));
            }
            _ => return None,
        };
        Some(self.browser_action(action))
    }
    pub(super) fn browser_action(&mut self, id: u32) -> (bool, FilesCommand) {
        self.status_notice = None;
        let mut cmd = FilesCommand::None;
        let write = self.volume_mounted && !self.volume_read_only && !self.revoked;
        if let Some(sheet) = self.browser.sheet.take() {
            let name = sheet.file.name;
            return (
                true,
                match id {
                    TEXT if sheet.chooser => FilesCommand::OpenText(name),
                    PREVIEW if sheet.chooser => FilesCommand::Preview(name),
                    CTX_OPEN if sheet.chooser => FilesCommand::LoadFile(name),
                    _ => FilesCommand::None,
                },
            );
        }
        match id {
            depth if depth >= PATH_BASE => cmd = FilesCommand::Ancestor((depth - PATH_BASE) as usize),
            SEARCH => {
                self.browser.search.focused = true;
                self.browser.rename = None;
            }
            GRID | LIST => {
                self.browser.grid = id == GRID;
                self.ensure_selection_visible = true;
            }
            SORT => {
                self.browser.size_first = !self.browser.size_first;
                self.filter();
            }
            CTX_PASTE if write => cmd = FilesCommand::Paste,
            _ => {
                if let Some(e) = self.entries.get(self.selected_row).filter(|_| !self.revoked) {
                    let name = e.name.clone();
                    match id {
                        RENAME if write && self.browser.rename.is_none() => {
                            let mut input = TextInputState::new(255);
                            input.set_text(&name);
                            input.focused = true;
                            input.anchor = 0;
                            if !e.is_dir
                                && let Some(i) = name.rfind('.')
                                && i > 0
                            {
                                input.cursor = i;
                            }
                            self.browser.search.focused = false;
                            self.browser.rename = Some((name, input));
                        }
                        INFO | OPEN_WITH if id == INFO || !e.is_dir => {
                            self.browser.sheet = Some(Sheet { file: e.clone(), chooser: id == OPEN_WITH, index: 0, bounds: Rect::EMPTY });
                            self.browser.search.focused = false;
                            self.browser.tools.clear();
                        }
                        PREVIEW if !e.is_dir => cmd = FilesCommand::Preview(name),
                        TEXT if !e.is_dir => cmd = FilesCommand::OpenText(name),
                        CTX_COPY if !self.drives_root() => cmd = FilesCommand::Transfer(name, false),
                        CTX_CUT if write => cmd = FilesCommand::Transfer(name, true),
                        _ => {}
                    }
                }
            }
        }
        (true, cmd)
    }

    pub(super) fn favorites(&mut self, c: &mut Canvas<'_>, a: &mut GlyphAtlas, t: &Theme, r: Rect, tree: &mut A11yTree) {
        glass::gradient(c, r, 0., t.accent_tint, t.surface_primary);
        c.blend_rect(Rect::new(r.right() - 1, 0, 1, r.h), t.divider_hairline);
        draw_text(c, a, 21, 21, FontFamily::Sans, 12, Weight::SemiBold, t.text_secondary, "Favorites");
        let list = tree.push(A11yNode::new(0, Role::TabList, "Locations", "", r));
        let icons = [SvgIcon::Files, SvgIcon::Text, SvgIcon::Minimize, SvgIcon::Sun, SvgIcon::Trash, SvgIcon::Restore];
        for (i, label) in SCOPE_TABS.iter().enumerate() {
            let y = 47 + i as i32 * 37 + if i == 5 { 42 } else { 0 };
            if i == 5 {
                draw_text(c, a, 21, y - 29, FontFamily::Sans, 12, Weight::SemiBold, t.text_secondary, "Locations");
            }
            let b = Rect::new(10, y, r.w - 20, 34);
            let active = self.active_tab == i;
            if active || self.hovered_tab == Some(i) {
                fill_rounded_rect(c, b, 10., if active { t.accent_primary.with_alpha(45) } else { t.divider_hairline });
            }
            if i == 2 {
                use silica_ui::draw::draw_line_aa;
                let cy = (y + 15) as f32;
                for (x1, y1, x2, y2) in [(30., -6., 30., 5.), (25., 0., 30., 5.), (35., 0., 30., 5.), (23., 9., 37., 9.)] {
                    draw_line_aa(c, x1, cy + y1, x2, cy + y2, 1.5, t.accent_primary);
                }
            } else {
                draw_svg_icon(c, icons[i], Rect::new(20, y + 7, 20, 20), t.accent_primary);
            }
            draw_text_truncated(
                c,
                a,
                48,
                y + 8,
                r.w - 62,
                FontFamily::Sans,
                13,
                if active { Weight::SemiBold } else { Weight::Medium },
                t.text_primary,
                label,
            );
            self.hits.header.tabs.push(b);
            tree.push(
                A11yNode::new(list, Role::Tab, *label, "", b)
                    .with_state(if active { STATE_SELECTED } else { 0 })
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
        }
    }

    pub(super) fn tools(&mut self, c: &mut Canvas<'_>, a: &mut GlyphAtlas, t: &Theme, r: Rect, parent: u32, tree: &mut A11yTree) {
        let mut x = r.x + 14;
        let y = r.y + 3;
        let sort = if self.browser.size_first { "By size" } else { "By name" };
        if self.browser.rename.is_none() {
            for (id, label, w, selected) in
                [(LIST, "List", 48, !self.browser.grid), (GRID, "Icons", 55, self.browser.grid), (SORT, sort, 76, false)]
            {
                if x + w as i32 + 96 > r.right() {
                    break;
                }
                let b = Rect::new(x, y, w, 29);
                fill_rounded_rect(c, b, 10., if selected { t.accent_tint } else { t.surface_primary });
                glass::centered(c, a, b, 12, Weight::Medium, if selected { t.accent_primary } else { t.text_secondary }, label);
                let node = tree.push(A11yNode::new(parent, Role::Button, label, "", b).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                self.browser.tools.push((b, id));
                self.a11y_targets.push((node, A11yTarget::Tool(id)));
                x = b.right() + 4;
            }
            x = x.max(r.right() - 245);
        }
        let field = Rect::new(x, y, (r.right() - 14 - x).max(1) as u32, 29);
        let editing = self.browser.search.focused || self.browser.rename.is_some();
        fill_rounded_rect(c, field, 14., t.surface_primary);
        stroke_rounded_rect(c, field, 14., 1., if editing { t.accent_primary } else { t.divider_hairline });
        let (left, label) = if self.browser.rename.is_some() {
            glass::centered(c, a, Rect::new(x + 5, y, 69, 29), 12, Weight::Medium, t.text_secondary, "Rename");
            (79, "Rename")
        } else {
            draw_svg_icon(c, SvgIcon::Search, Rect::new(x + 9, y + 6, 16, 16), t.text_secondary);
            (31, "Search")
        };
        let inner = Rect::new(x + left, y + 1, field.w.saturating_sub(left as u32 + 10), 27);
        self.browser.input_rect = inner;
        let input = self.browser.input();
        draw_text_input_content(c, a, inner, input, label, false, t);
        let node = tree.push(
            A11yNode::new(parent, Role::TextInput, label, input.text.as_str(), field)
                .with_actions(ACTION_ACTIVATE | ACTION_FOCUS)
                .with_state(if editing { STATE_FOCUSED } else { 0 }),
        );
        let id = if self.browser.rename.is_some() { RENAME } else { SEARCH };
        self.browser.tools.push((field, id));
        self.a11y_targets.push((node, A11yTarget::Tool(id)));
    }
}

impl FilesState {
    pub(super) fn drives_root(&self) -> bool {
        self.active_tab == 5 && self.path_segments.is_empty()
    }
    pub(super) fn sheet_event(&mut self, ev: UiEvent) -> (bool, FilesCommand) {
        let sheet = self.browser.sheet.as_mut().unwrap();
        let actions: &[u32] = if sheet.chooser { &[CTX_OPEN, TEXT, PREVIEW] } else { &[DISMISS] };
        let n = actions.len();
        let action = match ev {
            UiEvent::Key { usage, pressed: true, mods, .. } => match usage {
                KEY_ENTER | KEY_KP_ENTER => actions[sheet.index],
                KEY_ESC => DISMISS,
                KEY_DOWN | KEY_UP | KEY_TAB => {
                    sheet.index = (sheet.index + if usage == KEY_UP || mods & MOD_SHIFT != 0 { n - 1 } else { 1 }) % n;
                    return (true, FilesCommand::None);
                }
                _ => return (false, FilesCommand::None),
            },
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => {
                if let Some((_, action)) = self.browser.tools.iter().find(|(r, _)| r.contains(x, y)) {
                    *action
                } else if !sheet.bounds.contains(x, y) {
                    DISMISS
                } else {
                    return (false, FilesCommand::None);
                }
            }
            UiEvent::PointerMove { x, y, .. } => {
                if let Some((_, id)) = self.browser.tools.iter().find(|(r, _)| r.contains(x, y))
                    && let Some(i) = actions.iter().position(|a| a == id)
                    && sheet.index != i
                {
                    sheet.index = i;
                    return (true, FilesCommand::None);
                }
                return (false, FilesCommand::None);
            }
            UiEvent::Close => return (false, FilesCommand::WindowClose),
            _ => return (false, FilesCommand::None),
        };
        self.browser_action(action)
    }

    pub(super) fn render_sheet(&mut self, c: &mut Canvas<'_>, a: &mut GlyphAtlas, t: &Theme, tree: &mut A11yTree) {
        let where_ = self.breadcrumb();
        let Some(sheet) = &mut self.browser.sheet else { return };
        let f = &sheet.file;
        let full = c.bounds();
        let w = full.w.saturating_sub(28).min(378);
        let h = full.h.saturating_sub(16).min(262);
        let r = Rect::new(((full.w - w) / 2) as i32, ((full.h - h) / 2) as i32, w, h);
        sheet.bounds = r;
        tree.clear();
        self.a11y_targets.clear();
        self.browser.tools.clear();
        let title = if sheet.chooser { "Open With" } else { "Get Info" };
        let parent = tree.push(A11yNode::new(0, Role::Panel, title, &f.name, r));
        c.blend_rect(full, Color::rgba(8, 17, 35, 80));
        fill_rounded_rect(c, Rect::new(r.x - 2, r.y + 4, r.w + 4, r.h), 20., Color::rgba(0, 0, 0, 38));
        glass::gradient(c, r, 19., t.surface_elevated, t.surface_primary);
        stroke_rounded_rect(c, r, 19., 1., t.glass_border);
        let icon = Rect::new(r.x + 18, r.y + 18, 43, 43);
        fill_rounded_rect(c, icon, 13., t.accent_tint);
        draw_svg_icon(c, if f.is_dir { SvgIcon::Files } else { SvgIcon::Text }, icon.inset(9), t.accent_primary);
        draw_text(c, a, r.x + 74, r.y + 16, FontFamily::Sans, 12, Weight::Medium, t.text_secondary, title);
        draw_text_truncated(
            c,
            a,
            r.x + 74,
            r.y + 35,
            w.saturating_sub(132),
            FontFamily::Sans,
            16,
            Weight::SemiBold,
            t.text_primary,
            &f.name,
        );
        let close = Rect::new(r.right() - 42, r.y + 16, 26, 26);
        fill_rounded_rect(c, close, 13., t.divider_hairline);
        draw_svg_icon(c, SvgIcon::Close, close.inset(5), t.text_secondary);
        let id = tree.push(A11yNode::new(parent, Role::Button, "Close", "", close).with_actions(ACTION_ACTIVATE));
        self.browser.tools.push((close, DISMISS));
        self.a11y_targets.push((id, A11yTarget::Tool(DISMISS)));
        let y = r.y + 76;
        if sheet.chooser {
            let step = (r.h.saturating_sub(90) / 3) as i32;
            for (i, (id, label, icon)) in [
                (CTX_OPEN, "Default application", SvgIcon::Prism),
                (TEXT, "Text", SvgIcon::Text),
                (PREVIEW, "Quick Preview", SvgIcon::Search),
            ]
            .into_iter()
            .enumerate()
            {
                let b = Rect::new(r.x + 15, y + i as i32 * step, w.saturating_sub(30), (step - 3).max(1) as u32);
                let selected = i == sheet.index;
                if selected {
                    fill_rounded_rect(c, b, 12., t.accent_primary);
                }
                let fg = if selected { t.text_on_accent } else { t.text_primary };
                let cy = b.y + b.h as i32 / 2;
                draw_svg_icon(c, icon, Rect::new(b.x + 13, cy - 10, 20, 20), if selected { fg } else { t.accent_primary });
                draw_text(c, a, b.x + 45, cy - 9, FontFamily::Sans, 14, Weight::Medium, fg, label);
                draw_svg_icon(c, SvgIcon::ChevronRight, Rect::new(b.right() - 30, cy - 8, 16, 16), fg);
                self.browser.tools.push((b, id));
                let node = tree.push(
                    A11yNode::new(parent, Role::Button, label, "", b)
                        .with_state(if selected { STATE_SELECTED } else { 0 })
                        .with_actions(ACTION_ACTIVATE),
                );
                self.a11y_targets.push((node, A11yTarget::Tool(id)));
            }
        } else {
            let kind = if f.is_dir {
                "Folder".into()
            } else {
                f.name
                    .rsplit_once('.')
                    .filter(|(stem, ext)| !stem.is_empty() && !ext.is_empty())
                    .map_or_else(|| String::from("Document"), |(_, ext)| format!("{} file", ext.to_ascii_uppercase()))
            };
            let size = if f.is_dir { format!("{} items", f.size) } else { format!("{} bytes", f.size) };
            let step = (r.h.saturating_sub(90) / 4) as i32;
            for (i, (key, value)) in [
                ("Kind", kind.as_str()),
                ("Size", &size),
                ("Where", &where_),
                ("Access", if self.volume_read_only { "Read only" } else { "Read and write" }),
            ]
            .into_iter()
            .enumerate()
            {
                let b = Rect::new(r.x + 20, y + i as i32 * step, w.saturating_sub(40), step as u32);
                let ty = b.y + step / 2 - 8;
                c.blend_rect(Rect::new(b.x, b.y, b.w, 1), t.divider_hairline);
                draw_text(c, a, b.x + 2, ty, FontFamily::Sans, 13, Weight::Regular, t.text_secondary, key);
                draw_text_truncated(
                    c,
                    a,
                    b.x + 81,
                    ty,
                    b.w.saturating_sub(81),
                    FontFamily::Sans,
                    13,
                    Weight::Medium,
                    t.text_primary,
                    value,
                );
                tree.push(A11yNode::new(parent, Role::Row, key, value, b));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn path_bar(&mut self, c: &mut Canvas<'_>, a: &mut GlyphAtlas, t: &Theme, r: Rect, parent: u32, tree: &mut A11yTree) {
        let parts = core::iter::once(self.active_tab_name()).chain(self.path_segments.iter().map(String::as_str)).collect::<Vec<_>>();
        let last = parts.len() - 1;
        let mut room = r.w;
        let mut widths = Vec::new();
        for (i, part) in parts.iter().enumerate().rev() {
            let width = measure_text(FontFamily::Sans, 14, Weight::Medium, part).0 + 8;
            let budget = if i == last && i > 0 && room > 156 { room - 82 } else { room };
            let w = width.min(budget);
            if w < 32 && i != last {
                break;
            }
            widths.push((i, w));
            room = room.saturating_sub(w + 18);
        }
        let mut x = r.x;
        for (i, w) in widths.into_iter().rev() {
            let b = Rect::new(x, r.y, w, r.h);
            let label = parts[i];
            draw_text_truncated(
                c,
                a,
                x + 2,
                r.y + r.h as i32 / 2 - 9,
                w.saturating_sub(4),
                FontFamily::Sans,
                14,
                Weight::Medium,
                if i == last { t.text_primary } else { t.accent_primary },
                label,
            );
            if i != last {
                draw_svg_icon(c, SvgIcon::ChevronRight, Rect::new(b.right(), r.y + r.h as i32 / 2 - 8, 16, 16), t.text_secondary);
                let id = PATH_BASE + i as u32;
                self.browser.tools.push((b, id));
                let node = tree.push(A11yNode::new(parent, Role::Button, label, "", b).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
                self.a11y_targets.push((node, A11yTarget::Tool(id)));
            } else {
                tree.push(A11yNode::new(parent, Role::Label, "Location", label, b));
            }
            x = b.right() + 18;
        }
    }
}

impl Browser {
    pub(super) fn input(&mut self) -> &mut TextInputState {
        if let Some((_, ref mut name)) = self.rename { name } else { &mut self.search }
    }
}
