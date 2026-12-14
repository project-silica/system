//! Directory presentation and keyboard focus. File capabilities stay in the runtime.
use super::*;
use silica_ui::icons::draw_svg_icon;

pub(super) const SEARCH: u32 = 20;
pub(super) const GRID: u32 = 21;
pub(super) const SORT: u32 = 22;
pub(super) const RENAME: u32 = 23;
pub(super) const INFO: u32 = 24;
pub(super) const PREVIEW: u32 = 25;
pub(super) const TEXT: u32 = 26;
pub(super) const LIST: u32 = 27;

#[derive(Default, Debug, Clone)]
pub(super) struct Browser {
    pub all: Vec<FileEntry>,
    pub grid: bool,
    size_first: bool,
    pub focus: bool,
    query: String,
    pub rename: Option<(String, String)>,
    pub tools: Vec<(Rect, u32)>,
}
impl FilesState {
    pub(super) fn filter(&mut self) {
        let query = self.browser.query.to_lowercase();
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
        self.browser.query.clear();
        self.browser.focus = false;
        self.browser.rename = None;
        self.browser.all.clear();
    }
    pub(super) fn browser_key(&mut self, key: u16, ch: u32, ctrl: bool) -> Option<(bool, FilesCommand)> {
        if ctrl && key == 0x09 {
            return Some(self.browser_action(SEARCH));
        }
        if self.browser.focus || self.browser.rename.is_some() {
            let renaming = self.browser.rename.is_some();
            if key == KEY_ESC {
                if !renaming {
                    self.browser.query.clear();
                    self.filter();
                }
                self.browser.focus = false;
                self.browser.rename = None;
            } else if key == KEY_ENTER || key == KEY_KP_ENTER {
                self.browser.focus = false;
                if let Some((from, to)) = self.browser.rename.take() {
                    if to.is_empty() || to.contains('/') || matches!(to.as_str(), "." | "..") {
                        self.set_notice(Some("Choose a single file name".into()));
                    } else if from != to {
                        return Some((true, FilesCommand::Rename(from, to)));
                    }
                }
            } else {
                let s = if let Some((_, name)) = &mut self.browser.rename { name } else { &mut self.browser.query };
                if key == KEY_BACKSPACE {
                    s.pop();
                } else if ctrl && key == KEY_A {
                    s.clear();
                } else if !ctrl
                    && let Some(c) = char::from_u32(ch).filter(|c| !c.is_control())
                    && s.len() + c.len_utf8() <= 255
                {
                    s.push(c);
                }
                if !renaming {
                    self.filter();
                }
            }
            return Some((true, FilesCommand::None));
        }
        let action = match (ctrl, key) {
            (true, KEY_C) => CTX_COPY,
            (true, KEY_X) => CTX_CUT,
            (true, KEY_V) => CTX_PASTE,
            (true, 0x0c) => INFO,
            (false, 0x3b) => RENAME,
            (false, 0x2c) => PREVIEW,
            (false, KEY_ESC) if !self.browser.query.is_empty() => {
                self.browser.query.clear();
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
        match id {
            SEARCH => {
                self.browser.focus = true;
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
                        RENAME if write => self.browser.rename = Some((name.clone(), name)),
                        INFO => {
                            self.status_notice = Some(format!(
                                "{}    ·    {}    ·    {}",
                                name,
                                if e.is_dir { String::from("Folder") } else { format!("{} bytes", e.size) },
                                self.breadcrumb()
                            ))
                        }
                        PREVIEW if !e.is_dir => cmd = FilesCommand::Preview(name),
                        TEXT if !e.is_dir => cmd = FilesCommand::OpenText(name),
                        CTX_COPY if !e.is_dir => cmd = FilesCommand::Transfer(name, false),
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
        let editing = self.browser.focus || self.browser.rename.is_some();
        fill_rounded_rect(c, field, 14., t.surface_primary);
        stroke_rounded_rect(c, field, 14., 1., if editing { t.accent_primary } else { t.divider_hairline });
        let (value, label) = if let Some((_, new)) = &self.browser.rename {
            (format!("Rename     {new}|"), "Rename")
        } else {
            draw_svg_icon(c, SvgIcon::Search, Rect::new(x + 9, y + 6, 16, 16), t.text_secondary);
            (
                if editing {
                    format!("{}|", self.browser.query)
                } else if self.browser.query.is_empty() {
                    "Search".into()
                } else {
                    self.browser.query.clone()
                },
                "Search",
            )
        };
        draw_text_truncated(
            c,
            a,
            x + 30,
            y + 6,
            field.w.saturating_sub(40),
            FontFamily::Sans,
            13,
            Weight::Regular,
            if editing { t.text_primary } else { t.text_secondary },
            &value,
        );
        let node = tree.push(A11yNode::new(parent, Role::Button, label, value, field).with_actions(ACTION_ACTIVATE | ACTION_FOCUS));
        let id = if self.browser.rename.is_some() { RENAME } else { SEARCH };
        self.browser.tools.push((field, id));
        self.a11y_targets.push((node, A11yTarget::Tool(id)));
    }
}
