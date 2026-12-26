use super::*;
pub struct TerminalWindow {
    sessions: Vec<TerminalState>,
    active: usize,
    nodes: Vec<u32>,
    next_id: u32,
}
impl core::ops::Deref for TerminalWindow {
    type Target = TerminalState;
    fn deref(&self) -> &TerminalState {
        &self.sessions[self.active]
    }
}
impl core::ops::DerefMut for TerminalWindow {
    fn deref_mut(&mut self) -> &mut TerminalState {
        &mut self.sessions[self.active]
    }
}
impl TerminalWindow {
    pub fn new(w: u32, h: u32, commands: &mut impl Commands) -> Self {
        let mut first = TerminalState::new(w, h);
        commands.opened(&mut first);
        first.show();
        Self { sessions: alloc::vec![first], active: 0, nodes: Vec::new(), next_id: 1 }
    }
    pub fn session(&mut self, id: u32) -> Option<(&mut TerminalState, bool)> {
        let active = self.active;
        self.sessions.iter_mut().enumerate().find(|(_, s)| s.id == id).map(|(i, s)| (s, i == active))
    }
    pub fn set_accent(&mut self, accent: AccentColor) -> bool {
        let mut changed = false;
        for session in &mut self.sessions {
            changed |= session.set_accent(accent);
        }
        changed
    }
    fn select(&mut self, i: usize, commands: &mut impl Commands) -> TerminalAction {
        let (w, h) = self.pixel_size();
        let tiled = self.maximized_or_tiled;
        let accent = self.accent;
        let count = self.sessions.len();
        if i == count {
            let mut tab = TerminalState::new(w, h);
            tab.set_user(&self.user);
            tab.set_accent(accent);
            tab.id = self.next_id;
            self.next_id += 1;
            commands.opened(&mut tab);
            self.sessions.push(tab);
        } else if i == count + 1 {
            self.search = if self.search.is_some() { None } else { Some(String::new()) };
            self.found = None;
            return TerminalAction::Redraw;
        } else if i > count {
            return TerminalAction::None;
        }
        self.selecting = false;
        self.context_menu.close();
        self.active = i;
        self.set_maximized_or_tiled(tiled);
        self.resize_pixels(w, h);
        TerminalAction::Redraw
    }
    fn close_tab(&mut self, commands: &mut impl Commands) -> TerminalAction {
        if self.sessions.len() == 1 {
            return TerminalAction::RequestClose;
        }
        let (w, h) = self.pixel_size();
        let tiled = self.maximized_or_tiled;
        commands.closed(self.sessions.remove(self.active).id);
        self.active = self.active.min(self.sessions.len() - 1);
        self.set_maximized_or_tiled(tiled);
        self.resize_pixels(w, h);
        TerminalAction::Redraw
    }
    pub fn handle_ui_event(&mut self, ev: UiEvent, hits: &WindowHeaderHits, commands: &mut impl Commands) -> TerminalAction {
        match ev {
            UiEvent::Key { usage, pressed: true, mods, .. } if mods & MOD_CTRL != 0 => {
                let count = self.sessions.len();
                match usage {
                    0x17 => return self.select(count, commands),
                    0x1a => return self.close_tab(commands),
                    0x2b => return self.select((self.active + if mods & MOD_SHIFT == 0 { 1 } else { count - 1 }) % count, commands),
                    _ => {}
                }
            }
            UiEvent::PointerButton { button, pressed: true, x, y, .. } if !self.context_menu.open => {
                if let Some(i) = hits.tabs.iter().position(|r| r.contains(x, y)) {
                    if button == 1 {
                        return self.select(i, commands);
                    }
                    if button == 3 && i < self.sessions.len() {
                        self.select(i, commands);
                        return self.close_tab(commands);
                    }
                }
            }
            _ => {}
        }
        let result = self.sessions[self.active].handle_ui_event(ev, hits, commands);
        if result == TerminalAction::RequestClose && matches!(ev, UiEvent::Key { .. }) {
            return self.close_tab(commands);
        }
        result
    }
    pub fn perform_a11y(
        &mut self,
        node: u32,
        action: A11yAction,
        hits: &WindowHeaderHits,
        commands: &mut impl Commands,
    ) -> Result<TerminalAction, A11yError> {
        if action == A11yAction::Activate
            && let Some(i) = self.nodes.iter().position(|id| *id == node)
        {
            return Ok(self.select(i, commands));
        }
        self.sessions[self.active].perform_a11y(node, action, hits)
    }
    pub fn render(&mut self, c: &mut Canvas<'_>, a: &mut GlyphAtlas, k: ThemeKind, focused: bool, tree: &mut A11yTree) -> WindowHeaderHits {
        self.current_tab = self.active;
        self.tab_count = self.sessions.len();
        let hits = self.sessions[self.active].render(c, a, k, focused, tree);
        self.nodes = tree.nodes().iter().filter(|n| n.role == Role::Tab).map(|n| n.id).collect();
        hits
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Sessions(Vec<u32>);
    impl Commands for Sessions {
        fn opened(&mut self, term: &mut TerminalState) {
            self.0.push(term.id());
        }
        fn closed(&mut self, id: u32) {
            self.0.retain(|open| *open != id);
        }
        fn execute(&mut self, line: &str, term: &mut TerminalState) -> TerminalAction {
            term.push_line(line, LineKind::Ok);
            TerminalAction::Redraw
        }
    }
    #[test]
    fn history_and_search_are_local_to_each_session() {
        let mut open = Sessions::default();
        let mut win = TerminalWindow::new(640, 420, &mut open);
        win.push_line("first note", LineKind::Normal);
        win.select(1, &mut open);
        win.search = Some(String::from("note"));
        win.find(false);
        assert!(win.found.is_none());
        win.close_tab(&mut open);
        assert!(win.search.is_none());
        win.search = Some(String::from("NOTE"));
        win.find(false);
        assert!(win.found.is_some());
    }
    #[test]
    fn output_goes_to_the_session_it_is_for_and_leaves_with_it() {
        let mut open = Sessions::default();
        let mut win = TerminalWindow::new(640, 420, &mut open);
        win.select(1, &mut open);
        assert_eq!(open.0, [0, 1]);
        let (hidden, shown) = win.session(0).unwrap();
        hidden.push_line("for the first", LineKind::Normal);
        assert!(!shown && win.scrollback().is_empty());
        win.close_tab(&mut open);
        assert!(win.session(1).is_none() && win.scrollback()[0].text == "for the first");
        win.select(1, &mut open);
        assert_eq!(open.0, [0, 2]);
    }
    #[test]
    fn a_busy_session_passes_lines_on_and_keeps_no_history_of_them() {
        let mut open = Sessions::default();
        let mut term = TerminalState::new(640, 420);
        assert!(term.prompt().ends_with("$ "));
        term.set_busy(true);
        assert_eq!(term.prompt(), "");
        term.execute_line("  input", &mut open);
        term.execute_line("", &mut open);
        let said: Vec<_> = term.scrollback().iter().filter(|l| l.kind == LineKind::Ok).map(|l| l.text.as_str()).collect();
        assert_eq!(said, ["  input", ""]);
        assert!(term.history().is_empty());
    }
    #[test]
    fn lines_without_an_end_do_not_fill_the_memory() {
        let mut term = TerminalState::new(640, 420);
        term.set_scrollback_limit(4000);
        let long = "\t".repeat(8 << 10);
        for _ in 0..4000 {
            term.push_line(&long, LineKind::Normal);
        }
        let held = |term: &TerminalState| term.scrollback().iter().map(|l| l.text.len()).sum::<usize>();
        assert!(held(&term) <= 2 * MAX_SCROLLBACK_BYTES, "{}", held(&term));
        term.show();
        assert!(held(&term) <= MAX_SCROLLBACK_BYTES && held(&term) > MAX_SCROLLBACK_BYTES / 2, "{}", held(&term));
        term.push_line(&"x".repeat(MAX_SCROLLBACK_BYTES + 1), LineKind::Normal);
        term.push_line("last", LineKind::Normal);
        term.show();
        assert_eq!(term.scrollback().len(), 1);
        term.clear_scrollback();
        term.push_line("after", LineKind::Normal);
        term.show();
        assert_eq!(term.scrollback().len(), 1);
    }
    #[test]
    fn what_is_selected_stays_selected_while_lines_go() {
        let mut term = TerminalState::new(640, 420);
        for i in 0..MAX_SCROLLBACK_LINES {
            term.push_line(&format!("line {i}"), LineKind::Normal);
        }
        term.show();
        term.scroll_up(20);
        (term.sel_anchor, term.sel_cursor) = (Some((200, 0)), Some((201, 4)));
        let selected = term.selected_text();
        assert_eq!(selected.as_deref(), Some("line 200\nline"));
        for _ in 0..100 {
            term.push_line("more", LineKind::Normal);
        }
        term.show();
        assert_eq!(term.selected_text(), selected);
        for _ in 0..200 {
            term.push_line("more", LineKind::Normal);
        }
        term.show();
        assert!(!term.has_selection());
    }
    #[test]
    fn who_looks_back_goes_on_seeing_the_same_lines() {
        let mut term = TerminalState::new(640, 420);
        for i in 0..100 {
            term.push_line(&format!("line {i}"), LineKind::Normal);
        }
        term.show();
        term.scroll_up(20);
        let top = |t: &TerminalState| t.cached_visual_rows[t.viewport_start_row].text.clone();
        let seen = top(&term);
        term.set_scrollback_limit(140);
        for _ in 0..2 {
            for _ in 0..30 {
                term.push_line("more", LineKind::Normal);
            }
            term.show();
            assert_eq!(top(&term), seen);
        }
        assert_eq!(term.scrollback().len(), 140);
    }
}
