//! A window owns independent command histories, cursors, selections and scrollback.
use super::*;
pub struct TerminalWindow {
    sessions: Vec<TerminalState>,
    active: usize,
    nodes: Vec<u32>,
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
    pub fn new(w: u32, h: u32) -> Self {
        Self { sessions: alloc::vec![TerminalState::new(w, h)], active: 0, nodes: Vec::new() }
    }
    /// Update the live system accent palette across every open terminal tab.
    pub fn set_accent(&mut self, accent: AccentColor) -> bool {
        let mut changed = false;
        for session in &mut self.sessions {
            changed |= session.set_accent(accent);
        }
        changed
    }
    fn select(&mut self, i: usize) -> TerminalAction {
        let (w, h) = self.pixel_size();
        let tiled = self.maximized_or_tiled;
        let accent = self.accent;
        let count = self.sessions.len();
        if i == count {
            let mut tab = TerminalState::new(w, h);
            tab.set_user(&self.user);
            tab.set_accent(accent);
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
    fn close_tab(&mut self) -> TerminalAction {
        if self.sessions.len() == 1 {
            return TerminalAction::RequestClose;
        }
        let (w, h) = self.pixel_size();
        let tiled = self.maximized_or_tiled;
        self.sessions.remove(self.active);
        self.active = self.active.min(self.sessions.len() - 1);
        self.set_maximized_or_tiled(tiled);
        self.resize_pixels(w, h);
        TerminalAction::Redraw
    }
    pub fn handle_ui_event(&mut self, ev: UiEvent, hits: &WindowHeaderHits, provider: &mut impl TelemetryProvider) -> TerminalAction {
        match ev {
            UiEvent::Key { usage, pressed: true, mods, .. } if mods & MOD_CTRL != 0 => {
                let count = self.sessions.len();
                match usage {
                    0x17 => return self.select(count),
                    0x1a => return self.close_tab(),
                    0x2b => return self.select((self.active + if mods & MOD_SHIFT == 0 { 1 } else { count - 1 }) % count),
                    _ => {}
                }
            }
            UiEvent::PointerButton { button, pressed: true, x, y, .. } if !self.context_menu.open => {
                if let Some(i) = hits.tabs.iter().position(|r| r.contains(x, y)) {
                    if button == 1 {
                        return self.select(i);
                    }
                    if button == 3 && i < self.sessions.len() {
                        self.select(i);
                        return self.close_tab();
                    }
                }
            }
            _ => {}
        }
        let result = self.sessions[self.active].handle_ui_event(ev, hits, provider);
        if result == TerminalAction::RequestClose && matches!(ev, UiEvent::Key { .. }) {
            return self.close_tab();
        }
        result
    }
    pub fn perform_a11y(&mut self, node: u32, action: A11yAction, hits: &WindowHeaderHits) -> Result<TerminalAction, A11yError> {
        if action == A11yAction::Activate
            && let Some(i) = self.nodes.iter().position(|id| *id == node)
        {
            return Ok(self.select(i));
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
    #[test]
    fn history_and_search_are_local_to_each_session() {
        let mut win = TerminalWindow::new(640, 420);
        win.push_line("first note", LineKind::Normal);
        win.select(1);
        win.search = Some(String::from("note"));
        win.find(false);
        assert!(win.found.is_none());
        win.close_tab();
        assert!(win.search.is_none());
        win.search = Some(String::from("NOTE"));
        win.find(false);
        assert!(win.found.is_some());
    }
}
