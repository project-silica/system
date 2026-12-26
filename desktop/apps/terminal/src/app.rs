use super::*;
use silica_protocols::ui::compositor::SurfaceRole;
use silica_protocols::ui::surface::Tile;
use silica_sdk::HeaderControl;
use silica_sdk::platform::Platform;
use silica_sdk::surface::{SIG_COMPOSITOR_RESTART, SIG_SURFACE_EVENTS, Surface, SurfaceSpec};

const MIN_WIDTH: u32 = 200;
const MIN_HEIGHT: u32 = 120;

const fn is_maximized_or_tiled(tile: Tile) -> bool {
    matches!(tile, Tile::Left | Tile::Right | Tile::Maximized)
}

pub struct TerminalApp<P: Platform, C: Commands> {
    pub commands: C,
    pub terminal: TerminalWindow,
    surface: Surface<P>,
    laid_out: (u32, u32),
    atlas: GlyphAtlas,
    a11y: A11yTree,
    hits: WindowHeaderHits,
    should_exit: bool,
}

impl<P: Platform, C: Commands> TerminalApp<P, C> {
    pub fn new(mut commands: C, compositor: P::Cap, title: &str, initial_dark: bool) -> Self {
        let terminal = TerminalWindow::new(DEFAULT_WIDTH, DEFAULT_HEIGHT, &mut commands);
        let spec = SurfaceSpec {
            title: String::from(title),
            role: SurfaceRole::Normal,
            min_width: MIN_WIDTH,
            min_height: MIN_HEIGHT,
            glass_height: HEADER_HEIGHT,
        };
        let mut surface = Surface::on(compositor, spec, DEFAULT_WIDTH, DEFAULT_HEIGHT);
        surface.set_initial_dark_theme(initial_dark);
        Self {
            commands,
            terminal,
            surface,
            laid_out: (DEFAULT_WIDTH, DEFAULT_HEIGHT),
            atlas: GlyphAtlas::with_capacity(256),
            a11y: A11yTree::new(),
            hits: WindowHeaderHits::default(),
            should_exit: false,
        }
    }

    pub const fn closed(&self) -> bool {
        self.should_exit
    }

    pub fn connect(&mut self) {
        if !self.surface.connect() {
            return;
        }
        self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
        self.terminal.set_accent(AccentColor::from_u8(self.surface.accent()));
        self.relayout();
        self.render_and_present();
    }

    fn relayout(&mut self) -> bool {
        let size = (self.surface.width(), self.surface.height());
        if size == self.laid_out {
            return false;
        }
        self.laid_out = size;
        self.terminal.resize_pixels(size.0, size.1);
        self.hits = WindowHeaderHits::default();
        true
    }

    fn sync_cursor(&mut self) {
        let desired = self.terminal.desired_cursor();
        self.surface.set_cursor(desired);
    }

    pub fn render_and_present(&mut self) {
        let kind = if self.surface.dark_theme() { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        self.terminal.set_accent(AccentColor::from_u8(self.surface.accent()));
        let focused = self.surface.focused();
        let Some(mut canvas) = self.surface.canvas() else {
            return;
        };
        self.hits = self.terminal.render(&mut canvas, &mut self.atlas, kind, focused, &mut self.a11y);
        let _ = self.surface.push_a11y_tree(&self.a11y);
        self.surface.set_window_header(&self.hits);
        self.surface.present(&[]);
    }

    fn tile_with(&mut self, control: HeaderControl) -> bool {
        let Some(next) = self.surface.activate(control) else { return false };
        self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(next));
        true
    }

    fn apply_action(&mut self, action: TerminalAction) -> bool {
        match action {
            TerminalAction::None => false,
            TerminalAction::Redraw => true,
            TerminalAction::Copy(text) => {
                self.surface.clipboard_set(&text);
                false
            }
            TerminalAction::RequestPaste => match self.surface.clipboard_get() {
                Some(text) => self.terminal.paste_text(&text),
                None => false,
            },
            TerminalAction::RequestMinimize => {
                self.surface.activate(HeaderControl::Minimize);
                false
            }
            TerminalAction::RequestSplit => self.tile_with(HeaderControl::Split),
            TerminalAction::RequestExpand => self.tile_with(HeaderControl::Expand),
            TerminalAction::RequestClose => {
                self.surface.activate(HeaderControl::Close);
                self.should_exit = true;
                false
            }
        }
    }

    fn drain_surface_events(&mut self) {
        let mut pending = Vec::new();
        self.surface.poll_events(&mut pending);
        let mut dirty = self.surface.behind() | self.terminal.set_accent(AccentColor::from_u8(self.surface.accent()));

        for ev in pending {
            if self.should_exit {
                break;
            }
            match ev {
                UiEvent::Configure { .. } => {
                    dirty |= self.terminal.set_maximized_or_tiled(is_maximized_or_tiled(self.surface.tile()));
                    dirty |= self.relayout();
                    let hits = self.hits.clone();
                    let action = self.terminal.handle_ui_event(ev, &hits, &mut self.commands);
                    dirty |= self.apply_action(action);
                }
                UiEvent::A11yPerform { node_id, action } => {
                    let act = A11yAction::from_raw(action);
                    if let Ok(ta) = self.terminal.perform_a11y(node_id, act, &self.hits, &mut self.commands) {
                        if act == A11yAction::Focus {
                            self.a11y.set_focus(Some(node_id));
                        }
                        dirty |= self.apply_action(ta);
                    }
                }
                other => {
                    let hits = self.hits.clone();
                    let action = self.terminal.handle_ui_event(other, &hits, &mut self.commands);
                    dirty |= self.apply_action(action);
                }
            }
        }

        self.sync_cursor();

        if dirty && !self.should_exit {
            self.render_and_present();
        }
    }

    pub fn handle_signals(&mut self, bits: u64) {
        if bits & SIG_COMPOSITOR_RESTART != 0 {
            self.connect();
        }
        if bits & SIG_SURFACE_EVENTS != 0 {
            self.drain_surface_events();
        }
    }
}
