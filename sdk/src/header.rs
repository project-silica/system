use alloc::vec::Vec;
use silica_protocols::ui::events::UiEvent;
use silica_protocols::ui::surface::Tile;
use silica_ui::a11y::A11yTree;
use silica_ui::chrome::{WINDOW_HEADER_H, WindowHeaderButton, WindowHeaderHits, WindowHeaderOpts, draw_window_header_v2};
use silica_ui::font::GlyphAtlas;
use silica_ui::gamma::{Canvas, Rect};
use silica_ui::tokens::{ThemeKind, theme};

use crate::surface::HeaderControl;

pub const DEFAULT_HEADER_HEIGHT: u32 = WINDOW_HEADER_H;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAction {
    None,
    Redraw,
    Minimize,
    Split,
    Expand,
    Close,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeaderState {
    pub hovered: Option<HeaderControl>,
    pub pressed: Option<HeaderControl>,
}

impl HeaderState {
    pub fn hit_test(hits: &WindowHeaderHits, x: i32, y: i32) -> Option<HeaderControl> {
        if hits.close.contains(x, y) {
            Some(HeaderControl::Close)
        } else if hits.expand.contains(x, y) {
            Some(HeaderControl::Expand)
        } else if hits.split.contains(x, y) {
            Some(HeaderControl::Split)
        } else if hits.minimize.contains(x, y) {
            Some(HeaderControl::Minimize)
        } else {
            None
        }
    }

    pub(crate) fn to_ui_button(ctrl: Option<HeaderControl>) -> Option<WindowHeaderButton> {
        ctrl.map(|c| match c {
            HeaderControl::Minimize => WindowHeaderButton::Minimize,
            HeaderControl::Split => WindowHeaderButton::Split,
            HeaderControl::Expand => WindowHeaderButton::Expand,
            HeaderControl::Close => WindowHeaderButton::Close,
        })
    }

    pub fn handle_event(&mut self, ev: UiEvent, hits: &WindowHeaderHits) -> HeaderAction {
        match ev {
            UiEvent::PointerMove { x, y, .. } => {
                let next_hover = Self::hit_test(hits, x, y);
                if next_hover != self.hovered {
                    self.hovered = next_hover;
                    HeaderAction::Redraw
                } else {
                    HeaderAction::None
                }
            }
            UiEvent::PointerLeave => {
                if self.hovered.is_some() {
                    self.hovered = None;
                    HeaderAction::Redraw
                } else {
                    HeaderAction::None
                }
            }
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } => {
                if let Some(ctrl) = Self::hit_test(hits, x, y) {
                    self.hovered = Some(ctrl);
                    self.pressed = Some(ctrl);
                    HeaderAction::Redraw
                } else {
                    HeaderAction::None
                }
            }
            UiEvent::PointerButton { button: 1, pressed: false, x, y, .. } => {
                let prev = self.pressed.take();
                self.hovered = Self::hit_test(hits, x, y);
                if let Some(ctrl) = prev {
                    if self.hovered == Some(ctrl) {
                        match ctrl {
                            HeaderControl::Minimize => HeaderAction::Minimize,
                            HeaderControl::Split => HeaderAction::Split,
                            HeaderControl::Expand => HeaderAction::Expand,
                            HeaderControl::Close => HeaderAction::Close,
                        }
                    } else {
                        HeaderAction::Redraw
                    }
                } else {
                    HeaderAction::None
                }
            }
            _ => HeaderAction::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderLook<'a> {
    pub title: &'a str,
    pub width: u32,
    pub scale_pct: u32,
    pub focused: bool,
    pub dark: bool,
    pub tile: Tile,
}

#[derive(Default)]
pub struct Header {
    state: HeaderState,
    hits: WindowHeaderHits,
    a11y: A11yTree,
    atlas: GlyphAtlas,
    pixels: Vec<u32>,
}

impl Header {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn height(scale_pct: u32) -> u32 {
        scaled(DEFAULT_HEADER_HEIGHT as i32, scale_pct) as u32
    }

    pub fn draw(&mut self, look: &HeaderLook<'_>) -> &[u32] {
        let height = Self::height(look.scale_pct);
        self.pixels.clear();
        self.pixels.resize(look.width as usize * height as usize, 0);
        self.a11y.clear();
        let logical_w = (u64::from(look.width) * 100 / u64::from(look.scale_pct.clamp(100, 400))) as u32;
        let mut canvas = Canvas::new_scaled(&mut self.pixels, look.width, height, look.width, look.scale_pct as u16);
        let kind = if look.dark { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
        let opts = WindowHeaderOpts {
            title: look.title,
            focused: look.focused,
            maximized_or_tiled: look.tile != Tile::Floating,
            hovered_btn: HeaderState::to_ui_button(self.state.hovered),
            pressed_btn: HeaderState::to_ui_button(self.state.pressed.filter(|&p| self.state.hovered == Some(p))),
            ..Default::default()
        };
        let rect = Rect::new(0, 0, logical_w, DEFAULT_HEADER_HEIGHT);
        let mut hits = draw_window_header_v2(&mut canvas, &mut self.atlas, theme(kind), rect, &opts, &mut self.a11y);
        for r in [&mut hits.header, &mut hits.minimize, &mut hits.split, &mut hits.expand, &mut hits.close] {
            *r = scaled_rect(*r, look.scale_pct);
        }
        hits.header.w = look.width;
        self.hits = hits;
        &self.pixels
    }

    pub const fn state(&self) -> HeaderState {
        self.state
    }

    pub const fn hits(&self) -> &WindowHeaderHits {
        &self.hits
    }

    pub const fn a11y(&self) -> &A11yTree {
        &self.a11y
    }

    pub fn handle_event(&mut self, ev: UiEvent) -> HeaderAction {
        self.state.handle_event(ev, &self.hits)
    }
}

const fn scaled(px: i32, scale_pct: u32) -> i32 {
    let s = if scale_pct < 100 {
        100
    } else if scale_pct > 400 {
        400
    } else {
        scale_pct as i64
    };
    ((px as i64 * s + 50) / 100) as i32
}

fn scaled_rect(r: Rect, scale_pct: u32) -> Rect {
    let (x, y) = (scaled(r.x, scale_pct), scaled(r.y, scale_pct));
    Rect::new(x, y, (scaled(r.right(), scale_pct) - x).max(0) as u32, (scaled(r.bottom(), scale_pct) - y).max(0) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn look(width: u32, scale_pct: u32) -> HeaderLook<'static> {
        HeaderLook { title: "Wikipedia", width, scale_pct, focused: true, dark: true, tile: Tile::Floating }
    }

    #[test]
    fn controls_are_where_they_are_drawn_at_every_scale() {
        for scale in [100, 125, 150, 200, 300] {
            let width = 900 * scale / 100;
            let mut h = Header::new();
            assert_eq!(h.draw(&look(width, scale)).len(), (width * Header::height(scale)) as usize);
            let hits = h.hits().clone();
            assert_eq!(hits.header, Rect::new(0, 0, width, Header::height(scale)));
            for r in [hits.minimize, hits.split, hits.expand, hits.close] {
                let drawn =
                    (r.y..r.bottom()).any(|y| (r.x..r.right()).any(|x| h.pixels[y as usize * width as usize + x as usize] >> 24 != 0));
                assert!(drawn, "nothing drawn at {r:?}, scale {scale}");
            }
            assert!(hits.close.right() <= width as i32 && hits.minimize.x < hits.split.x);
        }
    }

    #[test]
    fn a_control_acts_when_released_where_it_was_pressed() {
        let mut h = Header::new();
        h.draw(&look(800, 150));
        let c = h.hits().close;
        let (x, y) = (c.x + 2, c.y + 2);
        let press = |pressed, x, y| UiEvent::PointerButton { button: 1, pressed, x, y, mods: 0 };
        assert_eq!(h.handle_event(press(true, x, y)), HeaderAction::Redraw);
        assert_eq!(h.handle_event(press(false, x, y)), HeaderAction::Close);
        assert_eq!(h.handle_event(press(true, x, y)), HeaderAction::Redraw);
        assert_eq!(h.handle_event(press(false, 4, 4)), HeaderAction::Redraw, "released elsewhere: nothing happens");
    }
}
