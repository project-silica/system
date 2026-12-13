#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use silica_sdk::ui::a11y::{A11yNode, ACTION_ACTIVATE, ACTION_FOCUS, Role};
use silica_sdk::ui::draw::{fill_rounded_rect, stroke_rounded_rect};
use silica_sdk::ui::font::{FontFamily, Weight, draw_text};
use silica_sdk::{A11yAction, A11yTree, App, EventCtx, Rect, RenderCtx, UiEvent, run_app};

silica_sdk::entry!(main);

struct CounterApp {
    count: u32,
    btn: Rect,
    btn_id: u32,
}

impl App for CounterApp {
    fn render(&mut self, ctx: &mut RenderCtx<'_>) {
        let body = ctx.content_rect();
        let th = ctx.theme;

        let msg = format!("Count: {}", self.count);
        draw_text(&mut ctx.canvas, ctx.atlas, body.x + 20, body.y + 20, FontFamily::Sans, 16, Weight::SemiBold, th.text_primary, &msg);

        self.btn = Rect::new(body.x + 20, body.y + 56, 120, 32);
        fill_rounded_rect(&mut ctx.canvas, self.btn, 8.0, th.accent_tint);
        stroke_rounded_rect(&mut ctx.canvas, self.btn, 8.0, 1.0, th.accent_primary);
        draw_text(
            &mut ctx.canvas,
            ctx.atlas,
            self.btn.x + 16,
            self.btn.y + 9,
            FontFamily::Sans,
            13,
            Weight::Medium,
            th.accent_primary,
            "Increment",
        );
    }

    fn on_event(&mut self, ev: UiEvent, _ctx: &mut EventCtx<'_>) -> bool {
        match ev {
            UiEvent::PointerButton { button: 1, pressed: true, x, y, .. } if self.btn.contains(x, y) => {
                self.count = self.count.saturating_add(1);
                true
            }
            _ => false,
        }
    }

    fn build_a11y(&mut self, tree: &mut A11yTree, window_id: u32) {
        if !self.btn.is_empty() {
            self.btn_id = tree.push(
                A11yNode::new(window_id, Role::Button, "Increment", format!("{}", self.count), self.btn)
                    .with_actions(ACTION_ACTIVATE | ACTION_FOCUS),
            );
        }
    }

    fn on_a11y_action(&mut self, node: u32, action: A11yAction, _ctx: &mut EventCtx<'_>) -> bool {
        if action == A11yAction::Activate && node == self.btn_id {
            self.count = self.count.saturating_add(1);
            return true;
        }
        false
    }
}

fn main(_info: &'static silica_sdk::rt::ProcessInfo) -> i64 {
    run_app("Counter", 480, 320, CounterApp { count: 0, btn: Rect::EMPTY, btn_id: 0 })
}
