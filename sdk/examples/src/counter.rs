#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use silica_sdk::kit::{
    Align, ButtonVariant, Edges, Node, TextColor, TextOverflow, WindowControl, button, button_with_icon, card, column, label_styled,
    progress_bar, row, title_bar, toggle,
};
use silica_sdk::ui::icons::SvgIcon;
use silica_sdk::ui::tokens::{Metrics, TypeRamp};
use silica_sdk::{KitApp, UpdateCtx, ViewCtx, run_kit_app};

silica_sdk::entry!(main);

#[derive(Clone)]
enum Msg {
    Increment,
    Reset,
    ToggleGoal(bool),
    WindowControl(WindowControl),
}

struct CounterApp {
    count: u32,
    track_goal: bool,
}

impl KitApp for CounterApp {
    type Msg = Msg;

    fn view(&self, _ctx: &ViewCtx<'_>) -> Node<Msg> {
        let progress = self.count.min(10) * 100;
        let summary = if self.track_goal {
            format!("{} of 10 steps completed", self.count.min(10))
        } else {
            format!("Current count: {}", self.count)
        };

        let mut card_items = vec![
            label_styled("count", format!("{}", self.count), TypeRamp::LARGE, TextColor::Primary, TextOverflow::Clip),
            label_styled("summary", summary, TypeRamp::BODY, TextColor::Secondary, TextOverflow::Wrap),
            row(
                "actions",
                vec![
                    button_with_icon("inc", SvgIcon::Plus, "Increment", ButtonVariant::Primary, Some(Msg::Increment)),
                    button("reset", "Reset", ButtonVariant::Secondary, (self.count > 0).then_some(Msg::Reset)),
                ],
            )
            .gap(Metrics::SPACE_2)
            .align(Align::Center),
            toggle("goal", "Track progress to 10", self.track_goal, Some(Msg::ToggleGoal)),
        ];
        if self.track_goal {
            card_items.push(progress_bar("pb", "Goal progress", progress));
        }

        column(
            "root",
            vec![
                title_bar("tb", "Counter", Some(Msg::WindowControl)),
                column("body", vec![card("main_card", Some(String::from("Counter")), card_items)])
                    .fill()
                    .padding(Edges::all(Metrics::SPACE_4)),
            ],
        )
        .fill()
    }

    fn update(&mut self, msg: Msg, ctx: &mut UpdateCtx<'_>) {
        match msg {
            Msg::Increment => self.count = self.count.saturating_add(1),
            Msg::Reset => self.count = 0,
            Msg::ToggleGoal(v) => self.track_goal = v,
            Msg::WindowControl(ctrl) => ctx.handle_window_control(ctrl),
        }
    }
}

fn main(_info: &'static silica_sdk::rt::ProcessInfo) -> i64 {
    run_kit_app("Counter", 460, 320, CounterApp { count: 0, track_goal: true })
}
