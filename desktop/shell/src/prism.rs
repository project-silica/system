//! Command Prism (`Super` / Dock Prism button) rendered on a centered
//! `SurfaceRole::Overlay` via `silica_ui::kit`.
//!
//! Searches installed apps, Settings categories, shell actions, and lazily
//! walked `/home/<user>` files. Groups are strictly deduplicated — each
//! non-empty group renders exactly one section header.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_protocols::ui::events::UiEvent;
use silica_ui::icons::SvgIcon;
use silica_ui::keys::{KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_UP};
use silica_ui::kit::{
    Align, ButtonVariant, Edges, Length, Node, TextColor, TextOverflow, button, button_with_icon, column, divider, empty_state,
    label_styled, row, scroll, search_field, spacer, stack,
};
use silica_ui::tokens::{AccentColor, MaterialKind, Radii, Theme, ThemeKind, TypeRamp};

use crate::model::{PrismResult, ShellCommand, ShellModel};

/// Logical `(width, height)` of the Command Prism overlay.
pub const PRISM_SIZE: (u32, u32) = (560, 440);

/// Messages emitted by the Command Prism `kit` tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrismMsg {
    QueryChanged(String),
    Submit(String),
    Activate(usize),
    Close,
}

/// The first keystroke after opening the overlay belongs to its search field.
pub fn prism_runtime() -> silica_ui::kit::KitRuntime {
    let mut rt = silica_ui::kit::KitRuntime::new();
    rt.set_focused(Some("prism_search".into()));
    rt
}

/// Build the declarative `Node<PrismMsg>` tree for Command Prism.
pub fn build_prism_view(model: &ShellModel, results: &[PrismResult]) -> Node<PrismMsg> {
    let selected = if results.is_empty() { 0 } else { model.prism_selected.min(results.len() - 1) };

    let kind = if model.prefs.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
    let th = Theme::with_accent(kind, AccentColor::from_u8(model.prefs.accent));
    let header = row(
        "prism_hdr",
        vec![
            search_field(
                "prism_search",
                "Search apps, settings, actions and files",
                model.prism_query.clone(),
                Some(PrismMsg::QueryChanged),
                Some(PrismMsg::Submit),
            )
            .height(Length::Fixed(42)),
            button("prism_esc", "Esc", ButtonVariant::Soft, Some(PrismMsg::Close)).size(50, 28).radius(10),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center)
    .gap(10);

    let list_body = if results.is_empty() {
        empty_state("prism_empty", SvgIcon::Search, "No matching results", "Try an app name, a Settings section, or a file in Home.", None)
    } else {
        let mut items: Vec<Node<PrismMsg>> = Vec::new();
        let mut last_group: Option<&str> = None;
        for (idx, item) in results.iter().enumerate() {
            if last_group != Some(item.group) {
                items.push(
                    label_styled(
                        format!("pg_hdr_{}", item.group).as_str(),
                        item.group,
                        TypeRamp::BODY_MEDIUM,
                        TextColor::Secondary,
                        TextOverflow::Clip,
                    )
                    .padding(Edges::symmetric(8, 2)),
                );
                last_group = Some(item.group);
            }
            let is_sel = idx == selected;
            let action = button_with_icon(
                format!("pr_go_{idx}").as_str(),
                item.icon,
                format!("Open {}", item.title),
                ButtonVariant::CommandRow,
                Some(PrismMsg::Activate(idx)),
            )
            .fill()
            .radius(12);
            let labels = row(
                format!("pr_labels_{idx}").as_str(),
                vec![
                    spacer(format!("pr_space_{idx}").as_str()).size(36, 36),
                    column(
                        format!("pr_txt_{idx}").as_str(),
                        vec![
                            label_styled(
                                format!("pr_t_{idx}").as_str(),
                                item.title.clone(),
                                TypeRamp::BODY_MEDIUM,
                                TextColor::Primary,
                                TextOverflow::Ellipsis,
                            ),
                            label_styled(
                                format!("pr_s_{idx}").as_str(),
                                item.subtitle.clone(),
                                TypeRamp::FOOTNOTE,
                                TextColor::Secondary,
                                TextOverflow::Ellipsis,
                            ),
                        ],
                    )
                    .gap(1)
                    .width(Length::FILL),
                    label_styled(
                        format!("pr_hint_{idx}").as_str(),
                        if is_sel { "Enter" } else { "" },
                        TypeRamp::FOOTNOTE,
                        TextColor::Secondary,
                        TextOverflow::Clip,
                    ),
                ],
            )
            .width(Length::FILL)
            .align(Align::Center)
            .gap(10)
            .padding(Edges::symmetric(10, 6));
            let row_node =
                stack(format!("pr_row_{idx}").as_str(), vec![action, labels]).width(Length::FILL).height(Length::Fixed(48)).radius(12);

            let row_node =
                if is_sel { row_node.background(th.accent_primary.with_alpha(if kind.is_dark() { 32 } else { 42 })) } else { row_node };
            items.push(row_node);
        }
        scroll("prism_scroll", column("prism_list", items).width(Length::FILL).gap(4))
    };

    let footer = row(
        "prism_ftr",
        vec![
            label_styled("prism_hint_nav", "Arrow keys to move", TypeRamp::CAPTION, TextColor::Muted, TextOverflow::Clip),
            spacer("prism_fsp"),
            label_styled("prism_hint_run", "Enter to open  ·  Esc to close", TypeRamp::CAPTION, TextColor::Muted, TextOverflow::Clip),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center)
    .padding(Edges::symmetric(4, 2));

    column("prism_root", vec![header, list_body, divider("prism_fdiv"), footer])
        .fill()
        .padding(Edges::all(14))
        .gap(10)
        .radius(Radii::PANEL)
        .material(MaterialKind::Popover)
}

/// Handle Prism-level navigation keys (`Up`/`Down`/`Enter`/`Esc`) before forwarding to `kit`.
pub fn handle_prism_key(model: &mut ShellModel, ev: &UiEvent) -> (bool, Option<ShellCommand>) {
    let UiEvent::Key { usage, pressed, .. } = *ev else {
        return (false, None);
    };
    if !pressed {
        return (false, None);
    }
    let results = model.prism_results();
    match usage {
        KEY_ESC => (true, Some(ShellCommand::CloseOverlay)),
        KEY_UP => {
            if !results.is_empty() {
                if model.prism_selected == 0 {
                    model.prism_selected = results.len() - 1;
                } else {
                    model.prism_selected -= 1;
                }
            }
            (true, None)
        }
        KEY_DOWN => {
            if !results.is_empty() {
                model.prism_selected = (model.prism_selected + 1) % results.len();
            }
            (true, None)
        }
        KEY_ENTER => {
            let cmd = results.get(model.prism_selected.min(results.len().saturating_sub(1))).map(|r| r.command.clone());
            (true, cmd.or(Some(ShellCommand::CloseOverlay)))
        }
        _ => (false, None),
    }
}

/// Apply a `PrismMsg` produced by the `kit` runtime.
pub fn apply_prism_msg(model: &mut ShellModel, results: &[PrismResult], msg: PrismMsg) -> Option<ShellCommand> {
    match msg {
        PrismMsg::QueryChanged(q) => {
            model.prism_query = q;
            model.prism_selected = 0;
            None
        }
        PrismMsg::Submit(_) => results.get(model.prism_selected.min(results.len().saturating_sub(1))).map(|r| r.command.clone()),
        PrismMsg::Activate(idx) => results.get(idx).map(|r| r.command.clone()),
        PrismMsg::Close => Some(ShellCommand::CloseOverlay),
    }
}
