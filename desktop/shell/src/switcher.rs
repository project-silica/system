//! `Super+Tab` MRU Application Switcher rendered on a centered
//! `SurfaceRole::Overlay` via `silica_ui::kit`.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use silica_protocols::ui::events::UiEvent;
use silica_ui::icons::SvgIcon;
use silica_ui::keys::{KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_LEFT, KEY_RIGHT, KEY_TAB, KEY_UP};
use silica_ui::kit::{
    Align, ButtonVariant, Edges, Length, Node, TextColor, TextOverflow, button, button_with_icon, column, divider, empty_state,
    label_styled, row, spacer,
};
use silica_ui::tokens::{AccentColor, MaterialKind, Radii, ThemeKind, TypeRamp, accent_palette};

use crate::model::{ShellCommand, ShellModel};

/// Logical `(width, height)` of the Switcher overlay.
pub fn switcher_size(model: &ShellModel) -> (u32, u32) {
    let rows = model.windows.len().clamp(1, 6) as u32;
    (460, if model.windows.is_empty() { 296 } else { 112 + rows * 57 })
}

/// Build the declarative `Node<ShellCommand>` tree for the MRU window switcher.
pub fn build_switcher_view(model: &ShellModel) -> Node<ShellCommand> {
    let header = row(
        "sw_hdr",
        vec![
            label_styled("sw_title", "Switch Window", TypeRamp::TITLE_2, TextColor::Primary, TextOverflow::Clip),
            spacer("sw_sp"),
            label_styled("sw_count", format!("{} open", model.windows.len()), TypeRamp::FOOTNOTE, TextColor::Muted, TextOverflow::Clip),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center);

    let body = if model.windows.is_empty() {
        empty_state("sw_empty", SvgIcon::Prism, "No open windows", "Launch an app from the Dock or Command Prism.", None)
    } else {
        let sel = model.switcher_selected.min(model.windows.len() - 1);
        let mut rows = Vec::new();
        for (idx, w) in model.windows.iter().take(6).enumerate() {
            let is_sel = idx == sel;
            let app_ico = match w.app_id.as_str() {
                "files" => SvgIcon::Files,
                "settings" => SvgIcon::Settings,
                "terminal" => SvgIcon::Terminal,
                "browser" | "servo" => SvgIcon::Browser,
                "text" => SvgIcon::Text,
                _ => SvgIcon::Prism,
            };
            let status = if w.minimized {
                "Minimized"
            } else if w.focused {
                "Active"
            } else {
                "Open"
            };
            let cmd = if w.minimized { ShellCommand::RestoreWindow(w.surface_id) } else { ShellCommand::FocusWindow(w.surface_id) };
            let r = row(
                format!("sw_r_{}", w.surface_id).as_str(),
                vec![
                    column(
                        format!("sw_t_{}", w.surface_id).as_str(),
                        vec![
                            label_styled(
                                format!("sw_tt_{}", w.surface_id).as_str(),
                                if w.title.is_empty() { w.app_id.clone() } else { w.title.clone() },
                                TypeRamp::BODY_MEDIUM,
                                TextColor::Primary,
                                TextOverflow::Ellipsis,
                            ),
                            label_styled(
                                format!("sw_ta_{}", w.surface_id).as_str(),
                                format!("{} · {status}", w.app_id),
                                TypeRamp::CAPTION,
                                TextColor::Secondary,
                                TextOverflow::Ellipsis,
                            ),
                        ],
                    )
                    .gap(1)
                    .width(Length::FILL),
                    button_with_icon(
                        format!("sw_go_{}", w.surface_id).as_str(),
                        app_ico,
                        if is_sel { "Select" } else { "Focus" },
                        if is_sel { ButtonVariant::Primary } else { ButtonVariant::Soft },
                        Some(cmd),
                    )
                    .radius(16),
                ],
            )
            .width(Length::FILL)
            .align(Align::Center)
            .gap(10);

            let r = r.padding(Edges::symmetric(12, 8)).radius(12);
            rows.push(if is_sel {
                let kind = if model.prefs.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
                r.background(accent_palette(kind, AccentColor::from_u8(model.prefs.accent)).tint)
            } else {
                r
            });
        }
        column("sw_list", rows).width(Length::FILL).gap(6)
    };

    let footer = row(
        "sw_ftr",
        vec![
            label_styled("sw_hint", "Tab / Arrows to cycle  ·  Enter to switch", TypeRamp::CAPTION, TextColor::Muted, TextOverflow::Clip),
            spacer("sw_fsp"),
            button("sw_close", "Cancel", ButtonVariant::Plain, Some(ShellCommand::CloseOverlay)),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center);

    column("sw_root", vec![header, divider("sw_d1"), body, divider("sw_d2"), footer])
        .fill()
        .padding(Edges::all(14))
        .gap(8)
        .radius(Radii::PANEL)
        .material(MaterialKind::Popover)
}

/// Handle switcher keyboard navigation.
pub fn handle_switcher_key(model: &mut ShellModel, ev: &UiEvent) -> (bool, Option<ShellCommand>) {
    let UiEvent::Key { usage, pressed, .. } = *ev else {
        return (false, None);
    };
    if !pressed {
        return (false, None);
    }
    let count = model.windows.len();
    match usage {
        KEY_ESC => (true, Some(ShellCommand::CloseOverlay)),
        KEY_TAB | KEY_DOWN | KEY_RIGHT => {
            if count > 0 {
                model.switcher_selected = (model.switcher_selected + 1) % count;
            }
            (true, None)
        }
        KEY_UP | KEY_LEFT => {
            if count > 0 {
                model.switcher_selected = if model.switcher_selected == 0 { count - 1 } else { model.switcher_selected - 1 };
            }
            (true, None)
        }
        KEY_ENTER => {
            if let Some(w) = model.windows.get(model.switcher_selected.min(count.saturating_sub(1))) {
                let cmd = if w.minimized { ShellCommand::RestoreWindow(w.surface_id) } else { ShellCommand::FocusWindow(w.surface_id) };
                (true, Some(cmd))
            } else {
                (true, Some(ShellCommand::CloseOverlay))
            }
        }
        _ => (false, None),
    }
}
