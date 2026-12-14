//! Top-right Silica Glass notification banner built on `silica_ui::kit`.
//!
//! Displays the newest unread notification when Do Not Disturb is off.
//! Action buttons send `silica.ui.Notifications::respond` back to the posting app.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use silica_ui::icons::SvgIcon;
use silica_ui::kit::{
    Align, ButtonVariant, Edges, Length, Node, TextColor, TextOverflow, button, column, icon_button, label_styled, row, spacer,
};
use silica_ui::tokens::{MaterialKind, Radii, TypeRamp};

use crate::model::{ShellCommand, ShellNotif};

/// Logical `(width, height)` of the notification toast banner.
pub const BANNER_SIZE: (u32, u32) = (360, 144);

/// Build the declarative `Node<ShellCommand>` tree for one toast banner.
pub fn build_banner_view(notif: &ShellNotif) -> Node<ShellCommand> {
    let header = row(
        "bn_hdr",
        vec![
            label_styled("bn_app", notif.app_id.clone(), TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Ellipsis).fill_width(),
            icon_button("bn_close", SvgIcon::Close, "Dismiss", Some(ShellCommand::DismissNotif(notif.id))),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center)
    .gap(6);

    let body = column(
        "bn_txt",
        vec![
            label_styled("bn_title", notif.title.clone(), TypeRamp::TITLE_3, TextColor::Primary, TextOverflow::Ellipsis),
            label_styled("bn_body", notif.body.clone(), TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Ellipsis),
        ],
    )
    .gap(2)
    .width(Length::FILL);

    let mut children = vec![header, body];
    if !notif.actions.is_empty() {
        let mut acts = Vec::new();
        for (idx, label) in notif.actions.iter().take(2).enumerate() {
            acts.push(
                button(
                    format!("bn_act_{idx}").as_str(),
                    label.clone(),
                    if idx == 0 { ButtonVariant::Primary } else { ButtonVariant::Soft },
                    Some(ShellCommand::RespondNotif(notif.id, idx as u32)),
                )
                .max_width(152)
                .radius(16),
            );
        }
        acts.insert(0, spacer("bn_sp"));
        children.push(row("bn_acts", acts).fill_width().gap(6));
    }

    column("bn_root", children).fill().padding(Edges::symmetric(16, 12)).gap(6).radius(Radii::CARD).material(MaterialKind::Popover)
}
