//! Declarative `silica_ui::kit` views for every Dock popover (`SurfaceRole::Popup`):
//! Clock + Calendar + Notification History, Network, Sound, Capability Shield,
//! Control Center, and secondary-click App Context Menu.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use silica_protocols::session::manager::PowerAction;
use silica_ui::icons::SvgIcon;
use silica_ui::kit::{
    Align, ButtonVariant, Edges, Justify, Length, MenuItem, Node, TextColor, TextOverflow, button, button_with_icon, card, column, divider,
    empty_state, label_styled, menu, row, scroll, slider, spacer, toggle,
};
use silica_ui::tokens::{AccentColor, MaterialKind, Radii, TypeRamp};

use crate::model::{PopoverKind, ShellCommand, ShellModel};

/// Preferred logical `(width, height)` for each popover kind.
pub fn popover_size(kind: &PopoverKind, model: &ShellModel) -> (u32, u32) {
    match kind {
        PopoverKind::Clock => (340, 380),
        PopoverKind::Network => (280, 172),
        PopoverKind::Sound => (300, (180 + model.audio.outputs.len().min(4) * 34) as u32),
        PopoverKind::Shield => (350, 320),
        PopoverKind::ControlCenter => (320, 310),
        PopoverKind::AppMenu(_) => (210, 180),
    }
}

/// Build the declarative `Node<ShellCommand>` tree for `kind`.
pub fn build_popover_view(kind: &PopoverKind, model: &ShellModel) -> Node<ShellCommand> {
    let body = match kind {
        PopoverKind::Clock => build_clock_popover(model),
        PopoverKind::Network => build_network_popover(model),
        PopoverKind::Sound => build_sound_popover(model),
        PopoverKind::Shield => build_shield_popover(model),
        PopoverKind::ControlCenter => build_control_center(model),
        PopoverKind::AppMenu(app_id) => build_app_menu(app_id, model),
    };
    column("pop_root", vec![body]).fill().padding(Edges::all(12)).radius(Radii::CARD).material(MaterialKind::Popover)
}

fn build_clock_popover(model: &ShellModel) -> Node<ShellCommand> {
    let (hm, _, date_long) = model.formatted_clock();
    let header = column(
        "clk_hdr",
        vec![
            label_styled("clk_time", hm, TypeRamp::TITLE_2, TextColor::Primary, TextOverflow::Clip),
            label_styled("clk_date", date_long, TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Clip),
            label_styled("clk_tz", format!("Timezone: {}", model.prefs.timezone), TypeRamp::CAPTION, TextColor::Muted, TextOverflow::Clip),
        ],
    )
    .gap(2);

    // Compact notification history list.
    let notif_header = row(
        "clk_nhdr",
        vec![
            label_styled("clk_ntitle", "Notifications", TypeRamp::CALLOUT, TextColor::Primary, TextOverflow::Clip),
            spacer("clk_nsp"),
            toggle("clk_dnd", "DND", model.prefs.dnd, Some(ShellCommand::SetDnd)),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center)
    .gap(8);

    let notif_body = if model.notifications.is_empty() {
        empty_state("clk_nempty", SvgIcon::Bell, "No notifications", "New app alerts appear here.", None)
    } else {
        let mut items = Vec::new();
        for n in model.notifications.iter().rev() {
            let mut row_children = vec![
                column(
                    format!("n_txt_{}", n.id).as_str(),
                    vec![
                        label_styled(
                            format!("n_t_{}", n.id).as_str(),
                            n.title.clone(),
                            TypeRamp::BODY,
                            TextColor::Primary,
                            TextOverflow::Ellipsis,
                        ),
                        label_styled(
                            format!("n_b_{}", n.id).as_str(),
                            n.body.clone(),
                            TypeRamp::CAPTION,
                            TextColor::Secondary,
                            TextOverflow::Wrap,
                        ),
                    ],
                )
                .gap(2)
                .width(Length::FILL),
                button(format!("n_dis_{}", n.id).as_str(), "Clear", ButtonVariant::Secondary, Some(ShellCommand::DismissNotif(n.id))),
            ];
            if !n.actions.is_empty() {
                row_children.insert(
                    1,
                    button(
                        format!("n_act_{}", n.id).as_str(),
                        n.actions[0].clone(),
                        ButtonVariant::Primary,
                        Some(ShellCommand::RespondNotif(n.id, 0)),
                    ),
                );
            }
            items.push(card(
                format!("n_card_{}", n.id).as_str(),
                None,
                vec![row(format!("n_row_{}", n.id).as_str(), row_children).width(Length::FILL).gap(6).align(Align::Center)],
            ));
        }
        scroll("clk_nscroll", column("clk_nlist", items).gap(6))
    };

    column("clk_body", vec![header, divider("clk_d1"), notif_header, notif_body]).gap(10).fill()
}

fn build_network_popover(model: &ShellModel) -> Node<ShellCommand> {
    let status = if model.net.is_up() { "Connected" } else { "Offline" };
    let ip_line = if model.net.is_up() {
        format!("IPv4: {}/{}", model.net.ipv4_str(), model.net.prefix)
    } else {
        String::from("No active network address")
    };
    let gw_line = format!("Gateway: {}", model.net.router_str());

    column(
        "net_body",
        vec![
            row(
                "net_hdr",
                vec![
                    label_styled("net_title", "Network", TypeRamp::TITLE_3, TextColor::Primary, TextOverflow::Clip),
                    spacer("net_sp"),
                    label_styled(
                        "net_st",
                        status,
                        TypeRamp::FOOTNOTE,
                        if model.net.is_up() { TextColor::Accent } else { TextColor::Muted },
                        TextOverflow::Clip,
                    ),
                ],
            )
            .width(Length::FILL)
            .align(Align::Center),
            divider("net_d1"),
            label_styled("net_ip", ip_line, TypeRamp::BODY, TextColor::Primary, TextOverflow::Clip),
            label_styled("net_gw", gw_line, TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Clip),
            spacer("net_sp2"),
            button(
                "net_settings",
                "Network Settings...",
                ButtonVariant::Secondary,
                Some(ShellCommand::LaunchApp(String::from("settings:network"))),
            )
            .width(Length::FILL),
        ],
    )
    .gap(8)
    .fill()
}

fn build_sound_popover(model: &ShellModel) -> Node<ShellCommand> {
    let vol_pct = model.audio.volume_pct.min(100);
    let vol_text = if model.audio.muted { String::from("Muted") } else { format!("{vol_pct}%") };

    let mut children = vec![
        row(
            "snd_hdr",
            vec![
                label_styled("snd_title", "Sound", TypeRamp::TITLE_3, TextColor::Primary, TextOverflow::Clip),
                spacer("snd_sp"),
                label_styled("snd_val", vol_text, TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Clip),
            ],
        )
        .width(Length::FILL)
        .align(Align::Center),
        slider("snd_slider", "Master Volume", 0, 100, vol_pct, Some(|v| ShellCommand::SetVolume(v, false))),
        row(
            "snd_btns",
            vec![
                button(
                    "snd_mute",
                    if model.audio.muted { "Unmute" } else { "Mute" },
                    ButtonVariant::Secondary,
                    Some(ShellCommand::SetVolume(vol_pct, !model.audio.muted)),
                ),
                spacer("snd_bsp"),
                button(
                    "snd_settings",
                    "Sound Settings...",
                    ButtonVariant::Secondary,
                    Some(ShellCommand::LaunchApp(String::from("settings:audio"))),
                ),
            ],
        )
        .width(Length::FILL)
        .gap(8)
        .align(Align::Center),
    ];

    if !model.audio.outputs.is_empty() {
        children.push(divider("snd_d1"));
        children.push(label_styled("snd_out_lbl", "Output Device", TypeRamp::CAPTION, TextColor::Muted, TextOverflow::Clip));
        for out in model.audio.outputs.iter().take(4) {
            children.push(
                button(
                    format!("snd_out_{}", out.id).as_str(),
                    out.name.clone(),
                    if out.active { ButtonVariant::Primary } else { ButtonVariant::Secondary },
                    Some(ShellCommand::SelectAudioOutput(out.id)),
                )
                .width(Length::FILL),
            );
        }
    }

    column("snd_body", children).gap(8).fill()
}

fn build_shield_popover(model: &ShellModel) -> Node<ShellCommand> {
    let header = row(
        "sh_hdr",
        vec![
            label_styled("sh_title", "Active Capabilities", TypeRamp::TITLE_3, TextColor::Primary, TextOverflow::Clip),
            spacer("sh_sp"),
            label_styled("sh_cnt", format!("{} active", model.grants.len()), TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Clip),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center);

    let list_node = if model.grants.is_empty() {
        empty_state("sh_empty", SvgIcon::Shield, "No active grants", "Running apps' permissions appear here.", None)
    } else {
        let mut rows = Vec::new();
        for g in &model.grants {
            rows.push(card(
                format!("sh_card_{}", g.grant_id).as_str(),
                None,
                vec![
                    row(
                        format!("sh_row_{}", g.grant_id).as_str(),
                        vec![
                            column(
                                format!("sh_txt_{}", g.grant_id).as_str(),
                                vec![
                                    label_styled(
                                        format!("sh_app_{}", g.grant_id).as_str(),
                                        g.app_name.clone(),
                                        TypeRamp::BODY,
                                        TextColor::Primary,
                                        TextOverflow::Ellipsis,
                                    ),
                                    label_styled(
                                        format!("sh_sc_{}", g.grant_id).as_str(),
                                        g.scope_label.clone(),
                                        TypeRamp::CAPTION,
                                        TextColor::Secondary,
                                        TextOverflow::Ellipsis,
                                    ),
                                ],
                            )
                            .gap(2)
                            .width(Length::FILL),
                            button(
                                format!("sh_rev_{}", g.grant_id).as_str(),
                                "Revoke",
                                ButtonVariant::Destructive,
                                Some(ShellCommand::RevokeGrant(g.grant_id)),
                            ),
                        ],
                    )
                    .width(Length::FILL)
                    .gap(8)
                    .align(Align::Center),
                ],
            ));
        }
        scroll("sh_scroll", column("sh_list", rows).gap(6))
    };

    column("sh_body", vec![header, divider("sh_d1"), list_node]).gap(8).fill()
}

fn build_control_center(model: &ShellModel) -> Node<ShellCommand> {
    let mut accent_row1 = Vec::new();
    let mut accent_row2 = Vec::new();
    for i in 0u8..8 {
        let lbl = match AccentColor::from_u8(i) {
            AccentColor::SilicaTeal => "Teal",
            other => other.label(),
        };
        let btn = button(
            format!("cc_acc_{i}").as_str(),
            lbl,
            if model.prefs.accent == i { ButtonVariant::Primary } else { ButtonVariant::Secondary },
            Some(ShellCommand::SetAccent(i)),
        )
        .width(Length::FILL);
        if i < 4 {
            accent_row1.push(btn);
        } else {
            accent_row2.push(btn);
        }
    }

    column(
        "cc_body",
        vec![
            label_styled("cc_title", "Control Center", TypeRamp::TITLE_3, TextColor::Primary, TextOverflow::Clip),
            divider("cc_d1"),
            row(
                "cc_toggles",
                vec![
                    toggle("cc_dark", "Dark Mode", model.prefs.dark_theme, Some(ShellCommand::SetTheme)),
                    spacer("cc_tsp"),
                    toggle("cc_dnd", "Do Not Disturb", model.prefs.dnd, Some(ShellCommand::SetDnd)),
                ],
            )
            .width(Length::FILL)
            .align(Align::Center),
            label_styled("cc_acc_lbl", "Accent Color", TypeRamp::CAPTION, TextColor::Muted, TextOverflow::Clip),
            row("cc_acc_r1", accent_row1).width(Length::FILL).gap(6),
            row("cc_acc_r2", accent_row2).width(Length::FILL).gap(6),
            divider("cc_d2"),
            label_styled("cc_pwr_lbl", "Session & Power", TypeRamp::CAPTION, TextColor::Muted, TextOverflow::Clip),
            row(
                "cc_pwr1",
                vec![
                    button_with_icon(
                        "cc_lock",
                        SvgIcon::Lock,
                        "Lock",
                        ButtonVariant::Secondary,
                        Some(ShellCommand::Power(PowerAction::Lock)),
                    )
                    .width(Length::FILL),
                    button("cc_logout", "Log Out", ButtonVariant::Secondary, Some(ShellCommand::Power(PowerAction::LogOut)))
                        .width(Length::FILL),
                ],
            )
            .width(Length::FILL)
            .gap(8)
            .justify(Justify::Start),
            row(
                "cc_pwr2",
                vec![
                    button("cc_restart", "Restart", ButtonVariant::Secondary, Some(ShellCommand::Power(PowerAction::Restart)))
                        .width(Length::FILL),
                    button_with_icon(
                        "cc_shutdown",
                        SvgIcon::Power,
                        "Shut Down",
                        ButtonVariant::Destructive,
                        Some(ShellCommand::Power(PowerAction::ShutDown)),
                    )
                    .width(Length::FILL),
                ],
            )
            .width(Length::FILL)
            .gap(8)
            .justify(Justify::Start),
        ],
    )
    .gap(8)
    .fill()
}

fn build_app_menu(app_id: &str, model: &ShellModel) -> Node<ShellCommand> {
    let pinned = model.is_pinned(app_id);
    let running_win = model.windows.iter().find(|w| w.app_id.eq_ignore_ascii_case(app_id));
    let mut items = vec![
        MenuItem::new(
            "am_open".into(),
            if running_win.is_some() { "Show Window" } else { "Open" },
            match running_win {
                Some(w) => ShellCommand::FocusWindow(w.surface_id),
                None => ShellCommand::LaunchApp(String::from(app_id)),
            },
        )
        .icon(SvgIcon::Prism),
        MenuItem::new(
            "am_pin".into(),
            if pinned { "Remove from Dock" } else { "Keep in Dock" },
            ShellCommand::TogglePinApp(String::from(app_id)),
        )
        .icon(SvgIcon::Check),
    ];
    if let Some(w) = running_win {
        items.push(MenuItem::new("am_quit".into(), "Quit", ShellCommand::CloseWindow(w.surface_id)).icon(SvgIcon::Close));
        items.push(
            MenuItem::new("am_fquit".into(), "Force Quit", ShellCommand::ForceQuitApp(String::from(app_id)))
                .icon(SvgIcon::Power)
                .destructive(true),
        );
    }
    menu("am_menu", items)
}
