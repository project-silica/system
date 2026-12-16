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
use silica_ui::tokens::{AccentColor, Color, Elevation, MaterialKind, Radii, ThemeKind, TypeRamp, accent_palette};

use crate::model::{PopoverKind, ShellCommand, ShellModel};

/// Preferred logical `(width, height)` for each popover kind.
pub fn popover_size(kind: &PopoverKind, model: &ShellModel) -> (u32, u32) {
    match kind {
        PopoverKind::Clock => (364, 340),
        PopoverKind::Network => (320, 188),
        PopoverKind::Sound => {
            let mut h = 148u32;
            if !model.audio.outputs.is_empty() {
                h += 24 + model.audio.outputs.len().min(4) as u32 * 40;
            }
            if !model.audio.inputs.is_empty() {
                h += 64 + model.audio.inputs.len().min(4) as u32 * 40;
            }
            (332, h.min(480))
        }
        PopoverKind::Shield => (376, 286),
        PopoverKind::ControlCenter => (348, 342),
        PopoverKind::AppMenu(app) => (216, if model.windows.iter().any(|w| w.app_id.eq_ignore_ascii_case(app)) { 145 } else { 76 }),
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
        PopoverKind::AppMenu(app_id) => return build_app_menu(app_id, model),
    };
    column("pop_root", vec![body]).fill().padding(Edges::all(18)).radius(Radii::CARD).material(MaterialKind::Popover)
}

fn build_clock_popover(model: &ShellModel) -> Node<ShellCommand> {
    let (hm, _, date_long) = model.formatted_clock();
    let header = column(
        "clk_hdr",
        vec![
            label_styled("clk_time", hm, TypeRamp::LARGE, TextColor::Primary, TextOverflow::Clip),
            label_styled("clk_date", date_long, TypeRamp::CALLOUT, TextColor::Primary, TextOverflow::Clip),
            label_styled("clk_tz", model.prefs.timezone.clone(), TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Ellipsis),
        ],
    )
    .gap(2);

    // Compact notification history list.
    let notif_header = row(
        "clk_nhdr",
        vec![
            label_styled("clk_ntitle", "Notifications", TypeRamp::CALLOUT, TextColor::Primary, TextOverflow::Clip),
            spacer("clk_nsp"),
            toggle("clk_dnd", "Do Not Disturb", model.prefs.dnd, Some(ShellCommand::SetDnd)).align(Align::End),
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
            let mut actions = vec![spacer(format!("n_gap_{}", n.id).as_str())];
            if let Some(label) = n.actions.first() {
                actions.push(
                    button(
                        format!("n_act_{}", n.id).as_str(),
                        label.clone(),
                        ButtonVariant::Primary,
                        Some(ShellCommand::RespondNotif(n.id, 0)),
                    )
                    .max_width(190)
                    .radius(16),
                );
            }
            actions.push(button(format!("n_dis_{}", n.id).as_str(), "Clear", ButtonVariant::Plain, Some(ShellCommand::DismissNotif(n.id))));
            items.push(
                card(
                    format!("n_card_{}", n.id).as_str(),
                    None,
                    vec![
                        label_styled(
                            format!("n_t_{}", n.id).as_str(),
                            n.title.clone(),
                            TypeRamp::BODY_MEDIUM,
                            TextColor::Primary,
                            TextOverflow::Ellipsis,
                        )
                        .fill_width(),
                        label_styled(
                            format!("n_b_{}", n.id).as_str(),
                            n.body.clone(),
                            TypeRamp::FOOTNOTE,
                            TextColor::Secondary,
                            TextOverflow::Wrap,
                        )
                        .fill_width(),
                        row(format!("n_row_{}", n.id).as_str(), actions).fill_width().gap(6),
                    ],
                )
                .padding(Edges::symmetric(14, 12))
                .gap(6),
            );
        }
        scroll("clk_nscroll", column("clk_nlist", items).gap(6))
    };

    column("clk_body", vec![header, divider("clk_d1"), notif_header, notif_body]).gap(10).fill()
}

fn build_network_popover(model: &ShellModel) -> Node<ShellCommand> {
    let status = if model.net.is_up() { "Connected" } else { "Offline" };
    let address = if model.net.is_up() { format!("{}/{}", model.net.ipv4_str(), model.net.prefix) } else { String::from("No address") };
    let detail = |id: &str, label: &str, value: String| {
        row(
            id,
            vec![
                label_styled(format!("{id}_key").as_str(), label, TypeRamp::BODY, TextColor::Secondary, TextOverflow::Clip),
                spacer(format!("{id}_gap").as_str()),
                label_styled(format!("{id}_val").as_str(), value, TypeRamp::BODY_MEDIUM, TextColor::Primary, TextOverflow::Ellipsis),
            ],
        )
        .fill_width()
        .align(Align::Center)
    };
    column(
        "net_body",
        vec![
            row(
                "net_hdr",
                vec![
                    label_styled("net_title", "Network", TypeRamp::TITLE_2, TextColor::Primary, TextOverflow::Clip),
                    spacer("net_sp"),
                    label_styled(
                        "net_st",
                        status,
                        TypeRamp::BODY_MEDIUM,
                        if model.net.is_up() { TextColor::Ok } else { TextColor::Muted },
                        TextOverflow::Clip,
                    ),
                ],
            )
            .fill_width()
            .align(Align::Center),
            card("net_info", None, vec![detail("net_ip", "IPv4 address", address), detail("net_gw", "Gateway", model.net.router_str())])
                .gap(8)
                .padding(Edges::symmetric(14, 12)),
            button_with_icon(
                "net_settings",
                SvgIcon::Settings,
                "Network Settings",
                ButtonVariant::Soft,
                Some(ShellCommand::LaunchApp(String::from("settings:network"))),
            )
            .fill_width()
            .radius(16),
        ],
    )
    .gap(12)
    .fill()
}

fn build_sound_popover(model: &ShellModel) -> Node<ShellCommand> {
    let vol_pct = model.audio.volume_pct.min(100);
    let vol_text = if model.audio.muted { String::from("Muted") } else { format!("{vol_pct}%") };

    let mut children = vec![
        row(
            "snd_hdr",
            vec![
                label_styled("snd_title", "Sound", TypeRamp::TITLE_2, TextColor::Primary, TextOverflow::Clip),
                spacer("snd_sp"),
                label_styled("snd_val", vol_text, TypeRamp::CALLOUT, TextColor::Secondary, TextOverflow::Clip),
            ],
        )
        .width(Length::FILL)
        .align(Align::Center),
        slider("snd_slider", "Master Volume", 0, 100, vol_pct, Some(|v| ShellCommand::SetVolume(v, false))).radius(4),
        row(
            "snd_btns",
            vec![
                button_with_icon(
                    "snd_mute",
                    if model.audio.muted { SvgIcon::Volume } else { SvgIcon::VolumeMuted },
                    if model.audio.muted { "Unmute" } else { "Mute" },
                    ButtonVariant::Soft,
                    Some(ShellCommand::SetVolume(vol_pct, !model.audio.muted)),
                )
                .radius(16),
                spacer("snd_bsp"),
                button(
                    "snd_settings",
                    "Sound Settings",
                    ButtonVariant::Soft,
                    Some(ShellCommand::LaunchApp(String::from("settings:audio"))),
                )
                .radius(16),
            ],
        )
        .width(Length::FILL)
        .gap(8)
        .align(Align::Center),
    ];

    if !model.audio.outputs.is_empty() {
        children.push(label_styled("snd_out_lbl", "Output device", TypeRamp::BODY_MEDIUM, TextColor::Secondary, TextOverflow::Clip));
        for out in model.audio.outputs.iter().take(4) {
            children.push(
                button_with_icon(
                    format!("snd_out_{}", out.id).as_str(),
                    if out.active { SvgIcon::Check } else { SvgIcon::Volume },
                    out.name.clone(),
                    if out.active { ButtonVariant::Primary } else { ButtonVariant::Soft },
                    Some(ShellCommand::SelectAudioOutput(out.id)),
                )
                .width(Length::FILL)
                .radius(16),
            );
        }
    }

    if !model.audio.inputs.is_empty() {
        children.push(
            row(
                "snd_in_hdr",
                vec![
                    label_styled(
                        "snd_in_lbl",
                        "Input device (Microphone)",
                        TypeRamp::BODY_MEDIUM,
                        TextColor::Secondary,
                        TextOverflow::Clip,
                    ),
                    spacer("snd_in_sp"),
                    button(
                        "snd_in_mute",
                        if model.audio.input_muted { "Unmute Mic" } else { "Mute Mic" },
                        if model.audio.input_muted { ButtonVariant::Caution } else { ButtonVariant::Soft },
                        Some(ShellCommand::SetInputMute(!model.audio.input_muted)),
                    )
                    .radius(14),
                ],
            )
            .width(Length::FILL)
            .align(Align::Center),
        );
        for inp in model.audio.inputs.iter().take(4) {
            children.push(
                button_with_icon(
                    format!("snd_in_{}", inp.id).as_str(),
                    if inp.active { SvgIcon::Check } else { SvgIcon::Volume },
                    inp.name.clone(),
                    if inp.active { ButtonVariant::Primary } else { ButtonVariant::Soft },
                    Some(ShellCommand::SelectAudioInput(inp.id)),
                )
                .width(Length::FILL)
                .radius(16),
            );
        }
    }

    column("snd_body", children).gap(8).fill()
}

fn build_shield_popover(model: &ShellModel) -> Node<ShellCommand> {
    let header = row(
        "sh_hdr",
        vec![
            label_styled("sh_title", "Active Capabilities", TypeRamp::TITLE_2, TextColor::Primary, TextOverflow::Clip),
            spacer("sh_sp"),
            label_styled("sh_cnt", format!("{}", model.grants.len()), TypeRamp::BODY_MEDIUM, TextColor::Accent, TextOverflow::Clip),
        ],
    )
    .width(Length::FILL)
    .align(Align::Center);

    let list_node = if model.grants.is_empty() {
        empty_state("sh_empty", SvgIcon::Shield, "No active grants", "Running apps' permissions appear here.", None)
    } else {
        let mut rows = Vec::new();
        for g in &model.grants {
            rows.push(
                card(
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
                                            TypeRamp::BODY_MEDIUM,
                                            TextColor::Primary,
                                            TextOverflow::Ellipsis,
                                        ),
                                        label_styled(
                                            format!("sh_sc_{}", g.grant_id).as_str(),
                                            g.scope_label.clone(),
                                            TypeRamp::FOOTNOTE,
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
                                    ButtonVariant::Caution,
                                    Some(ShellCommand::RevokeGrant(g.grant_id)),
                                )
                                .radius(16),
                            ],
                        )
                        .width(Length::FILL)
                        .gap(8)
                        .align(Align::Center),
                    ],
                )
                .padding(Edges::symmetric(14, 12)),
            );
        }
        scroll("sh_scroll", column("sh_list", rows).gap(6))
    };

    column("sh_body", vec![header, list_node]).gap(14).fill()
}

fn build_control_center(model: &ShellModel) -> Node<ShellCommand> {
    let kind = if model.prefs.dark_theme { ThemeKind::DarkPrism } else { ThemeKind::DaylightQuartz };
    let active = AccentColor::from_u8(model.prefs.accent);
    let swatches = AccentColor::ALL
        .into_iter()
        .map(|accent| {
            let id = accent as u8;
            let variant = if accent == active { ButtonVariant::SelectedSwatch } else { ButtonVariant::Swatch };
            button(format!("cc_acc_{id}").as_str(), accent.label(), variant, Some(ShellCommand::SetAccent(id)))
                .size(26, 26)
                .radius(13)
                .background(accent_palette(kind, accent).primary)
        })
        .collect();
    let action = |id: &str, icon, label: &str, power| {
        button_with_icon(
            id,
            icon,
            label,
            if power == PowerAction::ShutDown { ButtonVariant::Caution } else { ButtonVariant::Soft },
            Some(ShellCommand::Power(power)),
        )
        .fill_width()
        .height(Length::Fixed(36))
        .radius(18)
    };
    let group = if model.prefs.dark_theme { Color::rgba(132, 158, 209, 21) } else { Color::rgba(255, 255, 255, 177) };
    column(
        "cc_body",
        vec![
            label_styled("cc_title", "Control Center", TypeRamp::TITLE_2, TextColor::Primary, TextOverflow::Clip),
            column(
                "cc_toggles",
                vec![
                    toggle("cc_dark", "Dark Mode", model.prefs.dark_theme, Some(ShellCommand::SetTheme)).fill_width().align(Align::End),
                    divider("cc_d1"),
                    toggle("cc_dnd", "Do Not Disturb", model.prefs.dnd, Some(ShellCommand::SetDnd)).fill_width().align(Align::End),
                ],
            )
            .fill_width()
            .background(group)
            .radius(16)
            .padding(Edges::symmetric(16, 12))
            .gap(9),
            column(
                "cc_palette",
                vec![
                    row(
                        "cc_label",
                        vec![
                            label_styled("cc_acc_lbl", "Accent color", TypeRamp::BODY_MEDIUM, TextColor::Primary, TextOverflow::Clip),
                            spacer("cc_gap"),
                            label_styled("cc_active", active.label(), TypeRamp::FOOTNOTE, TextColor::Secondary, TextOverflow::Clip),
                        ],
                    )
                    .fill_width()
                    .align(Align::Center),
                    row("cc_acc", swatches).fill_width().justify(Justify::SpaceBetween),
                ],
            )
            .fill_width()
            .gap(10)
            .padding(Edges::symmetric(14, 6)),
            row(
                "cc_pwr1",
                vec![
                    action("cc_lock", SvgIcon::Lock, "Lock", PowerAction::Lock),
                    action("cc_logout", SvgIcon::Forward, "Log Out", PowerAction::LogOut),
                ],
            )
            .fill_width()
            .gap(10),
            row(
                "cc_pwr2",
                vec![
                    action("cc_restart", SvgIcon::Reload, "Restart", PowerAction::Restart),
                    action("cc_shutdown", SvgIcon::Power, "Shut Down", PowerAction::ShutDown),
                ],
            )
            .fill_width()
            .gap(10),
        ],
    )
    .fill()
    .gap(12)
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
        items[1].separator_after = true;
        items.push(MenuItem::new("am_quit".into(), "Quit", ShellCommand::CloseWindow(w.surface_id)).icon(SvgIcon::Close));
        items.push(
            MenuItem::new("am_fquit".into(), "Force Quit", ShellCommand::ForceQuitApp(String::from(app_id)))
                .icon(SvgIcon::Power)
                .destructive(true),
        );
    }
    menu("am_menu", items).fill().padding(Edges::all(8)).elevation(Elevation::Level0)
}
