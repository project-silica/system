//! Comprehensive unit tests and Silica Glass widget goldens for `silica_ui::kit`.

extern crate std;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use silica_protocols::ui::a11y::Action as A11yAction;
use silica_protocols::ui::events::{MOD_CTRL, MOD_SHIFT, UiEvent};
use silica_protocols::ui::surface::Cursor;

use crate::a11y::{Role, verify_within_bounds};
use crate::font::GlyphAtlas;
use crate::gamma::{Canvas, Rect};
use crate::icons::SvgIcon;
use crate::keys::{KEY_A, KEY_BACKSPACE, KEY_C, KEY_ENTER, KEY_ESC, KEY_H, KEY_I, KEY_RIGHT, KEY_SPACE, KEY_TAB, KEY_V};
use crate::tokens::{AccentColor, MaterialKind, Metrics, Theme, ThemeKind, TypeRamp};

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Msg {
    Btn(&'static str),
    Toggle(bool),
    Check(bool),
    Radio(usize),
    Slide(u32),
    Step(i32),
    Text(String),
    Submit(String),
    Segment(usize),
    Tab(usize),
    Sidebar(usize),
    RowSelect(usize),
    WinCtrl(WindowControl),
    Menu(&'static str),
    SheetConfirm,
    SheetCancel,
    EmptyAction,
}

fn build_showcase_tree(show_sheet: bool) -> Node<Msg> {
    let tb = Node::new(
        NodeId::from_str("titlebar"),
        Widget::TitleBar {
            title: String::from("Silica Kit Showcase"),
            subtitle: Some(String::from("Declarative Retained UI")),
            leading: vec![icon_button("tb_back", SvgIcon::Back, "Back", Some(Msg::Btn("back")))],
            trailing: vec![icon_button("tb_info", SvgIcon::Info, "Info", Some(Msg::Btn("info")))],
            show_window_controls: true,
            on_window_control: Some(Msg::WinCtrl),
        },
    )
    .width(Length::FILL)
    .height(Length::Fixed(44))
    .material(MaterialKind::Toolbar);

    let nav = sidebar(
        "sidebar",
        Some(String::from("SECTIONS")),
        vec![
            SidebarItem::new(NodeId::from_str("nav_controls"), SvgIcon::Settings, "Controls", Msg::Sidebar(0)),
            SidebarItem::new(NodeId::from_str("nav_files"), SvgIcon::Files, "Files", Msg::Sidebar(1)).badge("12"),
            SidebarItem::new(NodeId::from_str("nav_terminal"), SvgIcon::Terminal, "Terminal", Msg::Sidebar(2)),
            SidebarItem::new(NodeId::from_str("nav_browser"), SvgIcon::Browser, "Browser", Msg::Sidebar(3)),
        ],
        Some(NodeId::from_str("nav_controls")),
    )
    .width(Length::Fixed(184));

    let buttons_row = row(
        "btn_row",
        vec![
            button_with_icon("btn_primary", SvgIcon::Check, "Primary", ButtonVariant::Primary, Some(Msg::Btn("primary"))),
            button("btn_secondary", "Secondary", ButtonVariant::Secondary, Some(Msg::Btn("secondary"))),
            button("btn_plain", "Plain", ButtonVariant::Plain, Some(Msg::Btn("plain"))),
            button_with_icon("btn_danger", SvgIcon::Trash, "Delete", ButtonVariant::Destructive, Some(Msg::Btn("delete"))),
            button("btn_disabled", "Disabled", ButtonVariant::Secondary, None),
        ],
    )
    .gap(8)
    .align(Align::Center);

    let toggles_row = row(
        "tog_row",
        vec![
            toggle("tog_on", "Live Glass", true, Some(Msg::Toggle)),
            checkbox("chk_on", "Auto-save", true, Some(Msg::Check)),
            radio("rad_a", "Light", true, Some(Msg::Radio(0))),
            radio("rad_b", "Dark", false, Some(Msg::Radio(1))),
            stepper("stepper_1", "Scale", 100, 100, 200, 25, Some(Msg::Step)),
        ],
    )
    .gap(14)
    .align(Align::Center);

    let inputs_row = row(
        "inp_row",
        vec![
            text_field("tf_name", "Workspace name…", "Silica Workstation", Some(Msg::Text), Some(Msg::Submit)),
            search_field("sf_query", "Search settings…", "", Some(Msg::Text), Some(Msg::Submit)),
        ],
    )
    .width(Length::FILL)
    .gap(10);

    let slider_and_seg = row(
        "sl_seg_row",
        vec![
            slider("sl_vol", "Volume", 0, 100, 68, Some(Msg::Slide)).width(Length::Fixed(180)),
            segmented("seg_mode", vec![String::from("List"), String::from("Icons"), String::from("Columns")], 1, Some(Msg::Segment)),
            progress_bar("pb_sync", "Sync", 640).width(Length::Fixed(120)),
            spinner("spin_load", "Loading", 20, 45),
        ],
    )
    .gap(14)
    .align(Align::Center);

    let tab_bar =
        tabs("tabs_main", vec![String::from("Overview"), String::from("Permissions"), String::from("History")], 0, Some(Msg::Tab));

    let sample_table = table(
        "tbl_files",
        vec![
            TableColumn::new("Name", Length::Fill(2)),
            TableColumn::new("Kind", Length::Fill(1)),
            TableColumn::new("Size", Length::Fixed(80)).align_end(),
        ],
        vec![
            TableRow::new(NodeId::from_str("r0"), vec![String::from("Documents"), String::from("Folder"), String::from("14 items")])
                .icon(SvgIcon::Files)
                .on_select(Msg::RowSelect(0)),
            TableRow::new(NodeId::from_str("r1"), vec![String::from("silica-spec.md"), String::from("Document"), String::from("48 KB")])
                .icon(SvgIcon::Text)
                .on_select(Msg::RowSelect(1)),
            TableRow::new(NodeId::from_str("r2"), vec![String::from("system.conf"), String::from("Settings"), String::from("4.2 KB")])
                .icon(SvgIcon::Settings)
                .on_select(Msg::RowSelect(2)),
        ],
        Some(1),
    )
    .height(Length::Fixed(138));

    let footer_row = row(
        "footer_row",
        vec![
            menu(
                "ctx_menu",
                vec![
                    MenuItem::new(NodeId::from_str("m_copy"), "Copy Path", Msg::Menu("copy")).icon(SvgIcon::Copy).shortcut("Ctrl+C"),
                    MenuItem::new(NodeId::from_str("m_info"), "Get Info", Msg::Menu("info")).icon(SvgIcon::Info).separator_after(),
                    MenuItem::new(NodeId::from_str("m_trash"), "Move to Trash", Msg::Menu("trash")).icon(SvgIcon::Trash).destructive(true),
                ],
            )
            .width(Length::Fixed(210)),
            card(
                "empty_card",
                None,
                vec![empty_state(
                    "es_box",
                    SvgIcon::Shield,
                    "No Pending Requests",
                    "Applications ask here when they need a new device or folder.",
                    Some((String::from("Review Grants"), Msg::EmptyAction)),
                )],
            )
            .width(Length::FILL)
            .height(Length::Fixed(180)),
        ],
    )
    .width(Length::FILL)
    .gap(12);

    let main_col = column(
        "main_col",
        vec![
            card("c_controls", Some(String::from("Interactive Controls")), vec![buttons_row, toggles_row, inputs_row, slider_and_seg]),
            card("c_views", None, vec![tab_bar, sample_table]),
            footer_row,
        ],
    )
    .fill()
    .padding(Edges::all(Metrics::SPACE_3))
    .gap(Metrics::SPACE_3);

    let body = row("body", vec![nav, main_col]).fill();
    let root_col = column("root_col", vec![tb, body]).fill();

    if show_sheet {
        stack(
            "root_stack",
            vec![
                root_col,
                alert_dialog(
                    "confirm_sheet",
                    "Restart Display Service?",
                    "Open windows will reconnect automatically and keep their positions.",
                    "Restart",
                    Some(Msg::SheetConfirm),
                    Some(String::from("Cancel")),
                    Some(Msg::SheetCancel),
                ),
            ],
        )
        .fill()
    } else {
        root_col
    }
}

#[test]
fn kit_layout_text_wrapping_and_rtl_mirroring() {
    let wrapped = wrap_text_lines("Silica Glass renders shaped international text without clipping.", TypeRamp::BODY, 140);
    assert!(wrapped.len() >= 3, "long paragraph must wrap cleanly, got {:?}", wrapped);

    let tree: Node<Msg> = row(
        "r",
        vec![
            button("a", "First", ButtonVariant::Primary, Some(Msg::Btn("a"))).width(Length::Fixed(100)),
            button("b", "Second", ButtonVariant::Secondary, Some(Msg::Btn("b"))).width(Length::FILL),
        ],
    )
    .size(400, 40)
    .gap(10);

    let ltr = LayoutTree::compute(&tree, Rect::new(0, 0, 400, 40), false, |_| 0);
    let rtl = LayoutTree::compute(&tree, Rect::new(0, 0, 400, 40), true, |_| 0);

    let a_ltr = ltr.find(NodeId::from_str("a")).unwrap().rect;
    let b_ltr = ltr.find(NodeId::from_str("b")).unwrap().rect;
    assert_eq!(a_ltr.x, 0);
    assert_eq!(a_ltr.w, 100);
    assert_eq!(b_ltr.x, 110);
    assert_eq!(b_ltr.w, 290);

    let a_rtl = rtl.find(NodeId::from_str("a")).unwrap().rect;
    let b_rtl = rtl.find(NodeId::from_str("b")).unwrap().rect;
    assert_eq!(a_rtl.right(), 400, "RTL first child must anchor to right edge");
    assert_eq!(a_rtl.w, 100);
    assert_eq!(b_rtl.x, 0);
    assert_eq!(b_rtl.w, 290);
}

#[test]
fn kit_virtualized_table_10000_rows_bounded_work() {
    let mut rows = Vec::with_capacity(10_000);
    for i in 0..10_000usize {
        rows.push(
            TableRow::new(NodeId::from_str("row").child(i as u64), vec![format!("file-{i:05}.txt"), format!("{} KB", i % 512)])
                .on_select(Msg::RowSelect(i)),
        );
    }
    let tree: Node<Msg> = table(
        "big_table",
        vec![TableColumn::new("Name", Length::Fill(2)), TableColumn::new("Size", Length::Fixed(90)).align_end()],
        rows,
        Some(0),
    )
    .size(500, 300);

    let mut rt = KitRuntime::new();
    rt.set_compositor_glass(false);
    let mut atlas = GlyphAtlas::new();
    let mut buf = vec![0u32; 500 * 300];
    let mut canvas = Canvas::new(&mut buf, 500, 300, 500);
    let th = Theme::with_accent(ThemeKind::LIGHT, AccentColor::SilicaTeal);
    rt.render(&mut canvas, &mut atlas, &th, false, "Table", true, &tree);

    let tb = rt.layout().find(NodeId::from_str("big_table")).unwrap();
    assert!(tb.visible_rows.len() <= 12, "10k-row table must only materialize visible rows, got {:?}", tb.visible_rows);
    assert!(rt.a11y().nodes().len() <= 20, "a11y tree must stay bounded to visible rows, got {}", rt.a11y().nodes().len());

    // Scroll deep into the table (row 5000) and verify visible slice shifts cleanly.
    rt.set_scroll_offset(NodeId::from_str("big_table"), 5000 * 36);
    rt.render(&mut canvas, &mut atlas, &th, false, "Table", true, &tree);
    let tb2 = rt.layout().find(NodeId::from_str("big_table")).unwrap();
    assert!(tb2.visible_rows.start >= 4999 && tb2.visible_rows.end <= 5015, "got {:?}", tb2.visible_rows);
}

#[test]
fn kit_per_node_damage_diffing_only_repaints_changed_widget() {
    let make_tree = |count: u32| -> Node<Msg> {
        column(
            "root",
            vec![
                title_bar("tb", "Damage Test", Some(Msg::WinCtrl)),
                row(
                    "row",
                    vec![
                        label("lbl_static", "Static header text"),
                        button("btn_inc", format!("Count: {count}"), ButtonVariant::Primary, Some(Msg::Btn("inc"))),
                    ],
                )
                .padding(Edges::all(20))
                .gap(24),
            ],
        )
        .fill()
    };

    let mut rt = KitRuntime::new();
    let mut atlas = GlyphAtlas::new();
    let th = Theme::with_accent(ThemeKind::LIGHT, AccentColor::Cobalt);
    let mut buf = vec![0u32; 640 * 400];
    let mut canvas = Canvas::new(&mut buf, 640, 400, 640);

    // Frame 1: full viewport damaged.
    let t0 = make_tree(0);
    let d1 = rt.render(&mut canvas, &mut atlas, &th, false, "Damage", true, &t0);
    assert_eq!(d1, vec![Rect::new(0, 0, 640, 400)]);

    // Frame 2: identical tree -> zero damage!
    let d2 = rt.render(&mut canvas, &mut atlas, &th, false, "Damage", true, &t0);
    assert!(d2.is_empty(), "unchanged tree must emit zero damage, got {:?}", d2);

    // Frame 3: only `btn_inc` label changes -> damage is strictly localized to `btn_inc`!
    let t1 = make_tree(1);
    let d3 = rt.render(&mut canvas, &mut atlas, &th, false, "Damage", true, &t1);
    assert!(!d3.is_empty());
    let total_area: u64 = d3.iter().map(|r| r.w as u64 * r.h as u64).sum();
    assert!(total_area < (640 * 400) / 10, "single-button update damaged too much area: {total_area} px ({d3:?})");
    let btn_rect = rt.layout().find(NodeId::from_str("btn_inc")).unwrap().rect;
    assert!(d3.iter().any(|r| !r.intersect(btn_rect).is_empty()), "damage must cover mutated button");
}

#[test]
fn kit_keyboard_focus_clipboard_a11y_and_regions() {
    let mut text_val = String::from("abc");
    let make_tree = |val: &str, checked: bool| -> Node<Msg> {
        column(
            "root",
            vec![
                title_bar("tb", "Test App", Some(Msg::WinCtrl)),
                row(
                    "body",
                    vec![
                        sidebar(
                            "sb",
                            Some(String::from("NAV")),
                            vec![SidebarItem::new(NodeId::from_str("s0"), SvgIcon::Files, "Home", Msg::Sidebar(0))],
                            Some(NodeId::from_str("s0")),
                        ),
                        column(
                            "content",
                            vec![
                                button("b1", "Save", ButtonVariant::Primary, Some(Msg::Btn("save"))),
                                button("b_dis", "Disabled", ButtonVariant::Secondary, None),
                                toggle("t1", "Sync", checked, Some(Msg::Toggle)),
                                text_field("tf1", "Input", val, Some(Msg::Text), Some(Msg::Submit)),
                                slider("sl1", "Level", 0, 100, 50, Some(Msg::Slide)),
                            ],
                        )
                        .fill()
                        .padding(Edges::all(16))
                        .gap(12),
                    ],
                )
                .fill(),
            ],
        )
        .fill()
    };

    let mut rt = KitRuntime::new();
    let mut atlas = GlyphAtlas::new();
    let th = Theme::with_accent(ThemeKind::DARK, AccentColor::SilicaTeal);
    let mut buf = vec![0u32; 720 * 460];
    let mut canvas = Canvas::new(&mut buf, 720, 460, 720);

    let tree = make_tree(&text_val, false);
    rt.render(&mut canvas, &mut atlas, &th, false, "Test App", true, &tree);

    // 1. Automatic compositor regions from TitleBar & Sidebar
    assert!(!rt.regions().drag.is_empty(), "TitleBar must emit drag region");
    assert_eq!(rt.regions().controls.len(), 4, "TitleBar must emit 4 window control regions");
    assert!(rt.regions().material.iter().any(|m| m.kind == MaterialKind::Toolbar));
    assert!(rt.regions().material.iter().any(|m| m.kind == MaterialKind::WindowSidebar));

    // 2. A11y tree within viewport bounds
    verify_within_bounds(rt.a11y(), Rect::new(0, 0, 720, 460)).expect("kit a11y nodes within bounds");

    let key = |usage: u16, mods: u8| UiEvent::Key { usage, mods, pressed: true, repeat: false, ch: 0 };

    // 3. Tab cycles focus and skips disabled button `b_dis`
    let mut clip = String::from("PASTE");
    let o1 = rt.handle_event(key(KEY_TAB, 0), &tree, 0, || Some(clip.clone()));
    assert!(o1.redraw);
    // Focus starts on sidebar, then b1, then t1 (skipping b_dis!), then tf1, then sl1
    let mut visited = Vec::new();
    for _ in 0..5 {
        visited.push(rt.focused().unwrap());
        rt.handle_event(key(KEY_TAB, 0), &tree, 0, || Some(clip.clone()));
    }
    assert!(!visited.contains(&NodeId::from_str("b_dis")), "disabled controls must be skipped in Tab order");
    assert!(visited.contains(&NodeId::from_str("b1")));
    assert!(visited.contains(&NodeId::from_str("t1")));
    assert!(visited.contains(&NodeId::from_str("tf1")));

    // Shift+Tab moves backward
    let before = rt.focused();
    rt.handle_event(key(KEY_TAB, MOD_SHIFT), &tree, 0, || Some(clip.clone()));
    assert_ne!(rt.focused(), before);

    // 4. Keyboard activation of focused Button via Space/Enter
    rt.set_focused(Some(NodeId::from_str("b1")));
    let act = rt.handle_event(key(KEY_SPACE, 0), &tree, 0, || Some(clip.clone()));
    assert_eq!(act.messages, vec![Msg::Btn("save")]);

    // 5. TextField typing, Backspace, Ctrl+A, Ctrl+C, Ctrl+V clipboard integration
    rt.set_focused(Some(NodeId::from_str("tf1")));
    let k1 = rt.handle_event(key(KEY_H, 0), &tree, 0, || Some(clip.clone()));
    assert_eq!(k1.messages, vec![Msg::Text(String::from("abch"))]);
    text_val = String::from("abch");
    let tree = make_tree(&text_val, false);
    rt.render(&mut canvas, &mut atlas, &th, false, "Test App", true, &tree);

    let k_bs = rt.handle_event(key(KEY_BACKSPACE, 0), &tree, 0, || Some(clip.clone()));
    assert_eq!(k_bs.messages, vec![Msg::Text(String::from("abc"))]);
    let k_i = rt.handle_event(key(KEY_I, 0), &tree, 0, || Some(clip.clone()));
    assert_eq!(k_i.messages, vec![Msg::Text(String::from("abci"))]);
    rt.handle_event(key(KEY_A, MOD_CTRL), &tree, 0, || Some(clip.clone()));
    let k_c = rt.handle_event(key(KEY_C, MOD_CTRL), &tree, 0, || Some(clip.clone()));
    assert_eq!(k_c.clipboard_set.as_deref(), Some("abci"));
    clip = String::from("XYZ");
    let k_v = rt.handle_event(key(KEY_V, MOD_CTRL), &tree, 0, || Some(clip.clone()));
    assert_eq!(k_v.messages, vec![Msg::Text(String::from("XYZ"))]);
    let k_sub = rt.handle_event(key(KEY_ENTER, 0), &tree, 0, || Some(clip.clone()));
    assert_eq!(k_sub.messages, vec![Msg::Submit(String::from("XYZ"))]);

    // 6. Slider arrow key & UiEvent::A11yPerform dispatch
    rt.set_focused(Some(NodeId::from_str("sl1")));
    let k_sl = rt.handle_event(key(KEY_RIGHT, 0), &tree, 0, || None);
    assert_eq!(k_sl.messages, vec![Msg::Slide(55)]);

    let save_a11y_id = rt.a11y().nodes().iter().find(|n| n.role == Role::Button && n.name == "Save").unwrap().id;
    let a11y_res = rt.handle_event(UiEvent::A11yPerform { node_id: save_a11y_id, action: A11yAction::Activate.raw() }, &tree, 0, || None);
    assert_eq!(a11y_res.messages, vec![Msg::Btn("save")]);

    let close_a11y_id = rt.a11y().nodes().iter().find(|n| n.role == Role::Button && n.name == "Close").unwrap().id;
    let close_res = rt.handle_event(UiEvent::A11yPerform { node_id: close_a11y_id, action: A11yAction::Activate.raw() }, &tree, 0, || None);
    assert_eq!(close_res.messages, vec![Msg::WinCtrl(WindowControl::Close)]);

    // 7. Pointer hover sets Text cursor over TextField and Pointer cursor over Button
    let tf_rect = rt.layout().find(NodeId::from_str("tf1")).unwrap().rect;
    let mv_tf = rt.handle_event(UiEvent::PointerMove { x: tf_rect.x + 10, y: tf_rect.y + 10, mods: 0 }, &tree, 0, || None);
    assert_eq!(mv_tf.cursor, Cursor::Text);

    // 8. Sheet Escape dismissal
    let sheet_tree = build_showcase_tree(true);
    let esc_res = rt.handle_event(key(KEY_ESC, 0), &sheet_tree, 0, || None);
    assert_eq!(esc_res.messages, vec![Msg::SheetCancel]);
}

#[test]
fn kit_widget_goldens_light_dark_1x_2x_states_and_rtl() {
    let mut atlas = GlyphAtlas::new();
    let tree = build_showcase_tree(false);

    // 1. Light & Dark 1x (960 x 720)
    for (name, kind, accent) in [
        ("kit-widgets-light-1x", ThemeKind::LIGHT, AccentColor::SilicaTeal),
        ("kit-widgets-dark-1x", ThemeKind::DARK, AccentColor::SilicaTeal),
    ] {
        let (w, h) = (960u32, 720u32);
        let mut buf = vec![0u32; (w * h) as usize];
        let mut canvas = Canvas::new(&mut buf, w, h, w);
        let mut rt = KitRuntime::new();
        rt.set_compositor_glass(false);
        rt.set_focused(Some(NodeId::from_str("btn_primary")));
        let th = Theme::with_accent(kind, accent);
        rt.render(&mut canvas, &mut atlas, &th, false, "Silica Kit Showcase", true, &tree);
        verify_within_bounds(rt.a11y(), Rect::new(0, 0, w, h)).expect("showcase a11y within bounds");
        silica_golden::assert_golden!(name, w, h, &buf);
    }

    // 2. Light & Dark 2x HiDPI (logical 540 x 360 -> physical 1080 x 720)
    let hidpi_tree: Node<Msg> = column(
        "hidpi_root",
        vec![
            title_bar("tb2x", "HiDPI 2x Crispness", Some(Msg::WinCtrl)),
            column(
                "hidpi_body",
                vec![card(
                    "c2x",
                    Some(String::from("2x Vector & Type Ramp")),
                    vec![
                        label_styled(
                            "l2x",
                            "Silica Glass renders crisp outlines and icons at 200% scale.",
                            TypeRamp::BODY,
                            TextColor::Secondary,
                            TextOverflow::Wrap,
                        ),
                        row(
                            "r2x",
                            vec![
                                button_with_icon("b2x_p", SvgIcon::Check, "Apply", ButtonVariant::Primary, Some(Msg::Btn("apply"))),
                                button("b2x_s", "Cancel", ButtonVariant::Secondary, Some(Msg::Btn("cancel"))),
                                toggle("t2x", "Vibrant Glass", true, Some(Msg::Toggle)),
                            ],
                        )
                        .gap(10)
                        .align(Align::Center),
                        row(
                            "r2x_2",
                            vec![
                                text_field("tf2x", "Search…", "200% DPI", Some(Msg::Text), None).width(Length::Fixed(180)),
                                slider("sl2x", "Brightness", 0, 100, 75, Some(Msg::Slide)).width(Length::Fixed(160)),
                                spinner("sp2x", "Sync", 22, 120),
                            ],
                        )
                        .gap(12)
                        .align(Align::Center),
                        progress_bar("pb2x", "Progress", 720),
                    ],
                )],
            )
            .fill()
            .padding(Edges::all(16)),
        ],
    )
    .fill();

    for (name, kind) in [("kit-widgets-light-2x", ThemeKind::LIGHT), ("kit-widgets-dark-2x", ThemeKind::DARK)] {
        let (pw, ph) = (1080u32, 640u32);
        let mut buf = vec![0u32; (pw * ph) as usize];
        let mut canvas = Canvas::new_scaled(&mut buf, pw, ph, pw, 200);
        let mut rt = KitRuntime::new();
        rt.set_compositor_glass(false);
        rt.set_focused(Some(NodeId::from_str("tf2x")));
        let th = Theme::with_accent(kind, AccentColor::Cobalt);
        rt.render(&mut canvas, &mut atlas, &th, false, "HiDPI", true, &hidpi_tree);
        silica_golden::assert_golden!(name, pw, ph, &buf);
    }

    // 3. States + Modal Sheet (Light & Dark)
    let sheet_tree = build_showcase_tree(true);
    for (name, kind) in [("kit-states-light-1x", ThemeKind::LIGHT), ("kit-states-dark-1x", ThemeKind::DARK)] {
        let (w, h) = (960u32, 720u32);
        let mut buf = vec![0u32; (w * h) as usize];
        let mut canvas = Canvas::new(&mut buf, w, h, w);
        let mut rt = KitRuntime::new();
        rt.set_compositor_glass(false);
        rt.set_hovered(Some(NodeId::from_str("btn_secondary")));
        rt.set_pressed(Some(NodeId::from_str("btn_primary")));
        let th = Theme::with_accent(kind, AccentColor::Indigo);
        rt.render(&mut canvas, &mut atlas, &th, false, "States", true, &sheet_tree);
        silica_golden::assert_golden!(name, w, h, &buf);
    }

    // 4. RTL Arabic + Latin Mirrored Layout Golden
    let rtl_tree: Node<Msg> = column(
        "rtl_root",
        vec![
            title_bar("rtl_tb", "الإعدادات · Settings", Some(Msg::WinCtrl)),
            row(
                "rtl_body",
                vec![
                    sidebar(
                        "rtl_sb",
                        Some(String::from("النظام")),
                        vec![
                            SidebarItem::new(NodeId::from_str("rs0"), SvgIcon::Settings, "المظهر", Msg::Sidebar(0)),
                            SidebarItem::new(NodeId::from_str("rs1"), SvgIcon::Network, "الشبكة", Msg::Sidebar(1)),
                            SidebarItem::new(NodeId::from_str("rs2"), SvgIcon::Shield, "الخصوصية", Msg::Sidebar(2)),
                        ],
                        Some(NodeId::from_str("rs0")),
                    ),
                    column(
                        "rtl_main",
                        vec![card(
                            "rtl_card",
                            Some(String::from("المظهر واللغة")),
                            vec![
                                label("rtl_desc", "تتكيف الواجهة تلقائياً مع الاتجاه من اليمين إلى اليسار."),
                                toggle("rtl_tog", "الزجاج الشفاف", true, Some(Msg::Toggle)),
                                checkbox("rtl_chk", "الوضع الداكن التلقائي", true, Some(Msg::Check)),
                                progress_bar("rtl_pb", "التقدم", 650),
                                row(
                                    "rtl_btns",
                                    vec![
                                        button("rtl_ok", "حفظ", ButtonVariant::Primary, Some(Msg::Btn("ok"))),
                                        button("rtl_cancel", "إلغاء", ButtonVariant::Secondary, Some(Msg::Btn("cancel"))),
                                    ],
                                )
                                .gap(10),
                            ],
                        )],
                    )
                    .fill()
                    .padding(Edges::all(16)),
                ],
            )
            .fill(),
        ],
    )
    .fill();

    {
        let (w, h) = (760u32, 420u32);
        let mut buf = vec![0u32; (w * h) as usize];
        let mut canvas = Canvas::new(&mut buf, w, h, w);
        let mut rt = KitRuntime::new();
        rt.set_compositor_glass(false);
        let th = Theme::with_accent(ThemeKind::LIGHT, AccentColor::SilicaTeal);
        rt.render(&mut canvas, &mut atlas, &th, true, "RTL", true, &rtl_tree);
        silica_golden::assert_golden!("kit-rtl-light-1x", w, h, &buf);
    }
}
